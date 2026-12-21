"""Persistent FIFO job queue with atomic disk persistence, scope inspection, and selective cancellation.

Standalone-capable flat module (no top-level `import bridge`). When wired into
`bridge/bridge.py`, call `bind_host(bridge_module)` so dynamic config and
callbacks (`QUEUE_FILE`, `QUEUE_TTL_SEC`, `scope_key_for`, `log`, `send`,
`bot_bus`, `job_q`) resolve at call time without early binding or circular imports.
"""

from __future__ import annotations

import collections
import contextlib
import contextvars
import fcntl
import json
import logging
import math
import os
import threading
import time
import uuid

try:
    import bot_bus as _default_bot_bus
except ImportError:
    from bridge import bot_bus as _default_bot_bus  # type: ignore[no-redef]

_log = logging.getLogger(__name__)

PRIORITY_P0 = 0
PRIORITY_P1 = 1
PRIORITY_P2 = 2
PRIORITY_P3 = 3
VALID_PRIORITIES = frozenset({PRIORITY_P0, PRIORITY_P1, PRIORITY_P2, PRIORITY_P3})
DEFAULT_P2_AGING_SEC = 600.0
DEFAULT_P3_AGING_SEC = 1800.0

_CONTROL_SENTINEL_TAGS = frozenset({"__RELOAD__", "__SHUTDOWN__"})
_ENQUEUE_PRIORITY_CTX: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "agy_job_queue_enqueue_priority", default=None
)

_host = None


def bind_host(host):
    """Bind the runtime bridge host module (or namespace) for lazy attribute resolution."""
    global _host
    _host = host
    return host


def _resolve_host(host=None):
    return host if host is not None else _host


def _default_scope_key_for(chat_id, thread_id=None):
    if thread_id is not None and str(thread_id).strip() not in ("", "0", "None"):
        return f"{chat_id}:{thread_id}"
    return str(chat_id)


def _host_scope_key_for(chat_id, thread_id=None, *, host=None):
    h = _resolve_host(host)
    fn = getattr(h, "scope_key_for", None) if h is not None else None
    if callable(fn):
        return fn(chat_id, thread_id)
    return _default_scope_key_for(chat_id, thread_id)


def _host_log(msg, *, host=None):
    h = _resolve_host(host)
    fn = getattr(h, "log", None) if h is not None else None
    if callable(fn):
        fn(msg)


def _host_warn(msg, *, host=None):
    _log.warning("%s", msg)
    _host_log(f"WARNING: {msg}", host=host)


def validate_priority(raw, *, field="priority"):
    """Validate internal 4-level integer priority (`0 | 1 | 2 | 3`, rejecting bools/strings/out-of-range)."""
    if isinstance(raw, bool) or type(raw) is not int or raw not in VALID_PRIORITIES:
        raise ValueError(f"Invalid {field}: {raw!r} (expected integer 0..3)")
    return raw


@contextlib.contextmanager
def enqueue_priority(priority):
    """Bind an internal enqueue priority for `job_q.put(...)` calls without altering 1-arg signatures."""
    validated = validate_priority(priority)
    token = _ENQUEUE_PRIORITY_CTX.set(validated)
    try:
        yield validated
    finally:
        _ENQUEUE_PRIORITY_CTX.reset(token)


def _extract_item_payload(item):
    if isinstance(item, tuple):
        if len(item) >= 4:
            return item[3]
        if len(item) == 2:
            return item[1]
    return item


def _is_trusted_owner_chat_turn_meta(meta):
    if not isinstance(meta, dict):
        return False
    role = str(meta.get("user_role") or "admin").strip().lower()
    if role != "admin":
        return False
    if bool(meta.get("untrusted", False)):
        return False
    origin = str(meta.get("agent_origin") or "").strip().lower()
    if origin and origin not in ("local_tg", "local_web"):
        return False
    trust = str(meta.get("trust_level") or "").strip().lower()
    if trust and trust != "local_admin":
        return False
    return True


def _is_item_p0_eligible(item):
    """Return True iff `item` is allowed to hold P0 (control sentinels or authorized owner interactive turns)."""
    if _JobQueue._is_control_sentinel(item):
        return True
    payload = _extract_item_payload(item)
    if isinstance(payload, tuple) and len(payload) == 2:
        tag, val = payload
        if tag in ("__BUS_JOB__", "__SCHEDULED__"):
            return False
        if tag in ("__WEB_TURN__", "__COMPACT__"):
            return True
        if tag == "__CHAT_TURN__":
            return _is_trusted_owner_chat_turn_meta(val)
        if tag == "__ROOM_TURN__":
            if isinstance(val, dict) and (
                bool(val.get("readonly", False))
                or bool(val.get("untrusted", False))
                or str(val.get("trust_level") or "").strip().lower() in ("readonly_guest", "remote_untrusted")
            ):
                return False
            return True
        return False
    if isinstance(payload, str):
        return True
    return False


def _infer_legacy_record_priority(rec):
    """Infer safe priority for legacy queue JSON records missing the `priority` field."""
    kind = rec.get("kind")
    raw_payload = rec.get("payload")
    if kind == "scheduled":
        return PRIORITY_P3
    if kind == "chat_turn" and _is_trusted_owner_chat_turn_meta(raw_payload):
        return PRIORITY_P0
    return PRIORITY_P2


def _host_bot_bus(*, host=None):
    h = _resolve_host(host)
    bb = getattr(h, "bot_bus", None) if h is not None else None
    return bb if bb is not None else _default_bot_bus


def _is_same_scope_or_readonly_child(active_scope, target_scope):
    """Return True if `active_scope` is identical to `target_scope` or a readonly child (`<target>:ro:<uid>`)."""
    if not active_scope or not target_scope:
        return False
    a = str(active_scope)
    t = str(target_scope)
    return a == t or a.startswith(f"{t}:ro:")


class _JobQueue:
    """Thread-safe 4-level priority job queue with finite aging, atomic disk persistence, and selective cancellation."""

    def __init__(
        self,
        persist_path=None,
        *,
        use_global_queue_file=False,
        host=None,
        clock=None,
        p2_aging_sec=DEFAULT_P2_AGING_SEC,
        p3_aging_sec=DEFAULT_P3_AGING_SEC,
    ):
        self._cond = threading.Condition()
        self._entries = collections.deque()     # pending items: {"qid", "enqueued_at", "mono_enqueued_at", "priority", "seq", "not_before", "defer_count", "item"}
        self._dispatched = collections.deque()  # currently executing items until task_done()
        self._dispatched_cancel_flags = {}      # qid -> "cancel" | "preempt" (for dequeue->run_agy window)
        self._dispatched_priorities = {}        # qid -> int (0..3)
        self._draining = False                  # True when hot-reload/shutdown draining stops non-control dispatch
        self._busy_cids = set()                 # explicitly registered active conversation_ids (guarded by _cond ONLY)
        self._cid_resolver = None               # optional lock-free callable(item) -> str | None
        self._persist_path = persist_path
        self._use_global_queue_file = bool(use_global_queue_file)
        self._host = host
        self._has_custom_clock = callable(clock)
        self._clock = clock if self._has_custom_clock else time.monotonic
        self._p2_aging_sec = float(p2_aging_sec)
        self._p3_aging_sec = float(p3_aging_sec)
        self._seq = 0
        self._front_seq = 0

    def _get_host(self):
        return self._host if self._host is not None else _host

    def _resolve_persist_path(self):
        if self._persist_path:
            return str(self._persist_path)
        if self._use_global_queue_file:
            h = self._get_host()
            return getattr(h, "QUEUE_FILE", None) if h is not None else None
        return None

    def _item_scope(self, item):
        if isinstance(item, tuple):
            if len(item) >= 3:
                return item[2]
            if len(item) == 2:
                return _host_scope_key_for(item[0], None, host=self._get_host())
        return None

    def _item_dispatch_scope(self, item):
        """Effective concurrency-serialization key for an item.

        - `__BUS_JOB__`: `bus:<job_id>` (isolated per job)
        - `__CHAT_TURN__` with `user_role == "readonly"`: `<scope>:ro:<uid>`
        - All other items targeting a scope (`__CHAT_TURN__`, `__COMPACT__`, `__WEB_TURN__`,
          `__ROOM_TURN__`, `__SCHEDULED__`, raw text): exact `scope_key` so same-scope
          turns strictly serialize while distinct scopes run in parallel with zero HOL blocking.
        """
        skey = self._item_scope(item)
        payload = _extract_item_payload(item)
        if isinstance(payload, tuple) and len(payload) == 2:
            tag, val = payload
            if tag == "__BUS_JOB__" and val:
                return f"bus:{val}"
            if tag == "__CHAT_TURN__" and isinstance(val, dict):
                if str(val.get("user_role") or "admin") == "readonly":
                    uid = val.get("user_id")
                    return f"{skey}:ro:{uid if uid is not None else 'guest'}"
        return skey

    def _resolve_item_cid(self, item):
        """Best-effort lock-free conversation_id lookup for `item` (never acquires host locks)."""
        payload = _extract_item_payload(item)
        if isinstance(payload, tuple) and len(payload) == 2:
            tag, val = payload
            if tag in ("__WEB_TURN__", "__ROOM_TURN__", "__CHAT_TURN__") and isinstance(val, dict):
                explicit = str(val.get("cid") or "").strip()
                if explicit:
                    return explicit
        resolver = self._cid_resolver
        if callable(resolver):
            try:
                resolved = resolver(item)
                if resolved:
                    return str(resolved).strip()
            except Exception:
                return None
        return None

    def set_cid_resolver(self, resolver):
        """Install an optional lock-free callable(item) -> cid | None for queue-level cid exclusion."""
        with self._cond:
            self._cid_resolver = resolver

    def register_active_cid(self, cid):
        """Mark `cid` as actively held by an executing turn (strictly under `self._cond` ONLY)."""
        c = str(cid or "").strip()
        if not c:
            return
        with self._cond:
            self._busy_cids.add(c)

    def unregister_active_cid(self, cid):
        """Release `cid` from active tracking and wake waiting workers (under `self._cond` ONLY)."""
        c = str(cid or "").strip()
        if not c:
            return
        with self._cond:
            self._busy_cids.discard(c)
            self._cond.notify_all()

    def set_draining(self, draining=True):
        """Toggle draining mode; while draining only control sentinels may be dequeued."""
        with self._cond:
            self._draining = bool(draining)
            self._cond.notify_all()

    def is_draining(self):
        with self._cond:
            return bool(self._draining)

    def active_dispatched_count(self):
        with self._cond:
            return len(self._dispatched)

    def dispatched_scopes(self):
        with self._cond:
            return {
                self._item_dispatch_scope(ent["item"])
                for ent in self._dispatched
                if not self._is_control_sentinel(ent["item"])
            }

    def is_scope_busy(self, scope_key):
        if not scope_key:
            return False
        target = str(scope_key)
        with self._cond:
            return any(
                (not self._is_control_sentinel(ent["item"]))
                and _is_same_scope_or_readonly_child(self._item_dispatch_scope(ent["item"]), target)
                for ent in self._dispatched
            )

    @staticmethod
    def _is_control_sentinel(item):
        if isinstance(item, str) and item in _CONTROL_SENTINEL_TAGS:
            return True
        if isinstance(item, tuple) and len(item) >= 2:
            payload = item[3] if len(item) >= 4 else item[1]
            if isinstance(payload, str) and payload in _CONTROL_SENTINEL_TAGS:
                return True
        return False

    def _next_seq_locked(self):
        self._seq += 1
        return self._seq

    def _next_front_seq_locked(self):
        self._front_seq -= 1
        return self._front_seq

    def _resolve_enqueue_priority(self, item, explicit_priority=None, *, for_front=False):
        payload = _extract_item_payload(item)
        if explicit_priority is not None:
            prio = validate_priority(explicit_priority)
            if prio == PRIORITY_P0 and not _is_item_p0_eligible(item):
                raise ValueError("PRIVILEGE_ESCALATION_DENIED: P0 priority is restricted to control sentinels and owner interactive turns")
            return prio

        ctx_prio = _ENQUEUE_PRIORITY_CTX.get()
        if ctx_prio is not None:
            prio = validate_priority(ctx_prio)
            if prio == PRIORITY_P0 and not _is_item_p0_eligible(item):
                raise ValueError("PRIVILEGE_ESCALATION_DENIED: P0 priority is restricted to control sentinels and owner interactive turns")
            return prio

        if isinstance(payload, tuple) and len(payload) == 2:
            tag, val = payload
            if tag == "__SCHEDULED__":
                return PRIORITY_P3
            if tag == "__BUS_JOB__":
                return PRIORITY_P2
            if tag == "__WEB_TURN__":
                return PRIORITY_P0
            if tag == "__CHAT_TURN__":
                return PRIORITY_P0 if _is_trusted_owner_chat_turn_meta(val) else PRIORITY_P2
            if tag == "__ROOM_TURN__":
                if isinstance(val, dict) and (bool(val.get("readonly", False)) or bool(val.get("untrusted", False))):
                    return PRIORITY_P2
                return PRIORITY_P0
        if for_front:
            return PRIORITY_P0 if _is_item_p0_eligible(item) else PRIORITY_P2
        return PRIORITY_P2

    def _effective_priority(self, entry, now_mono):
        base = int(entry.get("priority", PRIORITY_P2))
        if base <= PRIORITY_P0:
            return PRIORITY_P0
        if base == PRIORITY_P1:
            return PRIORITY_P1
        waited = max(0.0, float(now_mono) - float(entry.get("mono_enqueued_at", now_mono)))
        if base == PRIORITY_P2:
            if self._p2_aging_sec > 0 and waited > self._p2_aging_sec:
                return PRIORITY_P1
            return PRIORITY_P2
        if base == PRIORITY_P3:
            if self._p3_aging_sec > 0 and waited > self._p3_aging_sec:
                return PRIORITY_P2
            return PRIORITY_P3
        return PRIORITY_P2

    @classmethod
    def _serialize_entry(cls, entry, status="pending", *, host=None):
        item = entry["item"]
        if cls._is_control_sentinel(item):
            return None
        if isinstance(item, tuple) and len(item) == 4:
            chat_id, thread_id, skey, payload = item
        elif isinstance(item, tuple) and len(item) == 2:
            chat_id, payload = item
            thread_id = None
            skey = _host_scope_key_for(chat_id, None, host=host)
        else:
            return None

        if isinstance(payload, tuple) and len(payload) == 2:
            tag, val = payload
            if tag == "__CHAT_TURN__" and isinstance(val, dict):
                kind = "chat_turn"
                ser_payload = {
                    "prompt": str(val.get("prompt") or ""),
                    "origin_msg_id": int(val.get("origin_msg_id") or 0),
                    "mention_hop": int(val.get("mention_hop") or 0),
                    "chain_id": str(val.get("chain_id") or ""),
                    "user_role": str(val.get("user_role") or "admin"),
                    "user_id": val.get("user_id"),
                }
                for key in ("override_project", "override_workdir", "team_context"):
                    if key in val:
                        ser_payload[key] = val[key]
                if val.get("lb_takeover_kind"):
                    ser_payload["lb_takeover_kind"] = str(val.get("lb_takeover_kind"))
                    ser_payload["lb_session_gen"] = int(val.get("lb_session_gen") or 0)
                    ser_payload["lb_takeover_gen"] = int(val.get("lb_takeover_gen") or 0)
            elif tag == "__COMPACT__":
                kind = "compact"
                ser_payload = val
            elif tag == "__SCHEDULED__":
                kind = "scheduled"
                ser_payload = dict(val) if isinstance(val, dict) else val
            elif tag == "__BUS_JOB__":
                kind = "bus_job"
                ser_payload = str(val)
            else:
                return None
        elif isinstance(payload, str):
            kind = "text"
            ser_payload = payload
        else:
            return None

        out = {
            "qid": entry["qid"],
            "enqueued_at": float(entry["enqueued_at"]),
            "status": status,
            "chat_id": chat_id,
            "thread_id": thread_id,
            "scope_key": skey,
            "kind": kind,
            "payload": ser_payload,
            "priority": int(entry.get("priority", PRIORITY_P2)),
            "seq": int(entry.get("seq", 0)),
        }
        if entry.get("defer_count"):
            out["defer_count"] = int(entry["defer_count"])
        return out

    @staticmethod
    def _deserialize_record(rec, *, host=None):
        if not isinstance(rec, dict):
            return None
        kind = rec.get("kind")
        chat_id = rec.get("chat_id")
        thread_id = rec.get("thread_id")
        skey = rec.get("scope_key") or _host_scope_key_for(chat_id, thread_id, host=host)
        raw_payload = rec.get("payload")

        if kind == "text" and isinstance(raw_payload, str):
            if raw_payload in _CONTROL_SENTINEL_TAGS:
                return None
            payload = raw_payload
        elif kind == "chat_turn" and isinstance(raw_payload, dict):
            turn_meta = {
                "prompt": str(raw_payload.get("prompt") or ""),
                "origin_msg_id": int(raw_payload.get("origin_msg_id") or 0),
                "mention_hop": int(raw_payload.get("mention_hop") or 0),
                "chain_id": str(raw_payload.get("chain_id") or ""),
                "user_role": str(raw_payload.get("user_role") or "admin"),
                "user_id": raw_payload.get("user_id"),
            }
            for key in ("override_project", "override_workdir", "team_context"):
                if key in raw_payload:
                    turn_meta[key] = raw_payload[key]
            if str(skey).startswith("team_mirror:") and not turn_meta.get("team_context"):
                return None
            if turn_meta.get("team_context") and host is not None:
                try:
                    with _team_runtime.guard(host, turn_meta["team_context"]):
                        pass
                except _team_runtime.TeamAccessRevoked:
                    return None
            if raw_payload.get("lb_takeover_kind"):
                turn_meta["lb_takeover_kind"] = str(raw_payload.get("lb_takeover_kind"))
                turn_meta["lb_session_gen"] = int(raw_payload.get("lb_session_gen") or 0)
                turn_meta["lb_takeover_gen"] = int(raw_payload.get("lb_takeover_gen") or 0)
            payload = ("__CHAT_TURN__", turn_meta)
        elif kind == "compact":
            payload = ("__COMPACT__", raw_payload)
        elif kind == "scheduled" and isinstance(raw_payload, dict):
            payload = ("__SCHEDULED__", raw_payload)
        elif kind == "bus_job" and raw_payload:
            payload = ("__BUS_JOB__", str(raw_payload))
        else:
            return None

        if host is not None and hasattr(host, "list_agy_projects"):
            snap = _team_runtime.snapshot(host)
            if (chat_id, thread_id) in snap.configured_pairs:
                if not (isinstance(payload, tuple) and payload[0] == "__CHAT_TURN__" and payload[1].get("team_context")):
                    return None
        return (chat_id, thread_id, skey, payload)

    @staticmethod
    def _prompt_signature(rec):
        kind = rec.get("kind")
        raw_payload = rec.get("payload")
        if kind == "chat_turn" and isinstance(raw_payload, dict):
            return str(raw_payload.get("prompt") or "")
        if kind == "text" and isinstance(raw_payload, str):
            return raw_payload
        return None

    def _write_records_atomic(self, qpath, records):
        parent = os.path.dirname(os.path.abspath(qpath))
        os.makedirs(parent, exist_ok=True)
        lock_path = qpath + ".lock"
        lf_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(lf_fd, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                tmp = f"{qpath}.{os.getpid()}.tmp"
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as wf:
                    json.dump({"version": 1, "items": records}, wf, ensure_ascii=False)
                    wf.flush()
                os.chmod(tmp, 0o600)
                os.replace(tmp, qpath)
                os.chmod(qpath, 0o600)
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def _persist_locked(self):
        qpath = self._resolve_persist_path()
        if not qpath:
            return
        h = self._get_host()
        records = []
        for ent in self._dispatched:
            ser = self._serialize_entry(ent, status="dispatched", host=h)
            if ser is not None:
                records.append(ser)
        for ent in self._entries:
            ser = self._serialize_entry(ent, status="pending", host=h)
            if ser is not None:
                records.append(ser)
        try:
            self._write_records_atomic(qpath, records)
        except Exception as e:
            _host_log("queue persist error: %r" % e, host=h)

    def _build_entry_locked(
        self,
        item,
        *,
        priority=None,
        for_front=False,
        _enqueued_at=None,
        _qid=None,
        _mono_enqueued_at=None,
        not_before=0.0,
        defer_count=0,
    ):
        prio = self._resolve_enqueue_priority(item, explicit_priority=priority, for_front=for_front)
        now_wall = float(_enqueued_at if _enqueued_at is not None else time.time())
        now_mono = float(_mono_enqueued_at if _mono_enqueued_at is not None else self._clock())
        seq_val = self._next_front_seq_locked() if for_front else self._next_seq_locked()
        return {
            "qid": _qid or uuid.uuid4().hex[:12],
            "enqueued_at": now_wall,
            "mono_enqueued_at": now_mono,
            "priority": prio,
            "seq": seq_val,
            "not_before": float(not_before or 0.0),
            "defer_count": int(defer_count or 0),
            "item": item,
        }

    def put(self, item, *, priority=None, _persist=True, _enqueued_at=None, _qid=None, _mono_enqueued_at=None):
        with self._cond:
            entry = self._build_entry_locked(
                item,
                priority=priority,
                for_front=False,
                _enqueued_at=_enqueued_at,
                _qid=_qid,
                _mono_enqueued_at=_mono_enqueued_at,
            )
            self._entries.append(entry)
            if _persist and not self._is_control_sentinel(item):
                self._persist_locked()
            self._cond.notify_all()
        return entry["qid"]

    def defer_item(
        self,
        item,
        *,
        priority=None,
        delay_sec=1.0,
        enqueued_at=None,
        mono_enqueued_at=None,
        defer_count=0,
        _persist=True,
        _qid=None,
    ):
        """Re-enqueue a deferred item with non-blocking monotonic `not_before` backoff."""
        delay = max(0.0, float(delay_sec or 0.0))
        with self._cond:
            now_mono = float(self._clock())
            entry = self._build_entry_locked(
                item,
                priority=priority,
                for_front=False,
                _enqueued_at=enqueued_at,
                _qid=_qid,
                _mono_enqueued_at=mono_enqueued_at if mono_enqueued_at is not None else now_mono,
                not_before=now_mono + delay,
                defer_count=int(defer_count or 0),
            )
            self._entries.append(entry)
            if _persist and not self._is_control_sentinel(item):
                self._persist_locked()
            self._cond.notify_all()
        return entry["qid"]

    def wake(self):
        """Wake any consumer waiting on deferred `not_before` timers."""
        with self._cond:
            self._cond.notify_all()

    def put_front(self, item, *, priority=None, _persist=True, _enqueued_at=None, _qid=None, _mono_enqueued_at=None):
        """Atomically insert an urgent item at the head of the queue (ahead of all normal pending items)."""
        with self._cond:
            entry = self._build_entry_locked(
                item,
                priority=priority,
                for_front=True,
                _enqueued_at=_enqueued_at,
                _qid=_qid,
                _mono_enqueued_at=_mono_enqueued_at,
            )
            self._entries.appendleft(entry)
            if _persist and not self._is_control_sentinel(item):
                self._persist_locked()
            self._cond.notify_all()
        return entry["qid"]

    def put_front_and_mark_dispatched_preempt(self, item, scope_key, *, priority=None, _persist=True, _enqueued_at=None, _qid=None, _mono_enqueued_at=None):
        """Atomically insert an urgent item at queue head and mark any same-scope dispatched item as preempted."""
        marked_dispatched = 0
        with self._cond:
            entry = self._build_entry_locked(
                item,
                priority=priority,
                for_front=True,
                _enqueued_at=_enqueued_at,
                _qid=_qid,
                _mono_enqueued_at=_mono_enqueued_at,
            )
            self._entries.appendleft(entry)
            for dent in self._dispatched:
                if dent["qid"] != entry["qid"] and _is_same_scope_or_readonly_child(
                    self._item_scope(dent["item"]), scope_key
                ):
                    self._dispatched_cancel_flags[dent["qid"]] = "preempt"
                    marked_dispatched += 1
            if _persist and not self._is_control_sentinel(item):
                self._persist_locked()
            self._cond.notify_all()
        return entry["qid"], marked_dispatched

    def promote_to_front(self, qid, scope_key, *, _persist=True):
        """Move pending item `qid` to the head of the queue if it exists and belongs to `scope_key`."""
        ok, _marked, _reason = self.promote_to_front_and_mark_dispatched_preempt(
            qid,
            scope_key,
            claim_once=False,
            mark_dispatched=False,
            _persist=_persist,
        )
        return ok

    def promote_to_front_and_mark_dispatched_preempt(
        self,
        qid,
        scope_key,
        *,
        claim_once=True,
        mark_dispatched=True,
        _persist=True,
    ):
        """Atomically validate `(qid, scope_key)`, move pending item to head, persist, and optionally mark dispatched."""
        target_qid = str(qid or "").strip()
        if not target_qid or not scope_key:
            return False, 0, "invalid"
        marked_dispatched = 0
        with self._cond:
            target_idx = None
            target_ent = None
            for idx, ent in enumerate(self._entries):
                if ent["qid"] == target_qid:
                    target_idx = idx
                    target_ent = ent
                    break
            if target_ent is None:
                return False, 0, "missing_or_started"
            if self._item_scope(target_ent["item"]) != scope_key:
                return False, 0, "scope_mismatch"
            if claim_once and target_ent.get("preempt_claimed"):
                return False, 0, "already_claimed"
            if claim_once:
                target_ent["preempt_claimed"] = True
            moved = False
            if target_idx is not None and target_idx > 0:
                del self._entries[target_idx]
                self._entries.appendleft(target_ent)
                moved = True
            target_ent["seq"] = self._next_front_seq_locked()
            if mark_dispatched:
                for dent in self._dispatched:
                    if dent["qid"] != target_qid and _is_same_scope_or_readonly_child(
                        self._item_scope(dent["item"]), scope_key
                    ):
                        self._dispatched_cancel_flags[dent["qid"]] = "preempt"
                        marked_dispatched += 1
            if moved and _persist and not self._is_control_sentinel(target_ent["item"]):
                self._persist_locked()
            self._cond.notify_all()
        return True, marked_dispatched, "ok"

    def consume_dispatched_cancel(self, qid):
        """Pop and return any pending cancel/preempt flag (`'cancel'` | `'preempt'`) for a dispatched `qid`."""
        if not qid:
            return None
        with self._cond:
            return self._dispatched_cancel_flags.pop(qid, None)

    def get_entry(self, can_dispatch=None, *, scope_serial=False):
        with self._cond:
            while True:
                while not self._entries:
                    self._cond.wait()
                now_mono = float(self._clock())
                busy_scopes = set()
                busy_cids_dispatched = set()
                if scope_serial:
                    for dent in self._dispatched:
                        if self._is_control_sentinel(dent["item"]):
                            continue
                        dsk = self._item_dispatch_scope(dent["item"])
                        if dsk is not None:
                            busy_scopes.add(dsk)
                        dcid = self._resolve_item_cid(dent["item"])
                        if dcid:
                            busy_cids_dispatched.add(dcid)
                best_idx = None
                best_key = None
                earliest_nb = None
                has_blocked_ready = False
                for idx, ent in enumerate(self._entries):
                    nb = float(ent.get("not_before") or 0.0)
                    if nb > now_mono:
                        if earliest_nb is None or nb < earliest_nb:
                            earliest_nb = nb
                        continue
                    item = ent["item"]
                    is_sentinel = self._is_control_sentinel(item)
                    if not is_sentinel:
                        if self._draining:
                            has_blocked_ready = True
                            continue
                        if scope_serial:
                            ent_scope = self._item_dispatch_scope(item)
                            if ent_scope is not None and ent_scope in busy_scopes:
                                has_blocked_ready = True
                                continue
                            ent_cid = self._resolve_item_cid(item)
                            if ent_cid and (ent_cid in self._busy_cids or ent_cid in busy_cids_dispatched):
                                has_blocked_ready = True
                                continue
                    if can_dispatch is not None:
                        try:
                            if not can_dispatch(item):
                                has_blocked_ready = True
                                continue
                        except Exception:
                            has_blocked_ready = True
                            continue
                    key = (self._effective_priority(ent, now_mono), int(ent.get("seq", 0)))
                    if best_key is None or key < best_key:
                        best_key = key
                        best_idx = idx
                if best_idx is not None:
                    entry = self._entries[best_idx]
                    del self._entries[best_idx]
                    if not self._is_control_sentinel(entry["item"]):
                        self._dispatched.append(entry)
                        self._dispatched_priorities[entry["qid"]] = int(entry.get("priority", PRIORITY_P2))
                        self._persist_locked()
                    return entry["qid"], entry["item"]
                if earliest_nb is not None:
                    wait_s = max(0.001, earliest_nb - now_mono)
                elif has_blocked_ready:
                    wait_s = 0.05
                else:
                    wait_s = 0.05
                if self._has_custom_clock:
                    wait_s = min(wait_s, 0.05)
                self._cond.wait(timeout=wait_s)

    def get_dispatched_priority(self, qid):
        """Return the base priority (`0..3`) recorded for an active dispatched `qid`, or `None`."""
        if not qid:
            return None
        with self._cond:
            return self._dispatched_priorities.get(qid)

    def get(self):
        return self.get_entry()[1]

    def qsize(self):
        with self._cond:
            return len(self._entries)

    def empty(self):
        with self._cond:
            return not self._entries

    def is_idle(self):
        with self._cond:
            return (not self._entries) and (not self._dispatched)

    def task_done(self, qid=None):
        with self._cond:
            if qid is not None:
                self._dispatched_cancel_flags.pop(qid, None)
                self._dispatched_priorities.pop(qid, None)
                for idx, ent in enumerate(self._dispatched):
                    if ent["qid"] == qid:
                        del self._dispatched[idx]
                        self._persist_locked()
                        self._cond.notify_all()
                        return
                # Sentinel (__RELOAD__/__SHUTDOWN__) or stale qid: never pop an unrelated active task.
                self._cond.notify_all()
                return
            if self._dispatched:
                popped = self._dispatched.popleft()
                self._dispatched_cancel_flags.pop(popped["qid"], None)
                self._dispatched_priorities.pop(popped["qid"], None)
                self._persist_locked()
            self._cond.notify_all()

    def count_scope(self, scope_key):
        with self._cond:
            return sum(1 for ent in self._entries if self._item_scope(ent["item"]) == scope_key)

    def cancel_scope_and_mark_dispatched(self, scope_key):
        """Atomically remove pending items in `scope_key` and flag matching `_dispatched` items as cancelled."""
        removed = 0
        marked_dispatched = 0
        kept = collections.deque()
        with self._cond:
            while self._entries:
                ent = self._entries.popleft()
                if self._item_scope(ent["item"]) == scope_key:
                    removed += 1
                else:
                    kept.append(ent)
            self._entries = kept
            for dent in self._dispatched:
                if _is_same_scope_or_readonly_child(self._item_scope(dent["item"]), scope_key):
                    self._dispatched_cancel_flags[dent["qid"]] = "cancel"
                    marked_dispatched += 1
            if removed:
                self._persist_locked()
        return removed, marked_dispatched

    def cancel_scope(self, scope_key):
        removed = 0
        kept = collections.deque()
        with self._cond:
            while self._entries:
                ent = self._entries.popleft()
                if self._item_scope(ent["item"]) == scope_key:
                    removed += 1
                else:
                    kept.append(ent)
            self._entries = kept
            if removed:
                self._persist_locked()
        return removed

    def cancel_web_turn(self, turn_id):
        """Remove a queued `__WEB_TURN__` matching `turn_id` without disturbing any Telegram items."""
        removed = False
        kept = collections.deque()
        with self._cond:
            while self._entries:
                ent = self._entries.popleft()
                item = ent["item"]
                payload = item[3] if isinstance(item, tuple) and len(item) >= 4 else None
                if (
                    isinstance(payload, tuple)
                    and len(payload) == 2
                    and payload[0] == "__WEB_TURN__"
                    and isinstance(payload[1], dict)
                    and payload[1].get("turn_id") == turn_id
                ):
                    removed = True
                else:
                    kept.append(ent)
            self._entries = kept
        return removed

    def has_pending_web_turn(self, *, cid=None, worktree_id=None):
        """Non-blocking probe under `self._cond` ONLY for queued web turns targeting `cid` or `worktree_id`."""
        with self._cond:
            for ent in self._entries:
                item = ent["item"]
                payload = item[3] if isinstance(item, tuple) and len(item) >= 4 else None
                if (
                    isinstance(payload, tuple)
                    and len(payload) == 2
                    and payload[0] == "__WEB_TURN__"
                    and isinstance(payload[1], dict)
                ):
                    req = payload[1]
                    if cid and req.get("cid") == cid:
                        return True
                    wt = req.get("worktree_info")
                    if worktree_id and isinstance(wt, dict) and wt.get("worktree_id") == worktree_id:
                        return True
        return False

    def cancel_bus_job(self, job_id):
        """Remove a queued `__BUS_JOB__` matching `job_id` without disturbing Telegram items or other jobs."""
        removed = False
        kept = collections.deque()
        with self._cond:
            while self._entries:
                ent = self._entries.popleft()
                item = ent["item"]
                payload = item[3] if isinstance(item, tuple) and len(item) >= 4 else None
                if (
                    isinstance(payload, tuple)
                    and len(payload) == 2
                    and payload[0] == "__BUS_JOB__"
                    and str(payload[1] or "") == str(job_id)
                ):
                    removed = True
                else:
                    kept.append(ent)
            self._entries = kept
            if removed:
                self._persist_locked()
        return removed

    def prune_stale_live_browser_wakes(self, scope_key, session_gen, takeover_gen, *, remove_all_ack=False):
        """Remove queued stale live-browser takeover/handback wake items for `scope_key`."""
        removed = 0
        kept = collections.deque()
        with self._cond:
            while self._entries:
                ent = self._entries.popleft()
                item = ent["item"]
                drop = False
                if self._item_scope(item) == scope_key and isinstance(item, tuple) and len(item) >= 4:
                    payload = item[3]
                    if (
                        isinstance(payload, tuple)
                        and len(payload) == 2
                        and payload[0] == "__CHAT_TURN__"
                        and isinstance(payload[1], dict)
                    ):
                        meta = payload[1]
                        lb_kind = meta.get("lb_takeover_kind")
                        if lb_kind in ("takeover_ack", "handback"):
                            item_sgen = int(meta.get("lb_session_gen") or 0)
                            item_tgen = int(meta.get("lb_takeover_gen") or 0)
                            if remove_all_ack and lb_kind == "takeover_ack":
                                drop = True
                            elif item_sgen < session_gen or (item_sgen == session_gen and item_tgen < takeover_gen):
                                drop = True
                if drop:
                    removed += 1
                else:
                    kept.append(ent)
            self._entries = kept
            if removed:
                self._persist_locked()
        return removed

    def clear_all_and_mark_dispatched(self):
        """Atomically clear all pending items and flag all currently `_dispatched` items as cancelled."""
        marked_dispatched = 0
        with self._cond:
            removed = len(self._entries)
            self._entries.clear()
            for dent in self._dispatched:
                self._dispatched_cancel_flags[dent["qid"]] = "cancel"
                marked_dispatched += 1
            if removed:
                self._persist_locked()
        return removed, marked_dispatched

    def clear_all(self):
        with self._cond:
            removed = len(self._entries)
            self._entries.clear()
            if removed:
                self._persist_locked()
        return removed

    def restore_from_disk(self, *, ttl_sec=None, recovered_in_flight=None):
        """Load persisted items from disk in FIFO order, enforcing TTL, in-flight dedup, and bus job checks."""
        qpath = self._resolve_persist_path()
        if not qpath or not os.path.isfile(qpath):
            return {"restored": 0, "dropped_expired": 0, "dropped_dedup": 0, "dropped_invalid": 0, "routes": {}}

        lock_path = qpath + ".lock"
        os.makedirs(os.path.dirname(os.path.abspath(qpath)), exist_ok=True)
        raw_items = []
        lf_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        with os.fdopen(lf_fd, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_SH)
            try:
                with open(qpath, "r", encoding="utf-8", errors="replace") as rf:
                    data = json.load(rf)
                if isinstance(data, dict) and isinstance(data.get("items"), list):
                    raw_items = data["items"]
            except Exception:
                raw_items = []
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

        if not raw_items:
            return {"restored": 0, "dropped_expired": 0, "dropped_dedup": 0, "dropped_invalid": 0, "routes": {}}

        h = self._get_host()
        default_ttl = getattr(h, "QUEUE_TTL_SEC", 3600) if h is not None else 3600
        effective_ttl = default_ttl if ttl_sec is None else int(ttl_sec)
        bb = _host_bot_bus(host=h)
        now = time.time()
        in_flight_sigs = set()
        for sig in (recovered_in_flight or ()):
            if isinstance(sig, tuple) and len(sig) >= 2:
                in_flight_sigs.add((str(sig[0]), str(sig[1])))

        restored = 0
        dropped_expired = 0
        dropped_dedup = 0
        dropped_invalid = 0
        routes = {}  # (chat_id, thread_id) -> count

        with self._cond:
            now_mono = float(self._clock())
            for rec in raw_items:
                if not isinstance(rec, dict):
                    dropped_invalid += 1
                    continue
                raw_enq = rec.get("enqueued_at")
                try:
                    enq_at = float(raw_enq or 0.0) if not isinstance(raw_enq, bool) else 0.0
                except (TypeError, ValueError):
                    enq_at = 0.0
                if not math.isfinite(enq_at):
                    enq_at = 0.0
                if effective_ttl > 0 and (now - enq_at) > effective_ttl:
                    dropped_expired += 1
                    continue

                item = self._deserialize_record(rec, host=h)
                if item is None or self._is_control_sentinel(item):
                    dropped_invalid += 1
                    continue

                if rec.get("status") == "dispatched":
                    psig = self._prompt_signature(rec)
                    skey = str(rec.get("scope_key") or "")
                    cand_skeys = [skey]
                    if rec.get("kind") == "chat_turn" and isinstance(rec.get("payload"), dict):
                        pl = rec["payload"]
                        if pl.get("user_role") == "readonly":
                            uid = pl.get("user_id")
                            ro_skey = f"{skey}:ro:{uid if uid is not None else 'guest'}"
                            if ro_skey not in cand_skeys:
                                cand_skeys.insert(0, ro_skey)
                    if psig is not None:
                        matched_sig = next(((cs, psig) for cs in cand_skeys if (cs, psig) in in_flight_sigs), None)
                        if matched_sig is not None:
                            in_flight_sigs.discard(matched_sig)
                            dropped_dedup += 1
                            continue

                bus_job = None
                if rec.get("kind") == "bus_job":
                    jid = str(rec.get("payload") or "")
                    bus_job = bb.get_job(jid) if jid else None
                    if (
                        not isinstance(bus_job, dict)
                        or bus_job.get("status") != "queued"
                        or bool(bus_job.get("cancel_requested"))
                    ):
                        dropped_invalid += 1
                        continue

                kind = rec.get("kind")
                safe_fallback = PRIORITY_P3 if kind == "scheduled" else PRIORITY_P2
                if "priority" not in rec:
                    restored_prio = _infer_legacy_record_priority(rec)
                    if kind == "bus_job" and isinstance(bus_job, dict):
                        raw_job_pl = bus_job.get("priority_level")
                        if type(raw_job_pl) is int and raw_job_pl in (PRIORITY_P1, PRIORITY_P2, PRIORITY_P3):
                            restored_prio = raw_job_pl
                else:
                    raw_prio = rec.get("priority")
                    if type(raw_prio) is int and raw_prio in VALID_PRIORITIES:
                        if raw_prio == PRIORITY_P0 and not _is_item_p0_eligible(item):
                            _host_warn(
                                f"Persisted queue record {rec.get('qid')!r} ({kind}) attempted P0 escalation; degraded to P{safe_fallback}",
                                host=h,
                            )
                            restored_prio = safe_fallback
                        else:
                            restored_prio = raw_prio
                    else:
                        _host_warn(
                            f"Persisted queue record {rec.get('qid')!r} ({kind}) has invalid priority {raw_prio!r}; degraded to P{safe_fallback}",
                            host=h,
                        )
                        restored_prio = safe_fallback

                raw_seq = rec.get("seq")
                if "seq" in rec and type(raw_seq) is int:
                    restored_seq = raw_seq
                    if restored_seq > self._seq:
                        self._seq = restored_seq
                    if restored_seq < self._front_seq:
                        self._front_seq = restored_seq
                else:
                    restored_seq = self._next_seq_locked()

                eff_enq_at = enq_at or now
                elapsed = max(0.0, now - eff_enq_at) if enq_at > 0 else 0.0
                mono_enq = now_mono - elapsed
                raw_defer = rec.get("defer_count")
                defer_cnt = raw_defer if (type(raw_defer) is int and raw_defer >= 0) else 0

                self._entries.append(
                    {
                        "qid": str(rec.get("qid") or uuid.uuid4().hex[:12]),
                        "enqueued_at": eff_enq_at,
                        "mono_enqueued_at": mono_enq,
                        "priority": restored_prio,
                        "seq": restored_seq,
                        "not_before": 0.0,
                        "defer_count": defer_cnt,
                        "item": item,
                    }
                )
                restored += 1
                chat_id = item[0]
                thread_id = item[1]
                if chat_id and rec.get("kind") != "bus_job":
                    rkey = (chat_id, thread_id)
                    routes[rkey] = routes.get(rkey, 0) + 1

            self._persist_locked()

        return {
            "restored": restored,
            "dropped_expired": dropped_expired,
            "dropped_dedup": dropped_dedup,
            "dropped_invalid": dropped_invalid,
            "routes": routes,
        }


PersistentJobQueue = _JobQueue


def restore_persisted_queue(ttl_sec=None, recovered_in_flight=None, notify=True, *, queue_obj=None, host=None):
    """Restore queued tasks from QUEUE_FILE on startup and emit one summary notice per affected route."""
    h = _resolve_host(host)
    q = queue_obj if queue_obj is not None else (getattr(h, "job_q", None) if h is not None else None)
    if q is None:
        return {"restored": 0, "dropped_expired": 0, "dropped_dedup": 0, "dropped_invalid": 0, "routes": {}}
    summary = q.restore_from_disk(ttl_sec=ttl_sec, recovered_in_flight=recovered_in_flight)
    restored = summary["restored"]
    if restored or summary["dropped_expired"] or summary["dropped_dedup"] or summary["dropped_invalid"]:
        _host_log(
            "Queue recovery: restored=%d, expired=%d, dedup=%d, invalid=%d"
            % (restored, summary["dropped_expired"], summary["dropped_dedup"], summary["dropped_invalid"]),
            host=h,
        )
    send_fn = getattr(h, "send", None) if h is not None else None
    if notify and restored > 0 and callable(send_fn):
        for (chat_id, thread_id), cnt in summary["routes"].items():
            if not chat_id:
                continue
            if h is not None and hasattr(h, "list_agy_projects"):
                snap = _team_runtime.snapshot(h)
                if (chat_id, thread_id) in snap.configured_pairs:
                    continue
            try:
                send_fn(
                    chat_id,
                    f"🔄 <b>服务重启完成：</b>已按 FIFO 顺序自动恢复 <b>{cnt}</b> 条待处理排队任务，即将继续执行。",
                    parse_mode="HTML",
                    thread_id=thread_id,
                )
            except Exception as e:
                _host_log("restore_persisted_queue notify failed (%s): %r" % (chat_id, e), host=h)
    return summary


try:
    import team_mirror_runtime as _team_runtime
except ImportError:
    from bridge import team_mirror_runtime as _team_runtime

_JobQueue.put = _team_runtime.wrap_queue(_JobQueue.put)
_JobQueue.put_front = _team_runtime.wrap_queue(_JobQueue.put_front)
_JobQueue.put_front_and_mark_dispatched_preempt = _team_runtime.wrap_queue(_JobQueue.put_front_and_mark_dispatched_preempt)
_JobQueue.defer_item = _team_runtime.wrap_queue(_JobQueue.defer_item)

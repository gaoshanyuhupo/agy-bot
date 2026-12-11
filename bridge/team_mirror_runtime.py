"""Fail-closed Team mirror execution context shared by IPC, queue and Telegram.

Only immutable server-resolved context enters persistent jobs. Policy locks span
individual side effects, never a whole agent turn or asynchronous wait.
"""
from __future__ import annotations

import contextlib
import contextvars
import functools
import hashlib
import json
import os
import re
import stat
import uuid
import threading

try:
    import team_mirrors as policy
except ImportError:
    from bridge import team_mirrors as policy

_CURRENT = contextvars.ContextVar("team_mirror_execution", default=None)
_SEEN_PAIRS = {}
_SEEN_LOCK = threading.RLock()


class TeamAccessRevoked(PermissionError):
    """Safe, metadata-free denial propagated through existing worker cleanup."""


class SendOutcomeUnknown(RuntimeError):
    pass


def snapshot(host):
    bb = host.bot_bus
    root = bb._effective_bus_dir() if callable(getattr(bb, "_effective_bus_dir", None)) else bb.BUS_DIR
    snap = policy.load_team_mirrors(root, projects=lambda: policy.load_project_whitelist(host.PROJECTS_DIR))
    with _SEEN_LOCK:
        _SEEN_PAIRS.setdefault(root, set()).update(snap.configured_pairs)
    return snap


def current():
    ctx = _CURRENT.get()
    return dict(ctx) if ctx else None


@contextlib.contextmanager
def activate(ctx):
    token = _CURRENT.set(dict(ctx) if ctx else None)
    try:
        yield
    finally:
        _CURRENT.reset(token)


def _handle(host):
    return str(host._current_bot_handle() or "").lstrip("@").lower()


def make_context(binding, bot_key, user_id):
    return {"team_id": binding.team_id, "binding_generation": binding.generation,
            "chat_id": binding.chat_id, "thread_id": binding.thread_id,
            "bot_key": bot_key, "user_id": user_id,
            "project": binding.default_project, "workdir": binding.default_workdir}


@contextlib.contextmanager
def guard(host, ctx, *, chat_id=None, thread_id=None):
    if not isinstance(ctx, dict):
        raise TeamAccessRevoked("Team access revoked")
    snap = snapshot(host)
    with snap.guard(ctx.get("team_id"), ctx.get("bot_key"), ctx.get("user_id"), action="write") as binding:
        if (binding is None or binding.generation != ctx.get("binding_generation")
                or _handle(host) not in binding.members
                or binding.chat_id != ctx.get("chat_id") or binding.thread_id != ctx.get("thread_id")
                or binding.default_project != ctx.get("project") or binding.default_workdir != ctx.get("workdir")
                or binding.chat_id not in host.ALLOWED or not host._is_authorized(binding.chat_id)
                or (chat_id is not None and binding.chat_id != chat_id)
                or (thread_id is not None and binding.thread_id != thread_id)):
            raise TeamAccessRevoked("Team access revoked")
        yield binding


def for_pair(host, chat_id, thread_id, user_id):
    snap = snapshot(host)
    if not snap.readable:
        raise TeamAccessRevoked("Team access revoked")
    binding = snap.for_pair(chat_id, thread_id)
    if binding:
        ctx = make_context(binding, _handle(host), user_id)
        with guard(host, ctx):
            return ctx
    bb = host.bot_bus
    root = bb._effective_bus_dir() if callable(getattr(bb, "_effective_bus_dir", None)) else bb.BUS_DIR
    with _SEEN_LOCK:
        known = (chat_id, thread_id) in _SEEN_PAIRS.get(root, set())
    if known or (chat_id, thread_id) in snap.configured_pairs:
        raise TeamAccessRevoked("Team access revoked")
    return None


def reserve(host, ctx, stage, identity):
    """Durable at-most-once fence. Existing/ambiguous claims require reconciliation.

    Reservations intentionally survive process death; they are never auto-replayed.
    Content is not an identity, so identical distinct messages remain distinct.
    """
    if not identity:
        raise TeamAccessRevoked("Team message identity unavailable")
    bb = host.bot_bus
    root = bb._effective_bus_dir() if callable(getattr(bb, "_effective_bus_dir", None)) else bb.BUS_DIR
    key = [ctx["team_id"], ctx["binding_generation"], ctx["chat_id"], ctx["thread_id"],
           _handle(host), stage, identity]
    name = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest() + ".json"
    with guard(host, ctx):
        parent = policy._open_dir(root)
        try:
            try:
                os.mkdir("team_claims", mode=0o700, dir_fd=parent)
                os.fsync(parent)
            except FileExistsError:
                pass
            directory = os.open("team_claims", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            try:
                try:
                    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                except FileExistsError:
                    return False
                try:
                    os.write(fd, b'{"state":"reserved-reconciliation-on-crash"}\n')
                    os.fsync(fd)
                finally:
                    os.close(fd)
                os.fsync(directory)
            finally:
                os.close(directory)
        except (OSError, ValueError) as exc:
            raise TeamAccessRevoked("Team execution claim unavailable") from exc
        finally:
            os.close(parent)
    return True


def ipc_send(host, req):
    sipc = host.studio_ipc
    if (sipc._find_forbidden_ipc_key(req, sipc._FORBIDDEN_TG_GROUP_IPC_KEYS)
            or set(req) - sipc._ALLOWED_TG_GROUP_IPC_KEYS):
        return 400, {"ok": False, "error": "invalid Team request"}
    channel = req.get("channel")
    if not sipc.is_team_mirror_channel(channel):
        return 400, {"ok": False, "error": "invalid Team selector"}
    tid = channel.split(":", 1)[1]
    if req.get("team_id", tid) != tid or type(req.get("bot_key")) is not str:
        return 400, {"ok": False, "error": "invalid Team context"}
    if type(req.get("dispatch_turn", True)) is not bool or type(req.get("mirror_human_to_tg", True)) is not bool:
        return 400, {"ok": False, "error": "invalid Team flags"}
    relay = req.get("relay_sender") or ""
    dispatch = req.get("dispatch_turn", True)
    mirror = req.get("mirror_human_to_tg", True)
    if relay and (not sipc.is_valid_relay_sender(relay) or dispatch or not mirror):
        return 400, {"ok": False, "error": "invalid relay mode"}
    uid = req.get("user_id")
    if type(uid) is not int or uid <= 0:
        return 400, {"ok": False, "error": "invalid actor"}
    content = req.get("content")
    if type(content) is not str or not content.strip() or len(content.encode()) > sipc.MAX_TG_GROUP_CONTENT_BYTES:
        return 400, {"ok": False, "error": "invalid content"}
    snap = snapshot(host)
    binding = snap.for_team(tid)
    if binding is None:
        return 403, {"ok": False, "error": "Team access denied"}
    ctx = make_context(binding, req["bot_key"], uid)
    if req.get("binding_generation") != ctx["binding_generation"]:
        return 409, {"ok": False, "error": "Team binding changed"}
    if dispatch and not binding.execution_allowed():
        return 403, {"ok": False, "error": "Team execution defaults unavailable"}
    if req.get("project") and req["project"] != binding.default_project:
        return 400, {"ok": False, "error": "Team project mismatch"}
    text = sipc.neutralize_control_tags(content).strip()
    actor = sipc.neutralize_control_tags(re.sub(r"[\x00-\x1f\x7f]", " ", str(req.get("actor_username") or "")))[:48]
    mid = req.get("origin_msg_id", 0)
    if type(mid) is not int or mid < 0:
        return 400, {"ok": False, "error": "invalid message identity"}
    request_id = req.get("request_id")
    if request_id is not None and (type(request_id) is not str or re.fullmatch(r"[A-Za-z0-9_-]{1,128}", request_id) is None):
        return 400, {"ok": False, "error": "invalid request identity"}
    identity = ("ipc:" + request_id) if request_id else ("telegram:" + str(mid) if mid > 0 else None)
    ctx["turn_id"] = identity
    entry = None
    chain = ""
    try:
        with activate(ctx):
            if identity and not reserve(host, ctx, "ipc", identity):
                return 409, {"ok": False, "queued": False, "code": "reconciliation_required", "error": "Request already reserved; do not retry"}
            if mirror:
                label = f"🤖 [{relay}]" if relay else f"💬 [Web · {actor or 'user'}]"
                with guard(host, ctx):
                    mid = host.send(binding.chat_id, label + "\n" + text, thread_id=binding.thread_id,
                                    disable_web_page_preview=True)
                if not isinstance(mid, int) or mid <= 0:
                    return 502, {"ok": False, "queued": False, "mirrored_to_tg": False,
                                 "code": "reconciliation_required", "error": "Telegram outcome unknown; do not retry"}
                with guard(host, ctx):
                    entry = host.bot_bus.record_group_message(binding.chat_id, msg_id=mid, thread_id=binding.thread_id,
                            sender_handle=relay or actor, sender_role="worker" if relay else "human",
                            is_bot=bool(relay), text=text, source="federation" if relay else "web")
                    if not relay:
                        chain = host.bot_bus.mark_human_group_activity(binding.chat_id, thread_id=binding.thread_id, msg_id=mid) or ""
            if dispatch:
                meta = {"prompt": text, "origin_msg_id": mid, "mention_hop": 0, "chain_id": chain,
                        "user_role": "admin", "user_id": uid, "override_project": binding.default_project,
                        "override_workdir": binding.default_workdir, "team_context": ctx}
                skey = f"team_mirror:{tid}:{binding.generation}"
                item = (binding.chat_id, binding.thread_id, skey, ("__CHAT_TURN__", meta))
                with guard(host, ctx):
                    jq = host.job_queue
                    with jq.enqueue_priority(jq.PRIORITY_P0):
                        if req.get("priority") == "urgent":
                            host.job_q.put_front(item)
                        else:
                            host.job_q.put(item)
    except TeamAccessRevoked:
        return 403, {"ok": False, "queued": False, "error": "Team access revoked"}
    except SendOutcomeUnknown:
        return 502, {"ok": False, "queued": False, "mirrored_to_tg": False,
                     "code": "reconciliation_required", "error": "Telegram outcome unknown; do not retry"}
    return 202, {"ok": True, "queued": dispatch, "channel": channel, "mirrored_to_tg": mirror,
                 "origin_msg_id": mid, "seq": int((entry or {}).get("seq") or 0), "entry": entry,
                 "priority": req.get("priority", "normal"), "interrupted_current": False}


def wrap_enqueue(fn):
    @functools.wraps(fn)
    def wrapped(chat_id, prompt, *args, **kw):
        host = fn.__globals__["_BRIDGE_HOST"]
        tid = kw.get("thread_id", args[0] if args else None)
        ctx = current() or for_pair(host, chat_id, tid, kw.get("user_id"))
        if ctx:
            kw["scope_key"] = f"team_mirror:{ctx['team_id']}:{ctx['binding_generation']}"
            with activate(ctx), guard(host, ctx):
                return fn(chat_id, prompt, *args, **kw)
        return fn(chat_id, prompt, *args, **kw)
    return wrapped


def wrap_run(fn):
    @functools.wraps(fn)
    def wrapped(chat_id, prompt, *args, **kw):
        host = fn.__globals__["_BRIDGE_HOST"]
        ctx = kw.pop("team_context", None) or current()
        tid = kw.get("thread_id")
        if not ctx:
            candidate = for_pair(host, chat_id, tid, kw.get("user_id"))
            if candidate or str(kw.get("scope_key") or "").startswith("team_mirror:"):
                raise TeamAccessRevoked("Team execution context missing")
        if not ctx:
            return fn(chat_id, prompt, *args, **kw)
        with activate(ctx):
            with guard(host, ctx) as binding:
                if not binding.execution_allowed():
                    raise TeamAccessRevoked("Team execution defaults unavailable")
                kw["scope_key"] = f"team_mirror:{ctx['team_id']}:{ctx['binding_generation']}"
                kw["override_project"] = ctx["project"]
                kw["override_workdir"] = ctx["workdir"]
                kw["override_cid"] = None
                if not reserve(host, ctx, "execution", ctx.get("turn_id")):
                    raise TeamAccessRevoked("Team execution already reserved; reconciliation required")
            return fn(chat_id, prompt, *args, **kw)
    return wrapped


def wrap_queue(fn):
    @functools.wraps(fn)
    def wrapped(self, item, *args, **kw):
        host = self._get_host()
        if host is None or not hasattr(host, "list_agy_projects"):
            return fn(self, item, *args, **kw)
        if not (isinstance(item, tuple) and len(item) == 4):
            return fn(self, item, *args, **kw)
        cid, tid, skey, payload = item
        if isinstance(payload, tuple) and len(payload) == 2 and payload[0] == "__CHAT_TURN__" and isinstance(payload[1], dict):
            meta = dict(payload[1])
        elif isinstance(payload, str) and not payload.startswith("__"):
            meta = {"prompt": payload}
        else:
            return fn(self, item, *args, **kw)
        ctx = meta.get("team_context") or current()
        if not ctx:
            candidate = for_pair(host, cid, tid, meta.get("user_id"))
            if candidate:
                raise TeamAccessRevoked("Team queue context missing")
        if ctx:
            with guard(host, ctx):
                meta.update(team_context=ctx, override_project=ctx["project"], override_workdir=ctx["workdir"])
                item = (cid, tid, f"team_mirror:{ctx['team_id']}:{ctx['binding_generation']}", ("__CHAT_TURN__", meta))
                return fn(self, item, *args, **kw)
        return fn(self, item, *args, **kw)
    return wrapped


@contextlib.contextmanager
def effect(host, *, chat_id=None, thread_id=None, ctx=None):
    ctx = ctx or current()
    if ctx:
        if chat_id is not None and (ctx.get("chat_id") != chat_id or ctx.get("thread_id") != thread_id):
            raise TeamAccessRevoked("Team route mismatch")
        with activate(ctx), guard(host, ctx, chat_id=chat_id, thread_id=thread_id):
            yield
    else:
        yield


def _panel_command(host, msg):
    """Recognize only bare read-panel ingress, never atomic team mutations."""
    text = msg.get("text")
    if not isinstance(text, str):
        return None
    match = re.fullmatch(r"/(?:team|bots)(?:@([a-zA-Z0-9_]+))?(?:\s+(all))?\s*", text, re.IGNORECASE)
    if match is None or (match[1] and match[1].lower() != _handle(host)):
        return None
    return match[2] or ""


def wrap_ingress(fn):
    @functools.wraps(fn)
    def wrapped(msg, *args, **kw):
        host = fn.__globals__["_BRIDGE_HOST"]
        cid = msg.get("chat", {}).get("id")
        tid = host._extract_thread_id(msg)
        raw_tid = msg.get("message_thread_id")
        if type(raw_tid) is int and raw_tid > 0 and (msg.get("is_topic_message") or (msg.get("chat") or {}).get("is_forum")):
            tid = raw_tid
        uid = (msg.get("from") or {}).get("id")
        panel_rest = _panel_command(host, msg) if fn.__name__ == "handle_message" else None
        if panel_rest is not None:
            # Skip only the Team write-context guard; the ordinary ingress still
            # owns silent authorization, group routing, and command RBAC.
            with activate(None):
                return fn(msg, *args, **kw)
        try:
            existing = current()
            ctx = existing or for_pair(host, cid, tid, uid)
            if ctx and not existing:
                mid = msg.get("message_id")
                ctx["turn_id"] = "telegram:" + str(mid) if type(mid) is int and mid > 0 else None
            with activate(ctx):
                if ctx:
                    if not existing and not reserve(host, ctx, "ingress", ctx.get("turn_id")):
                        return None
                    with guard(host, ctx):
                        # Legacy upload/transcription paths use shared UPLOADDIR.
                        # Until adapted they must not write/read outside Team roots.
                        if fn.__name__ in {"handle_voice", "handle_media"}:
                            host.send(cid, "Team context: media uploads are not isolation-adapted and are unavailable.", thread_id=tid)
                            return None
                        # Capture immutable identity before any ledger/write/album work.
                        msg = dict(msg, _team_context=ctx)
                return fn(msg, *args, **kw)
        except TeamAccessRevoked:
            return None
    return wrapped


def check_current(host):
    ctx = current()
    if ctx:
        with guard(host, ctx):
            pass


def wrap_side_effect(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kw):
        host = fn.__globals__["_BRIDGE_HOST"]
        with effect(host):
            return fn(*args, **kw)
    return wrapped


def wrap_transport(fn):
    @functools.wraps(fn)
    def wrapped(*args, **kw):
        host = fn.__globals__["_h"]()
        ctx = kw.pop("_team_context", None) or current()
        cid = args[0] if args else kw.get("chat_id")
        tid = kw.get("thread_id")
        with effect(host, ctx=ctx, chat_id=cid, thread_id=tid):
            if ctx and fn.__name__ == "send_media_group":
                raise TeamAccessRevoked("Team media albums unavailable")
            if ctx and fn.__name__ == "send_file":
                path = args[1] if len(args) > 1 else kw.get("filepath")
                workspace_path(host, path)
                if kw.get("file_bytes") is None:
                    kw["file_bytes"] = workspace_bytes(host, path)
            return fn(*args, **kw)
    return wrapped



def workspace_root(host):
    ctx = current()
    with guard(host, ctx) as binding:
        if not binding.execution_allowed():
            raise TeamAccessRevoked("Team workspace unavailable")
        return binding.default_workdir


def workspace_path(host, name):
    root = workspace_root(host)
    if not isinstance(name, str) or "\x00" in name:
        raise TeamAccessRevoked("Team workspace path denied")
    target = os.path.join(root, name)
    try:
        policy._parts(target)
        if os.path.commonpath((root, target)) != root or os.path.realpath(target) != target:
            raise ValueError("unsafe path")
        fd = policy._open_dir(os.path.dirname(target))
        try:
            st = os.stat(os.path.basename(target), dir_fd=fd, follow_symlinks=False)
            if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                raise ValueError("not regular")
        finally:
            os.close(fd)
    except (OSError, ValueError, TypeError):
        raise TeamAccessRevoked("Team workspace path denied") from None
    return target


def workspace_bytes(host, name):
    """Guarded descriptor snapshot; transport never reopens a checked pathname."""
    with guard(host, current()):
        target = workspace_path(host, name)
        parent = policy._open_dir(os.path.dirname(target))
        try:
            fd = os.open(os.path.basename(target), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            with os.fdopen(fd, "rb") as stream:
                before = os.fstat(stream.fileno())
                if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > 50 * 1024 * 1024:
                    raise TeamAccessRevoked("Team workspace file denied")
                data = stream.read(50 * 1024 * 1024 + 1)
                after = os.fstat(stream.fileno())
                named = os.stat(os.path.basename(target), dir_fd=parent, follow_symlinks=False)
                if len(data) > 50 * 1024 * 1024 or policy._token(before) != policy._token(after) or policy._token(after) != policy._token(named):
                    raise TeamAccessRevoked("Team workspace file changed")
                workspace_root(host)
                return data
        finally:
            os.close(parent)


def workspace_files(host):
    """Bounded, descriptor-relative listing; never follows a workspace symlink."""
    with guard(host, current()):
        root = workspace_root(host)
        directory = policy._open_dir(root)
        entries = []
        remaining = 4096
        def visit(fd, prefix, depth):
            nonlocal remaining
            with os.scandir(fd) as scan:
                for entry in scan:
                    if remaining <= 0:
                        break
                    remaining -= 1
                    name = entry.name
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    rel = os.path.join(prefix, name) if prefix else name
                    if stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                        entries.append((rel, st.st_size))
                    elif stat.S_ISDIR(st.st_mode) and depth < 2 and name not in {
                            ".git", "node_modules", ".venv", "__pycache__"}:
                        child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                        try:
                            visit(child, rel, depth + 1)
                        finally:
                            os.close(child)
        try:
            visit(directory, "", 0)
            workspace_root(host)
            return entries
        except OSError:
            raise TeamAccessRevoked("Team workspace changed") from None
        finally:
            os.close(directory)


def wrap_command(fn, host=None):
    @functools.wraps(fn)
    def wrapped(*args, **kw):
        if fn.__name__ == "cmd_team":
            raw = kw.get("raw_rest", args[1] if len(args) > 1 else "")
            if isinstance(raw, str) and raw.strip().lower() in ("", "all"):
                # Panel code owns read policy, not the generic execution guard.
                with activate(None):
                    return fn(*args, **kw)
        ctx = current()
        if not ctx:
            return fn(*args, **kw)
        command_host = host if host is not None else fn.__globals__["_BRIDGE_HOST"]
        with guard(command_host, ctx):
            if fn.__name__ not in {"cmd_files", "cmd_get"}:
                command_host.send(ctx["chat_id"], "Team context: this command is not isolation-adapted and is unavailable.",
                          thread_id=ctx["thread_id"])
                return None
            try:
                return fn(*args, **kw)
            except OSError:
                raise TeamAccessRevoked("Team workspace changed") from None
    return wrapped


def _callback_directory(host):
    snap = snapshot(host)
    parent = policy._open_dir(snap.bus_dir)
    try:
        try:
            os.mkdir("team_callbacks", mode=0o700, dir_fd=parent)
            os.fsync(parent)
        except FileExistsError:
            pass
        return os.open("team_callbacks", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
    finally:
        os.close(parent)


def bind_callback_markup(host, markup):
    """Replace client payloads with durable opaque server-issued capabilities."""
    ctx = current()
    if not ctx or not isinstance(markup, dict):
        return markup
    result = json.loads(json.dumps(markup))
    rows = result.get("inline_keyboard", [])
    if (not isinstance(rows, list) or len(rows) > 64 or
            any(not isinstance(row, list) for row in rows) or sum(len(row) for row in rows) > 64):
        raise TeamAccessRevoked("Team callback markup unavailable")
    with guard(host, ctx):
        directory = _callback_directory(host)
        try:
            for row in result.get("inline_keyboard", []):
                for button in row:
                    data = button.get("callback_data")
                    if not isinstance(data, str):
                        continue
                    token = uuid.uuid4().hex
                    fd = os.open(token + ".json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                    with os.fdopen(fd, "w") as out:
                        json.dump({"context": ctx, "data": data}, out)
                        out.flush()
                        os.fsync(out.fileno())
                    button["callback_data"] = "tmcb:" + token
            os.fsync(directory)
        finally:
            os.close(directory)
    return result


@contextlib.contextmanager
def callback_context(host, cb):
    """Route by server policy, never by client Team/generation selectors.

    Only files/get are currently Team-adapted; all other inline actions deny.
    The cooperative policy lock spans this bounded callback, including state and
    answerCallbackQuery effects. Old/unissued buttons intentionally expire.
    """
    try:
        msg = cb.get("message") or {}
        cid = (msg.get("chat") or {}).get("id")
        tid = host._extract_thread_id(msg)
        raw_tid = msg.get("message_thread_id")
        if type(raw_tid) is int and raw_tid > 0 and (msg.get("is_topic_message") or (msg.get("chat") or {}).get("is_forum")):
            tid = raw_tid
        uid = (cb.get("from") or {}).get("id")
        ctx = for_pair(host, cid, tid, uid)
        if not ctx:
            if str(cb.get("data") or "").startswith("tmcb:"):
                raise TeamAccessRevoked("Team callback expired")
            yield cb
            return
        with activate(ctx), guard(host, ctx):
            data = cb.get("data")
            if not isinstance(data, str) or re.fullmatch(r"tmcb:[a-f0-9]{32}", data) is None:
                raise TeamAccessRevoked("Team callback expired")
            snap = snapshot(host)
            record, _ = policy._read(os.path.join(snap.bus_dir, "team_callbacks", data[5:] + ".json"))
            issued = record.get("context")
            if not isinstance(issued, dict) or any(issued.get(k) != ctx.get(k) for k in
                    ("team_id", "binding_generation", "chat_id", "thread_id")):
                raise TeamAccessRevoked("Team callback expired")
            action = record.get("data")
            if not isinstance(action, str) or not (action == "action:files" or action.startswith("get:")):
                raise TeamAccessRevoked("Team callback action unavailable")
            yield dict(cb, data=action)
    except (OSError, ValueError, TypeError) as exc:
        raise TeamAccessRevoked("Team callback denied") from exc

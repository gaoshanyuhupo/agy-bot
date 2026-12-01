#!/usr/bin/env python3
"""Unified Multi-IM ChannelManager, DM Pairing, Bounded Outbox & CLI (`bridge/channel_manager.py`).

Strictly flat standalone module (zero `import bridge`, zero import side effects,
Python 3.11+ stdlib + existing `requests` only).

Provides cross-cutting security and orchestration across all 9 IM channels
(Telegram, Generic Webhook, Discord Gateway, Slack Socket Mode, DingTalk Stream,
WeCom AI Bot WS, Personal WeChat `ilinkai`, Feishu/Lark WS + Webhook fallback,
and Email IMAP/SMTP):
- Fail-Closed `allow_from` / `allow_channels` RBAC (empty allowlist denies by default).
- Optional DM Pairing (`PairingStore`): CSPRNG `>=40-bit` entropy (default 50-bit),
  constant-time `hmac.compare_digest`, strict monotonic + wall-clock TTL, locked atomic
  single-use redemption, brute-force failure rate-limit & cooldown, and `O_NOFOLLOW` +
  `lstat` `0600` atomic persistence.
- Bounded LRU deduplication (`BoundedDedupCache`) with constant memory cap.
- Bounded Outbox async retry queue (`BoundedOutbox`) offloading slow outbound HTTP calls
  and retries without blocking WS heartbeats or `envelope_id`/`code=200` acks.
- Mandatory untrusted taint enforcement (`tainted=True`, `untrusted=True`,
  `trust_level="remote_untrusted"`), `format_untrusted_channel_message` tag sanitization,
  and non-Telegram channel-prefixed `scope_key` namespace isolation.
- Unified secret resolution via `channel_gateway.resolve_channel_secret` and zero-leak
  redacted `--check-config`, `--weixin-login`, and `pairing` CLI commands.
"""

from __future__ import annotations

import argparse
import asyncio
from collections import OrderedDict
import dataclasses
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sys
import threading
import time
from typing import Any, Awaitable, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

try:
    from . import bot_bus  # type: ignore[no-redef]
    from . import channel_adapter  # type: ignore[no-redef]
    from . import channel_gateway  # type: ignore[no-redef]
    from . import channel_runners  # type: ignore[no-redef]
except ImportError:
    _BRIDGE_DIR = Path(__file__).resolve().parent
    if str(_BRIDGE_DIR) not in sys.path:
        sys.path.insert(0, str(_BRIDGE_DIR))
    import bot_bus  # type: ignore[no-redef]
    import channel_adapter  # type: ignore[no-redef]
    import channel_gateway  # type: ignore[no-redef]
    import channel_runners  # type: ignore[no-redef]


SUPPORTED_CHANNEL_TYPES: FrozenSet[str] = frozenset(
    {
        "telegram",
        "webhook",
        "discord",
        "slack",
        "dingtalk",
        "wecom",
        "weixin",
        "feishu",
        "email",
    }
)

DEFAULT_DEDUP_CAPACITY = 2048
DEFAULT_OUTBOX_CAPACITY = 256
DEFAULT_PAIRING_TTL_SEC = 600.0
DEFAULT_PAIRING_CODE_LEN = 10  # 32^10 = 2^50 (50-bit CSPRNG entropy >= 40-bit minimum)
DEFAULT_PAIRING_MAX_FAILURES = 5
DEFAULT_PAIRING_FAILURE_WINDOW_SEC = 300.0
DEFAULT_PAIRING_COOLDOWN_SEC = 300.0
DEFAULT_PAIRING_TRACKER_CAPACITY = 2048

_PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # 32 unambiguous chars = 5 bits/char
_CHANNEL_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_NON_RETRYABLE_ERROR_PREFIXES: Tuple[str, ...] = (
    "ssrf_blocked:",
    "redirect_blocked_ssrf",
    "invalid_email_header:",
    "channel_not_found",
    "invalid_",
    "missing_",
)


# ---------------------------------------------------------------- Bounded LRU Dedup
class BoundedDedupCache:
    """Thread-safe bounded LRU deduplication cache with constant max capacity."""

    def __init__(self, max_size: int = DEFAULT_DEDUP_CAPACITY) -> None:
        if int(max_size) <= 0:
            raise ValueError("max_size must be > 0")
        self.max_size = int(max_size)
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, float] = OrderedDict()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def seen_or_add(self, channel_id: str, nonce: str, *, now: Optional[float] = None) -> bool:
        """Return True if `(channel_id, nonce)` was already seen; otherwise record and enforce cap."""
        clean_nonce = (nonce or "").strip()
        if not clean_nonce:
            return False
        key = f"{(channel_id or '').strip()}:{clean_nonce}"
        ts = float(time.time() if now is None else now)
        with self._lock:
            if key in self._entries:
                self._entries.move_to_end(key)
                return True
            self._entries[key] = ts
            while len(self._entries) > self.max_size:
                self._entries.popitem(last=False)
            return False


# ---------------------------------------------------------------- DM Pairing Store
@dataclasses.dataclass
class _PendingPairingCode:
    code_norm: str
    channel_id: str
    created_at: float
    expires_at: float
    created_mono: float
    ttl_sec: float


def pairing_code_entropy_bits(code_length: int = DEFAULT_PAIRING_CODE_LEN) -> float:
    """Return Shannon entropy in bits for a generated pairing code."""
    return float(code_length) * math.log2(len(_PAIRING_ALPHABET))


def _normalize_pairing_code(raw: str) -> str:
    return re.sub(r"[\s-]+", "", str(raw or "")).upper()


def _format_pairing_code(code_norm: str) -> str:
    if len(code_norm) == 10:
        return f"{code_norm[:5]}-{code_norm[5:]}"
    return code_norm


def _normalize_pairing_sender(sender_id: str, *, case_insensitive: bool = False) -> str:
    sid = (sender_id or "").strip()
    if not sid:
        return ""
    if case_insensitive or "@" in sid:
        return sid.lower()
    return sid


def _is_group_inbound(inbound: channel_adapter.InboundMessage) -> bool:
    """Return True if an inbound message originated from a group/supergroup/channel/guild."""
    meta = inbound.metadata if isinstance(inbound.metadata, Mapping) else {}
    if str(meta.get("guild_id") or "").strip():
        return True
    if str(meta.get("chattype") or "").strip().lower() in ("group", "supergroup", "channel"):
        return True
    if str(meta.get("chat_type") or "").strip().lower() in ("group", "supergroup", "channel"):
        return True
    if str(meta.get("channel_type") or "").strip().lower() in ("channel", "group", "mpim"):
        return True
    if str(meta.get("conversation_type") or "").strip() == "2":
        return True
    if bool(meta.get("is_group")):
        return True
    if (inbound.channel_type or "").strip().lower() == "telegram" and str(inbound.chat_id or "").strip().startswith("-"):
        return True
    return False


class PairingStore:
    """Thread-safe DM Pairing Code manager with CSPRNG >=40-bit entropy, constant-time
    `hmac.compare_digest`, monotonic+wall TTL, atomic single-use redemption, bounded brute-force
    rate-limit cooldown, and `O_NOFOLLOW`/`lstat` `0600` atomic persistence.
    """

    def __init__(
        self,
        *,
        state_path: Optional[Path | str] = None,
        code_length: int = DEFAULT_PAIRING_CODE_LEN,
        default_ttl_sec: float = DEFAULT_PAIRING_TTL_SEC,
        max_failures: int = DEFAULT_PAIRING_MAX_FAILURES,
        failure_window_sec: float = DEFAULT_PAIRING_FAILURE_WINDOW_SEC,
        cooldown_sec: float = DEFAULT_PAIRING_COOLDOWN_SEC,
        max_tracked_senders: int = DEFAULT_PAIRING_TRACKER_CAPACITY,
        clock_fn: Optional[Callable[[], float]] = None,
        mono_fn: Optional[Callable[[], float]] = None,
        forbidden_roots: Optional[Sequence[Path]] = None,
    ) -> None:
        if pairing_code_entropy_bits(code_length) < 40.0:
            raise ValueError("Pairing code length must provide at least 40 bits of entropy")
        self._state_path = (
            Path(os.path.expandvars(os.path.expanduser(str(state_path)))) if state_path else None
        )
        self._code_length = int(code_length)
        self._default_ttl_sec = max(1.0, float(default_ttl_sec))
        self._max_failures = max(1, int(max_failures))
        self._failure_window_sec = max(1.0, float(failure_window_sec))
        self._cooldown_sec = max(1.0, float(cooldown_sec))
        self._max_tracked_senders = max(1, int(max_tracked_senders))
        self._clock_fn = clock_fn or time.time
        self._mono_fn = mono_fn or time.monotonic
        if forbidden_roots is None:
            repo = channel_runners._default_repo_root()
            self._forbidden_roots: List[Path] = [repo] if repo is not None else []
        else:
            self._forbidden_roots = [Path(r) for r in forbidden_roots if r is not None]
        self._lock = threading.Lock()
        self._pending: List[_PendingPairingCode] = []
        self._approved: Dict[str, set[str]] = {}
        self._failures: OrderedDict[Tuple[str, str], List[float]] = OrderedDict()
        self._lockout_until: OrderedDict[Tuple[str, str], float] = OrderedDict()

        if self._state_path is not None:
            channel_runners._reject_symlink_path(self._state_path)
            channel_runners._reject_forbidden_roots(self._state_path, self._forbidden_roots)
            if os.path.lexists(self._state_path):
                self._load_unlocked()

    def _load_unlocked(self) -> None:
        if self._state_path is None:
            return
        data = channel_runners.read_json_secure(self._state_path)
        if not isinstance(data, dict):
            return
        wall_now = float(self._clock_fn())
        mono_now = float(self._mono_fn())
        raw_approved = data.get("approved") if isinstance(data.get("approved"), dict) else {}
        for cid, senders in raw_approved.items():
            if isinstance(senders, list):
                normalized = {_normalize_pairing_sender(str(s)) for s in senders if str(s).strip()}
                normalized.discard("")
                if normalized:
                    self._approved[str(cid)] = normalized
        raw_pending = data.get("pending") if isinstance(data.get("pending"), list) else []
        for item in raw_pending:
            if not isinstance(item, dict):
                continue
            code_norm = _normalize_pairing_code(str(item.get("code_norm") or ""))
            cid = str(item.get("channel_id") or "").strip()
            exp = float(item.get("expires_at") or 0.0)
            created = float(item.get("created_at") or wall_now)
            if code_norm and cid and exp > wall_now:
                rem = max(0.0, exp - wall_now)
                self._pending.append(
                    _PendingPairingCode(
                        code_norm=code_norm,
                        channel_id=cid,
                        created_at=created,
                        expires_at=exp,
                        created_mono=mono_now,
                        ttl_sec=rem,
                    )
                )

    def _save_unlocked(self) -> None:
        if self._state_path is None:
            return
        payload = {
            "version": 1,
            "approved": {cid: sorted(senders) for cid, senders in sorted(self._approved.items()) if senders},
            "pending": [
                {
                    "code_norm": rec.code_norm,
                    "channel_id": rec.channel_id,
                    "created_at": rec.created_at,
                    "expires_at": rec.expires_at,
                }
                for rec in self._pending
            ],
        }
        channel_runners.atomic_write_json_secure(
            self._state_path,
            payload,
            forbidden_roots=self._forbidden_roots,
        )

    def _prune_expired_unlocked(self) -> None:
        wall_now = float(self._clock_fn())
        mono_now = float(self._mono_fn())
        self._pending = [
            rec
            for rec in self._pending
            if (mono_now - rec.created_mono) <= rec.ttl_sec and wall_now <= rec.expires_at
        ]

    def _enforce_tracker_bounds_unlocked(self, mono_now: float) -> None:
        if len(self._lockout_until) > self._max_tracked_senders:
            expired_keys = [k for k, until in self._lockout_until.items() if mono_now >= until]
            for k in expired_keys:
                self._lockout_until.pop(k, None)
            while len(self._lockout_until) > self._max_tracked_senders:
                self._lockout_until.popitem(last=False)
        while len(self._failures) > self._max_tracked_senders:
            self._failures.popitem(last=False)

    def issue_code(self, channel_id: str, *, ttl_sec: Optional[float] = None) -> Dict[str, Any]:
        """Generate a single-use CSPRNG pairing code (`>=40-bit` entropy) for `channel_id`."""
        cid = (channel_id or "").strip()
        if not _CHANNEL_ID_RE.fullmatch(cid):
            raise ValueError(f"Invalid channel_id: {channel_id!r}")
        ttl = self._default_ttl_sec if ttl_sec is None else max(0.01, float(ttl_sec))
        raw_norm = "".join(secrets.choice(_PAIRING_ALPHABET) for _ in range(self._code_length))
        wall_now = float(self._clock_fn())
        mono_now = float(self._mono_fn())
        rec = _PendingPairingCode(
            code_norm=raw_norm,
            channel_id=cid,
            created_at=wall_now,
            expires_at=wall_now + ttl,
            created_mono=mono_now,
            ttl_sec=ttl,
        )
        with self._lock:
            self._prune_expired_unlocked()
            self._pending.append(rec)
            self._save_unlocked()
        return {
            "channel_id": cid,
            "code": _format_pairing_code(raw_norm),
            "entropy_bits": pairing_code_entropy_bits(self._code_length),
            "expires_at": rec.expires_at,
            "ttl_sec": ttl,
        }

    def redeem(
        self,
        channel_id: str,
        sender_id: str,
        provided_code: str,
        *,
        case_insensitive: bool = False,
    ) -> Tuple[bool, str]:
        """Atomically redeem a pairing code once for `(channel_id, sender_id)` with bounded cooldown protection."""
        cid = (channel_id or "").strip()
        sid = _normalize_pairing_sender(sender_id, case_insensitive=case_insensitive)
        if not cid or not sid:
            return False, "invalid_pairing_arguments"
        cand = _normalize_pairing_code(provided_code)
        if not cand:
            return False, "empty_pairing_code"

        key = (cid, sid)
        with self._lock:
            mono_now = float(self._mono_fn())
            locked_until = self._lockout_until.get(key)
            if locked_until is not None:
                if mono_now < locked_until:
                    self._lockout_until.move_to_end(key)
                    return False, "rate_limited_cooldown"
                self._lockout_until.pop(key, None)

            self._prune_expired_unlocked()
            matched_idx: Optional[int] = None
            cand_bytes = cand.encode("utf-8")
            # Constant-time scan across all active codes for this channel (no early timing leak)
            for idx, rec in enumerate(self._pending):
                if rec.channel_id != cid:
                    continue
                if hmac.compare_digest(rec.code_norm.encode("utf-8"), cand_bytes):
                    matched_idx = idx

            if matched_idx is None:
                hist = [t for t in self._failures.get(key, []) if (mono_now - t) <= self._failure_window_sec]
                hist.append(mono_now)
                if len(hist) >= self._max_failures:
                    self._lockout_until[key] = mono_now + self._cooldown_sec
                    self._lockout_until.move_to_end(key)
                    self._failures.pop(key, None)
                    self._enforce_tracker_bounds_unlocked(mono_now)
                    return False, "rate_limited_cooldown"
                self._failures[key] = hist
                self._failures.move_to_end(key)
                self._enforce_tracker_bounds_unlocked(mono_now)
                return False, "invalid_or_expired_code"

            # Atomic single-use consumption
            self._pending.pop(matched_idx)
            self._approved.setdefault(cid, set()).add(sid)
            self._failures.pop(key, None)
            self._lockout_until.pop(key, None)
            self._save_unlocked()
            return True, "approved"

    def is_approved(self, channel_id: str, sender_id: str, *, case_insensitive: bool = False) -> bool:
        cid = (channel_id or "").strip()
        sid = _normalize_pairing_sender(sender_id, case_insensitive=case_insensitive)
        if not cid or not sid:
            return False
        with self._lock:
            approved = self._approved.get(cid, set())
            if sid in approved:
                return True
            if case_insensitive:
                return any(s.lower() == sid for s in approved)
            return False

    def revoke_sender(self, channel_id: str, sender_id: str, *, case_insensitive: bool = False) -> bool:
        cid = (channel_id or "").strip()
        sid = _normalize_pairing_sender(sender_id, case_insensitive=case_insensitive)
        if not cid or not sid:
            return False
        with self._lock:
            s = self._approved.get(cid)
            if not s:
                return False
            removed = False
            if sid in s:
                s.discard(sid)
                removed = True
            elif case_insensitive:
                matches = [x for x in s if x.lower() == sid]
                for m in matches:
                    s.discard(m)
                    removed = True
            if not removed:
                return False
            if not s:
                self._approved.pop(cid, None)
            self._save_unlocked()
            return True

    def list_state(self, *, channel_id: Optional[str] = None) -> Dict[str, Any]:
        """Return sanitized pairing status (NEVER exposes plaintext pending codes)."""
        want = (channel_id or "").strip()
        with self._lock:
            self._prune_expired_unlocked()
            pending_counts: Dict[str, int] = {}
            for rec in self._pending:
                if want and rec.channel_id != want:
                    continue
                pending_counts[rec.channel_id] = pending_counts.get(rec.channel_id, 0) + 1
            approved_map = {
                cid: sorted(senders)
                for cid, senders in sorted(self._approved.items())
                if (not want or cid == want) and senders
            }
            return {
                "pending_codes_count": pending_counts,
                "approved_senders": approved_map,
            }


# ---------------------------------------------------------------- Bounded Outbox Retry Queue
@dataclasses.dataclass
class OutboxItem:
    channel_id: str
    message: channel_adapter.OutboundMessage
    max_retries: int = 3
    attempts: int = 0


class BoundedOutbox:
    """Bounded async outbound delivery & retry queue that never blocks WS heartbeats or acks."""

    def __init__(
        self,
        *,
        deliver_fn: Callable[[str, channel_adapter.OutboundMessage], Awaitable[channel_adapter.SendResult]],
        max_size: int = DEFAULT_OUTBOX_CAPACITY,
        backoff_base: float = 0.5,
        backoff_max: float = 30.0,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        secrets_provider: Optional[Callable[[str], Sequence[str]]] = None,
    ) -> None:
        if int(max_size) <= 0:
            raise ValueError("outbox max_size must be > 0")
        self._deliver_fn = deliver_fn
        self.max_size = int(max_size)
        self._backoff_base = float(backoff_base)
        self._backoff_max = float(backoff_max)
        self._sleep_fn = sleep_fn or asyncio.sleep
        self._rng = rng
        self._secrets_provider = secrets_provider
        self._queue: Optional[asyncio.Queue[OutboxItem]] = None
        self._worker_task: Optional[asyncio.Task[Any]] = None
        self._running = False
        self.delivered_count = 0
        self.failed_count = 0
        self.retried_count = 0
        self.dropped_full_count = 0

    def _ensure_queue(self) -> asyncio.Queue[OutboxItem]:
        if self._queue is None:
            self._queue = asyncio.Queue(maxsize=self.max_size)
        return self._queue

    def qsize(self) -> int:
        return self._queue.qsize() if self._queue is not None else 0

    def enqueue(
        self,
        channel_id: str,
        message: channel_adapter.OutboundMessage,
        *,
        max_retries: int = 3,
    ) -> Tuple[bool, str]:
        q = self._ensure_queue()
        item = OutboxItem(channel_id=channel_id, message=message, max_retries=max(0, int(max_retries)))
        try:
            q.put_nowait(item)
            return True, "queued"
        except asyncio.QueueFull:
            self.dropped_full_count += 1
            return False, "outbox_full"

    def _is_retryable(self, err: str) -> bool:
        s = (err or "").strip()
        return not any(s.startswith(pref) for pref in _NON_RETRYABLE_ERROR_PREFIXES)

    def _secrets_for(self, channel_id: str) -> Sequence[str]:
        if self._secrets_provider is None:
            return ()
        try:
            vals = self._secrets_provider(channel_id)
            return tuple(str(v) for v in vals if v)
        except Exception:
            return ()

    async def process_one(self, item: OutboxItem) -> channel_adapter.SendResult:
        secrets_mask = self._secrets_for(item.channel_id)
        while True:
            item.attempts += 1
            try:
                res = await self._deliver_fn(item.channel_id, item.message)
            except Exception as exc:
                res = channel_adapter.SendResult(
                    ok=False,
                    error=channel_adapter.redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_mask),
                )
            if not res.ok and res.error:
                res.error = channel_adapter.redact_secret_text(res.error, secrets_mask)
            if res.ok:
                self.delivered_count += 1
                return res
            if item.attempts > item.max_retries or not self._is_retryable(res.error):
                self.failed_count += 1
                return res
            self.retried_count += 1
            delay = channel_runners.compute_backoff_delay(
                item.attempts - 1,
                base=self._backoff_base,
                max_delay=self._backoff_max,
                rng=self._rng,
            )
            await self._sleep_fn(delay)

    async def _worker_loop(self) -> None:
        q = self._ensure_queue()
        while self._running:
            try:
                item = await asyncio.wait_for(q.get(), timeout=0.2)
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                break
            try:
                await self.process_one(item)
            finally:
                q.task_done()

    async def start(self) -> None:
        if self._running:
            return
        self._ensure_queue()
        self._running = True
        self._worker_task = asyncio.create_task(self._worker_loop())

    async def drain(self, timeout: float = 5.0) -> None:
        q = self._queue
        if q is None:
            return
        await asyncio.wait_for(q.join(), timeout=timeout)

    async def stop(self) -> None:
        self._running = False
        if self._worker_task is not None:
            self._worker_task.cancel()
            try:
                await self._worker_task
            except asyncio.CancelledError:
                pass
            self._worker_task = None


# ---------------------------------------------------------------- Unified ChannelManager
@dataclasses.dataclass(frozen=True)
class ChannelPolicy:
    """Per-channel RBAC allowlist, pairing toggle, and bot_bus handoff target."""

    channel_id: str
    channel_type: str
    allow_from: FrozenSet[str] = frozenset()
    allow_channels: FrozenSet[str] = frozenset()
    dm_pairing_enabled: bool = False
    notify_bot: str = ""
    chat_id: int = 0
    thread_id: Optional[int] = None
    enabled: bool = True


class ChannelManager:
    """Unified multi-IM ChannelManager coordinating all outbound runners & webhook adapters."""

    def __init__(
        self,
        *,
        dedup_capacity: int = DEFAULT_DEDUP_CAPACITY,
        outbox_capacity: int = DEFAULT_OUTBOX_CAPACITY,
        pairing_store: Optional[PairingStore] = None,
        dispatch_fn: Optional[Callable[..., Any]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
    ) -> None:
        self._lock = threading.Lock()
        self._policies: Dict[str, ChannelPolicy] = {}
        self._runners: Dict[str, channel_runners.BaseChannelRunner] = {}
        self._adapters: Dict[str, channel_adapter.ChannelAdapter] = {}
        self.dedup = BoundedDedupCache(max_size=dedup_capacity)
        self.pairing_store = pairing_store or PairingStore()
        self.dispatch_fn = dispatch_fn
        self._clock_fn = clock_fn or time.time
        self.outbox = BoundedOutbox(
            deliver_fn=self._deliver_outbound_async,
            max_size=outbox_capacity,
            sleep_fn=sleep_fn,
            rng=rng,
            secrets_provider=self._secrets_for_channel,
        )
        self._runner_tasks: Dict[str, asyncio.Task[Any]] = {}

    def _secrets_for_channel(self, channel_id: str) -> Sequence[str]:
        collected: List[str] = []
        runner = self.get_runner(channel_id)
        if runner is not None:
            for s in runner._secrets_to_mask():
                if s:
                    collected.append(str(s))
        adapter = self.get_adapter(channel_id)
        if adapter is not None:
            for attr in ("_webhook_secret", "_encrypt_key", "_tenant_access_token", "_signing_secret", "_bot_token"):
                val = getattr(adapter, attr, None)
                if isinstance(val, (bytes, bytearray)):
                    decoded = val.decode("utf-8", errors="ignore").strip()
                    if decoded:
                        collected.append(decoded)
                elif isinstance(val, str) and val.strip():
                    collected.append(val.strip())
        return tuple(collected)

    def register_channel(
        self,
        policy: ChannelPolicy,
        *,
        runner: Optional[channel_runners.BaseChannelRunner] = None,
        adapter: Optional[channel_adapter.ChannelAdapter] = None,
    ) -> None:
        cid = (policy.channel_id or "").strip()
        if not _CHANNEL_ID_RE.fullmatch(cid):
            raise ValueError(f"Invalid channel_id: {policy.channel_id!r}")
        if runner is None and adapter is None:
            raise ValueError("register_channel requires a runner or adapter")
        if runner is not None:
            runner.on_inbound = self.handle_inbound
        with self._lock:
            self._policies[cid] = policy
            if runner is not None:
                self._runners[cid] = runner
            if adapter is not None:
                self._adapters[cid] = adapter

    def list_channels(self) -> List[str]:
        with self._lock:
            return sorted(self._policies.keys())

    def get_policy(self, channel_id: str) -> Optional[ChannelPolicy]:
        with self._lock:
            return self._policies.get((channel_id or "").strip())

    def get_runner(self, channel_id: str) -> Optional[channel_runners.BaseChannelRunner]:
        with self._lock:
            return self._runners.get((channel_id or "").strip())

    def get_adapter(self, channel_id: str) -> Optional[channel_adapter.ChannelAdapter]:
        with self._lock:
            return self._adapters.get((channel_id or "").strip())

    def _normalize_scope_isolation(
        self,
        policy: ChannelPolicy,
        inbound: channel_adapter.InboundMessage,
    ) -> str:
        """Guarantee non-Telegram channels always have a channel-type prefixed `scope_key`."""
        ctype = (policy.channel_type or inbound.channel_type or "unknown").strip().lower()
        if ctype == "telegram":
            return inbound.scope_key or str(inbound.chat_id)
        prefix = f"{ctype}:"
        cur = (inbound.scope_key or "").strip()
        if cur.startswith(prefix) and len(cur) > len(prefix):
            return cur
        safe_chat = channel_adapter._normalize_scope_segment(inbound.chat_id, default="unknown")
        if inbound.thread_id and str(inbound.thread_id).strip():
            safe_th = channel_adapter._normalize_scope_segment(inbound.thread_id)
            return f"{ctype}:{safe_chat}:{safe_th}"
        return f"{ctype}:{safe_chat}"

    def is_authorized(self, policy: ChannelPolicy, inbound: channel_adapter.InboundMessage) -> Tuple[bool, str]:
        """Fail-Closed RBAC check across `allow_from`, `allow_channels`, and optional `PairingStore`."""
        sender_raw = (inbound.sender_id or "").strip()
        is_email = policy.channel_type == "email"
        sender = sender_raw.lower() if is_email else sender_raw
        allow_from = (
            frozenset(x.lower() for x in policy.allow_from)
            if is_email
            else policy.allow_from
        )
        paired_ok = bool(
            policy.dm_pairing_enabled
            and sender
            and self.pairing_store.is_approved(policy.channel_id, sender, case_insensitive=is_email)
        )

        if not allow_from and not policy.allow_channels:
            if paired_ok:
                return True, "ok_paired"
            return False, "rbac_allowlist_unconfigured"

        if policy.allow_channels:
            cid = (inbound.chat_id or "").strip()
            if not cid or cid not in policy.allow_channels:
                return False, "channel_not_allowed"

        if allow_from:
            if not sender or (sender not in allow_from and not paired_ok):
                return False, "sender_not_allowed"

        return True, "ok"

    def handle_inbound(self, inbound: channel_adapter.InboundMessage) -> Dict[str, Any]:
        """Unified fail-closed inbound pipeline: policy -> scope -> taint -> pairing -> RBAC -> dedup -> bot_bus."""
        cid = (inbound.channel_id or "").strip()
        policy = self.get_policy(cid)
        if policy is None or not policy.enabled:
            return {"ok": False, "error": "channel_not_found", "dispatched": False}

        # 1. Mandatory channel-prefixed scope_key isolation for non-Telegram channels
        inbound.scope_key = self._normalize_scope_isolation(policy, inbound)

        # 2. Unconditional untrusted taint enforcement (overrides any caller/attacker values)
        inbound.tainted = True
        inbound.untrusted = True
        inbound.trust_level = "remote_untrusted"

        # 3. Optional DM Pairing self-redemption (`/pair <CODE>`) - DM-only & channel-allowlist gated
        sender_raw = (inbound.sender_id or "").strip()
        is_email = policy.channel_type == "email"
        sender_key = sender_raw.lower() if is_email else sender_raw
        text_stripped = (inbound.text or "").strip()
        if policy.dm_pairing_enabled and text_stripped.lower().startswith("/pair "):
            if _is_group_inbound(inbound):
                return {
                    "ok": False,
                    "pairing": True,
                    "error": "pairing_group_chat_forbidden",
                    "reason": "pairing_group_chat_forbidden",
                    "dispatched": False,
                }
            if policy.allow_channels:
                in_chat_id = (inbound.chat_id or "").strip()
                if not in_chat_id or in_chat_id not in policy.allow_channels:
                    return {
                        "ok": False,
                        "pairing": True,
                        "error": "channel_not_allowed",
                        "reason": "channel_not_allowed",
                        "dispatched": False,
                    }
            code_arg = text_stripped.split(None, 1)[1].strip()
            ok_p, reason_p = self.pairing_store.redeem(cid, sender_key, code_arg, case_insensitive=is_email)
            return {
                "ok": ok_p,
                "pairing": True,
                "reason": reason_p,
                "dispatched": False,
            }

        # 4. Fail-Closed RBAC check BEFORE dedup (prevents unauthenticated nonce eviction DoS)
        auth_ok, auth_reason = self.is_authorized(policy, inbound)
        if not auth_ok:
            return {"ok": False, "error": auth_reason, "dispatched": False}

        # 5. Bounded LRU deduplication (authorized messages only)
        if inbound.nonce and self.dedup.seen_or_add(cid, inbound.nonce, now=float(self._clock_fn())):
            return {"ok": True, "duplicate": True, "dispatched": False}

        # 6. Sanitize & wrap as untrusted external data
        wrapped_text = channel_gateway.format_untrusted_channel_message(inbound)

        if policy.notify_bot and policy.chat_id:
            fn = self.dispatch_fn or bot_bus.enqueue_scheduled_handoff
            safe_ch = channel_gateway.sanitize_channel_identifier(cid, default="channel", limit=40)
            safe_scope = channel_gateway.sanitize_channel_identifier(inbound.scope_key, default="scope", limit=60)
            res = fn(
                f"channel_{safe_ch}",
                policy.notify_bot,
                chat_id=policy.chat_id,
                thread_id=policy.thread_id,
                task_id=f"ch:{safe_ch}:{safe_scope}"[:100],
                task_name=f"channel:{policy.channel_type}:{safe_ch}"[:120],
                text_excerpt=wrapped_text[:800],
                tainted=True,
                untrusted=True,
                trust_level="remote_untrusted",
                channel_id=cid,
                scope_key=inbound.scope_key,
            )
            enqueued = bool(res.get("enqueued", True)) if isinstance(res, dict) else True
            return {
                "ok": True,
                "channel_id": cid,
                "channel_type": policy.channel_type,
                "scope_key": inbound.scope_key,
                "tainted": True,
                "untrusted": True,
                "trust_level": "remote_untrusted",
                "wrapped_text": wrapped_text,
                "dispatched": enqueued,
                "dispatch_result": res,
            }

        return {
            "ok": True,
            "channel_id": cid,
            "channel_type": policy.channel_type,
            "scope_key": inbound.scope_key,
            "tainted": True,
            "untrusted": True,
            "trust_level": "remote_untrusted",
            "wrapped_text": wrapped_text,
            "dispatched": False,
            "reason": "notify_target_unconfigured",
        }

    def send_reply(self, channel_id: str, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        runner = self.get_runner(channel_id)
        if runner is not None:
            return runner.send_message(msg)
        adapter = self.get_adapter(channel_id)
        if adapter is not None:
            return adapter.send_message(msg)
        return channel_adapter.SendResult(ok=False, error="channel_not_found")

    async def _deliver_outbound_async(
        self,
        channel_id: str,
        msg: channel_adapter.OutboundMessage,
    ) -> channel_adapter.SendResult:
        runner = self.get_runner(channel_id)
        if runner is not None:
            return await runner.send_message_async(msg)
        adapter = self.get_adapter(channel_id)
        if adapter is not None:
            return await asyncio.to_thread(adapter.send_message, msg)
        return channel_adapter.SendResult(ok=False, error="channel_not_found")

    def enqueue_reply(
        self,
        channel_id: str,
        msg: channel_adapter.OutboundMessage,
        *,
        max_retries: int = 3,
    ) -> Tuple[bool, str]:
        """Non-blocking enqueue into the bounded Outbox retry queue."""
        if self.get_policy(channel_id) is None:
            return False, "channel_not_found"
        return self.outbox.enqueue(channel_id, msg, max_retries=max_retries)

    async def start_all(self) -> None:
        await self.outbox.start()
        with self._lock:
            runners = list(self._runners.items())
        for cid, runner in runners:
            if cid not in self._runner_tasks:
                self._runner_tasks[cid] = asyncio.create_task(runner.start())

    async def stop_all(self) -> None:
        with self._lock:
            runners = list(self._runners.values())
        for runner in runners:
            try:
                await runner.stop()
            except Exception:
                pass
        tasks = list(self._runner_tasks.values())
        self._runner_tasks.clear()
        for t in tasks:
            t.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        await self.outbox.stop()


# ---------------------------------------------------------------- Config Loader & Secret Resolution
def _resolve_field_secret(
    entry: Mapping[str, Any],
    prefix: str,
    *,
    env_map: Mapping[str, str],
    resolved_secrets: List[str],
    fallback_prefix: Optional[str] = None,
) -> str:
    """Resolve a named secret field strictly via `channel_gateway.resolve_channel_secret`."""
    candidates = [prefix]
    if fallback_prefix:
        candidates.append(fallback_prefix)
    for pref in candidates:
        allow_bare_bao = pref == "secret" or (fallback_prefix == "secret" and pref == prefix)
        bao_ref_val = entry.get(f"{pref}_bao_ref")
        bao_field_val = entry.get(f"{pref}_bao_field")
        if allow_bare_bao and bao_ref_val in (None, ""):
            bao_ref_val = entry.get("bao_ref")
        if bao_field_val in (None, ""):
            bao_field_val = entry.get("bao_field")
        has_any = any(
            v not in (None, "")
            for v in (
                entry.get(pref),
                entry.get(f"{pref}_env"),
                entry.get(f"{pref}_file"),
                bao_ref_val,
            )
        )
        if not has_any:
            continue
        val = channel_gateway.resolve_channel_secret(
            explicit_secret=entry.get(pref),
            env_var=entry.get(f"{pref}_env"),
            secret_file=entry.get(f"{pref}_file"),
            bao_ref=bao_ref_val,
            bao_field=bao_field_val,
            env=env_map,
        )
        if val:
            resolved_secrets.append(val)
        return val
    return ""


def _normalize_allow_set(entry: Mapping[str, Any], *keys: str) -> FrozenSet[str]:
    merged: set[str] = set()
    for k in keys:
        merged.update(channel_gateway._normalize_str_set(entry.get(k)))
    return frozenset(merged)


def build_manager_from_config(
    config: Mapping[str, Any],
    *,
    env: Optional[Mapping[str, str]] = None,
    find_spec_fn: Optional[Callable[[str], Any]] = None,
    dispatch_fn: Optional[Callable[..., Any]] = None,
) -> Tuple[ChannelManager, Dict[str, Dict[str, Any]], List[str]]:
    """Build a configured `ChannelManager` + sanitized channel report + redacted error list."""
    env_map = env if env is not None else os.environ
    channels_cfg = config.get("channels")
    if not isinstance(channels_cfg, dict) or not channels_cfg:
        return ChannelManager(dispatch_fn=dispatch_fn), {}, ["config must define a non-empty 'channels' object"]

    pairing_cfg = config.get("pairing") if isinstance(config.get("pairing"), dict) else {}
    pairing_store = PairingStore(
        state_path=pairing_cfg.get("state_file"),
        default_ttl_sec=float(pairing_cfg.get("ttl_sec") or DEFAULT_PAIRING_TTL_SEC),
        max_failures=int(pairing_cfg.get("max_failures") or DEFAULT_PAIRING_MAX_FAILURES),
        cooldown_sec=float(pairing_cfg.get("cooldown_sec") or DEFAULT_PAIRING_COOLDOWN_SEC),
    )

    dedup_cap = int(config.get("dedup_capacity") or DEFAULT_DEDUP_CAPACITY)
    outbox_cap = int(config.get("outbox_capacity") or DEFAULT_OUTBOX_CAPACITY)
    manager = ChannelManager(
        dedup_capacity=dedup_cap,
        outbox_capacity=outbox_cap,
        pairing_store=pairing_store,
        dispatch_fn=dispatch_fn,
    )

    aiohttp_ok = channel_runners.has_aiohttp(find_spec_fn)
    lark_ok = channel_runners.has_lark_oapi(find_spec_fn)
    report: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    resolved_secrets: List[str] = []

    def _add_error(ch_id: str, msg: str) -> None:
        safe = channel_adapter.redact_secret_text(msg, resolved_secrets)
        errors.append(f"channel '{ch_id}': {safe}")

    for ch_id, entry in channels_cfg.items():
        if not isinstance(entry, dict):
            errors.append(f"channel '{ch_id}': invalid entry")
            continue
        if entry.get("enabled", True) is False:
            continue
        if not _CHANNEL_ID_RE.fullmatch(str(ch_id)):
            errors.append(f"channel '{ch_id}': invalid channel_id format")
            continue

        ctype = str(entry.get("type") or "").strip().lower()
        if ctype not in SUPPORTED_CHANNEL_TYPES:
            errors.append(f"channel '{ch_id}': unsupported type '{ctype}'")
            continue

        try:
            parsed_chat_id = channel_gateway._parse_config_int(
                entry.get("chat_id"),
                field_name="chat_id",
                allow_none=False,
                default=0,
            )
            parsed_thread_id = channel_gateway._parse_config_int(
                entry.get("thread_id"),
                field_name="thread_id",
                allow_none=True,
                default=None,
            )
        except ValueError as exc:
            _add_error(ch_id, str(exc))
            continue

        allow_from = _normalize_allow_set(entry, "allow_from", "allowed_senders")
        allow_channels = _normalize_allow_set(entry, "allow_channels", "allowed_channels")
        dm_pairing = bool(entry.get("dm_pairing_enabled", False))
        policy = ChannelPolicy(
            channel_id=ch_id,
            channel_type=ctype,
            allow_from=allow_from,
            allow_channels=allow_channels,
            dm_pairing_enabled=dm_pairing,
            notify_bot=str(entry.get("notify_bot") or "").strip(),
            chat_id=int(parsed_chat_id or 0),
            thread_id=parsed_thread_id,
            enabled=True,
        )

        runner: Optional[channel_runners.BaseChannelRunner] = None
        adapter: Optional[channel_adapter.ChannelAdapter] = None
        transport = "outbound"
        optional_deps_ok = True
        install_hint = ""

        try:
            if ctype == "discord":
                transport = "ws_gateway"
                bot_tok = _resolve_field_secret(entry, "bot_token", env_map=env_map, resolved_secrets=resolved_secrets, fallback_prefix="secret")
                if not bot_tok:
                    _add_error(ch_id, "missing discord bot_token (fail-closed)")
                    continue
                runner = channel_runners.DiscordGatewayRunner(
                    channel_id=ch_id,
                    bot_token=bot_tok,
                    gateway_url=str(entry.get("gateway_url") or channel_runners._DISCORD_GATEWAY_URL),
                    intents=int(entry.get("intents") or 37377),
                )
                if not aiohttp_ok:
                    optional_deps_ok = False
                    install_hint = channel_runners.AIOHTTP_INSTALL_HINT
            elif ctype == "slack":
                transport = "socket_mode"
                app_tok = _resolve_field_secret(entry, "app_token", env_map=env_map, resolved_secrets=resolved_secrets)
                bot_tok = _resolve_field_secret(entry, "bot_token", env_map=env_map, resolved_secrets=resolved_secrets)
                if not app_tok:
                    _add_error(ch_id, "missing slack app_token (fail-closed)")
                    continue
                runner = channel_runners.SlackSocketModeRunner(
                    channel_id=ch_id,
                    app_token=app_tok,
                    bot_token=bot_tok,
                    bot_user_id=str(entry.get("bot_user_id") or ""),
                )
                if not aiohttp_ok:
                    optional_deps_ok = False
                    install_hint = channel_runners.AIOHTTP_INSTALL_HINT
            elif ctype == "dingtalk":
                transport = "stream_ws"
                client_id = str(entry.get("client_id") or "").strip()
                client_secret = _resolve_field_secret(entry, "client_secret", env_map=env_map, resolved_secrets=resolved_secrets, fallback_prefix="secret")
                if not client_id or not client_secret:
                    _add_error(ch_id, "missing dingtalk client_id or client_secret (fail-closed)")
                    continue
                runner = channel_runners.DingTalkStreamRunner(
                    channel_id=ch_id,
                    client_id=client_id,
                    client_secret=client_secret,
                )
                if not aiohttp_ok:
                    optional_deps_ok = False
                    install_hint = channel_runners.AIOHTTP_INSTALL_HINT
            elif ctype == "wecom":
                transport = "ws_aibot"
                bot_id = str(entry.get("bot_id") or "").strip()
                secret = _resolve_field_secret(entry, "secret", env_map=env_map, resolved_secrets=resolved_secrets)
                if not bot_id or not secret:
                    _add_error(ch_id, "missing wecom bot_id or secret (fail-closed)")
                    continue
                runner = channel_runners.WeComWsRunner(
                    channel_id=ch_id,
                    bot_id=bot_id,
                    secret=secret,
                    ws_url=str(entry.get("ws_url") or channel_runners._WECOM_WS_URL),
                )
                if not aiohttp_ok:
                    optional_deps_ok = False
                    install_hint = channel_runners.AIOHTTP_INSTALL_HINT
            elif ctype == "weixin":
                transport = "http_long_poll"
                token_file = entry.get("token_file")
                bot_tok = _resolve_field_secret(entry, "bot_token", env_map=env_map, resolved_secrets=resolved_secrets, fallback_prefix="secret")
                if not bot_tok and not token_file:
                    _add_error(ch_id, "missing weixin bot_token or token_file (fail-closed)")
                    continue
                runner = channel_runners.WeixinIlinkRunner(
                    channel_id=ch_id,
                    bot_token=bot_tok,
                    bot_id=str(entry.get("bot_id") or ""),
                    base_url=str(entry.get("base_url") or channel_runners._WEIXIN_ILINK_BASE_URL),
                    token_file=token_file,
                )
            elif ctype == "feishu":
                mode = str(entry.get("mode") or "auto").strip().lower()
                app_id = str(entry.get("app_id") or "").strip()
                app_secret = _resolve_field_secret(entry, "app_secret", env_map=env_map, resolved_secrets=resolved_secrets)
                enc_key = _resolve_field_secret(entry, "encrypt_key", env_map=env_map, resolved_secrets=resolved_secrets, fallback_prefix="secret")
                tenant_tok = _resolve_field_secret(entry, "tenant_access_token", env_map=env_map, resolved_secrets=resolved_secrets, fallback_prefix="bot_token")
                if not (app_id and app_secret) and not enc_key and not entry.get("webhook_url"):
                    _add_error(ch_id, "missing feishu credentials (app_id/app_secret or encrypt_key)")
                    continue
                runner = channel_runners.FeishuWsRunner(
                    channel_id=ch_id,
                    app_id=app_id,
                    app_secret=app_secret,
                    encrypt_key=enc_key.encode("utf-8") if enc_key else None,
                    webhook_url=str(entry.get("webhook_url") or ""),
                    tenant_access_token=tenant_tok,
                    mode=mode,
                    fallback_to_webhook=bool(entry.get("fallback_to_webhook", True)),
                    find_spec_fn=find_spec_fn,
                )
                eff_mode = runner.active_mode
                transport = f"feishu_{eff_mode}"
                if mode == "ws" and not lark_ok:
                    optional_deps_ok = False
                    install_hint = channel_runners.FEISHU_INSTALL_HINT
            elif ctype == "email":
                transport = "imap_smtp_tls"
                imap_host = str(entry.get("imap_host") or "").strip()
                smtp_host = str(entry.get("smtp_host") or "").strip()
                username = str(entry.get("username") or "").strip()
                password = _resolve_field_secret(entry, "password", env_map=env_map, resolved_secrets=resolved_secrets, fallback_prefix="secret")
                if not imap_host or not smtp_host or not username or not password:
                    _add_error(ch_id, "missing email imap_host/smtp_host/username/password (fail-closed)")
                    continue
                runner = channel_runners.EmailImapSmtpRunner(
                    channel_id=ch_id,
                    imap_host=imap_host,
                    imap_port=int(entry.get("imap_port") or 993),
                    smtp_host=smtp_host,
                    smtp_port=int(entry.get("smtp_port") or 465),
                    smtp_tls_mode=str(entry.get("smtp_tls_mode") or "ssl"),
                    username=username,
                    password=password,
                    own_address=str(entry.get("own_address") or username),
                    allow_from=sorted(allow_from),
                    mailbox=str(entry.get("mailbox") or "INBOX"),
                )
            elif ctype == "telegram":
                transport = "webhook_adapter"
                sec = _resolve_field_secret(entry, "secret", env_map=env_map, resolved_secrets=resolved_secrets)
                if not sec:
                    _add_error(ch_id, "missing telegram webhook secret (fail-closed)")
                    continue
                adapter = channel_adapter.TelegramChannelAdapter(webhook_secret=sec.encode("utf-8"))
            else:  # webhook
                transport = "webhook_adapter"
                sec = _resolve_field_secret(entry, "secret", env_map=env_map, resolved_secrets=resolved_secrets)
                if not sec:
                    _add_error(ch_id, "missing webhook signing secret (fail-closed)")
                    continue
                adapter = channel_adapter.GenericWebhookAdapter(
                    signing_secret=sec.encode("utf-8"),
                    callback_url=str(entry.get("callback_url") or ""),
                )
        except Exception as exc:
            _add_error(ch_id, f"init failed ({type(exc).__name__}: {exc})")
            continue

        manager.register_channel(policy, runner=runner, adapter=adapter)
        report[ch_id] = {
            "type": ctype,
            "transport": transport,
            "secret_configured": True,
            "optional_deps_ok": optional_deps_ok,
            "install_hint": install_hint,
            "allow_from_count": len(allow_from),
            "allow_channels_count": len(allow_channels),
            "dm_pairing_enabled": dm_pairing,
            "notify_bot": policy.notify_bot,
            "chat_id_configured": bool(policy.chat_id),
        }

    if not report and not errors:
        errors.append("no enabled channels configured")

    return manager, report, errors


# ---------------------------------------------------------------- CLI Entrypoint
def build_arg_parser(env: Optional[Mapping[str, str]] = None) -> argparse.ArgumentParser:
    env_map = env if env is not None else os.environ
    parser = argparse.ArgumentParser(description="Unified Multi-IM ChannelManager CLI")
    parser.add_argument(
        "--config",
        default=env_map.get("AGY_CHANNEL_MANAGER_CONFIG", "").strip(),
        help="Path to unified channels JSON config",
    )
    parser.add_argument("--check-config", action="store_true", help="Validate channel config & secrets and exit")
    parser.add_argument("--weixin-login", action="store_true", help="Run interactive WeChat ilinkai QR login flow")
    parser.add_argument("--weixin-base-url", default=channel_runners._WEIXIN_ILINK_BASE_URL, help="WeChat ilinkai base URL")
    parser.add_argument("--token-file", default="", help="Destination path for WeChat ilinkai token JSON (0600, outside repo)")

    subparsers = parser.add_subparsers(dest="command")
    p_pair = subparsers.add_parser("pairing", help="Manage DM Pairing codes and approved senders")
    p_pair.add_argument("action", choices=("list", "issue", "approve", "revoke"), help="Pairing operation")
    p_pair.add_argument("--state-file", required=True, help="Path to pairing state JSON file (0600, non-symlink)")
    p_pair.add_argument("--channel", default="", help="Target channel_id")
    p_pair.add_argument("--sender", default="", help="Sender identifier (for approve/revoke)")
    p_pair.add_argument("--code", default="", help="Pairing code (for approve)")
    p_pair.add_argument("--ttl", type=float, default=DEFAULT_PAIRING_TTL_SEC, help="Code TTL in seconds (for issue)")
    return parser


def _handle_pairing_cli(args: argparse.Namespace) -> int:
    store = PairingStore(state_path=args.state_file)
    if args.action == "list":
        res = store.list_state(channel_id=args.channel or None)
        print(json.dumps({"ok": True, **res}, ensure_ascii=False, indent=2))
        return 0
    if args.action == "issue":
        if not args.channel:
            print(json.dumps({"ok": False, "error": "missing --channel"}, indent=2))
            return 1
        info = store.issue_code(args.channel, ttl_sec=args.ttl)
        print(json.dumps({"ok": True, **info}, ensure_ascii=False, indent=2))
        return 0
    if args.action == "approve":
        if not args.channel or not args.sender or not args.code:
            print(json.dumps({"ok": False, "error": "missing --channel, --sender, or --code"}, indent=2))
            return 1
        ok, reason = store.redeem(args.channel, args.sender, args.code)
        print(json.dumps({"ok": ok, "reason": reason}, ensure_ascii=False, indent=2))
        return 0 if ok else 1
    if args.action == "revoke":
        if not args.channel or not args.sender:
            print(json.dumps({"ok": False, "error": "missing --channel or --sender"}, indent=2))
            return 1
        revoked = store.revoke_sender(args.channel, args.sender)
        print(json.dumps({"ok": revoked, "revoked": revoked}, ensure_ascii=False, indent=2))
        return 0 if revoked else 1
    return 1


def main(
    argv: Optional[List[str]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    find_spec_fn: Optional[Callable[[str], Any]] = None,
    weixin_runner_factory: Optional[Callable[..., channel_runners.WeixinIlinkRunner]] = None,
) -> int:
    env_map = env if env is not None else os.environ
    parser = build_arg_parser(env=env_map)
    args = parser.parse_args(argv)

    if args.command == "pairing":
        try:
            return _handle_pairing_cli(args)
        except Exception as exc:
            print(json.dumps({"ok": False, "error": channel_adapter.redact_secret_text(str(exc))}, indent=2))
            return 1

    if args.weixin_login:
        dest = (args.token_file or "").strip()
        if not dest:
            print(json.dumps({"ok": False, "error": "missing --token-file"}, indent=2))
            return 1
        factory = weixin_runner_factory or channel_runners.WeixinIlinkRunner
        runner = factory(channel_id="weixin-login", base_url=args.weixin_base_url)
        try:
            ok, info = runner.qr_login(
                token_file=dest,
                on_qr=lambda code, img: print(
                    json.dumps({"event": "qr_ready", "qrcode_len": len(code), "has_img": bool(img)}, ensure_ascii=False),
                    flush=True,
                ),
            )
        except Exception as exc:
            print(json.dumps({"ok": False, "error": channel_adapter.redact_secret_text(str(exc))}, indent=2))
            return 1
        print(json.dumps({"ok": ok, **info}, ensure_ascii=False, indent=2))
        return 0 if ok else 1

    cfg_path_str = (args.config or "").strip()
    if not cfg_path_str:
        out = {"ok": False, "errors": ["missing --config / AGY_CHANNEL_MANAGER_CONFIG"]}
        print(json.dumps(out, indent=2))
        return 1

    cfg_path = Path(os.path.expandvars(os.path.expanduser(cfg_path_str)))
    if not cfg_path.is_file():
        print(json.dumps({"ok": False, "errors": ["config file not found"]}, indent=2))
        return 1

    try:
        cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(json.dumps({"ok": False, "errors": [f"failed to parse config JSON: {type(exc).__name__}"]}, indent=2))
        return 1

    if not isinstance(cfg_data, dict):
        print(json.dumps({"ok": False, "errors": ["config root must be a JSON object"]}, indent=2))
        return 1

    manager, ch_report, errors = build_manager_from_config(
        cfg_data,
        env=env_map,
        find_spec_fn=find_spec_fn,
    )

    if args.check_config:
        ok = (len(errors) == 0) and (len(ch_report) > 0)
        summary = {
            "ok": ok,
            "optional_deps": {
                "aiohttp": channel_runners.has_aiohttp(find_spec_fn),
                "lark_oapi": channel_runners.has_lark_oapi(find_spec_fn),
            },
            "channels": ch_report,
            "errors": errors,
        }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0 if ok else 1

    if errors or not ch_report:
        for e in errors or ["no enabled channels configured"]:
            print(f"[CHANNEL_MANAGER_ERROR] {e}", file=sys.stderr)
        return 1

    async def _serve() -> None:
        await manager.start_all()
        try:
            while True:
                await asyncio.sleep(3600.0)
        except asyncio.CancelledError:
            pass
        finally:
            await manager.stop_all()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

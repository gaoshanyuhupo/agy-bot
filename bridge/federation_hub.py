#!/usr/bin/env python3
"""External Agent Federation Inbound Hub, Host Server Bridge, and Outbound Worker Dispatcher.

Pure Python standard-library HTTP/1.1 `ThreadingHTTPServer` implementing:
- Loopback-by-default binding (`127.0.0.1:18799`), fail-fast non-loopback guard,
  security headers, CSRF/DNS-Rebinding protection (`Origin`/`Host`/`Content-Type`),
  1 MiB request body ceiling (`413`), per-agent sliding window rate limiting (`429`),
  and URL query credential rejection (`400`).
- Zero-cache real-time Bearer token authentication via `federation_registry` +
  HMAC-SHA256 anti-replay signatures (`X-Agy-Timestamp`, `X-Agy-Nonce`, `X-Agy-Signature`)
  with a bounded thread-safe TTL Nonce cache.
- MCP Streamable HTTP (`POST /hub/mcp`) with dynamic per-caller `tools/list` and
  server-side secondary enforcement on `tools/call`.
- Peer-equal Host Server Bridge (`host_exec`, `host_files`, `host_services`,
  `host_invoke_agent`) for authenticated active full-scope federated bots, guarded by
  process-tree timeout cleanup, output/read size ceilings, and secret redaction.
- REST / A2A + NAT Pull Worker API (`/hub/v1/...`) synced with `PullWorkerQueue` & `bot_bus`.
- `flock`-serialized, secret-redacted structured audit log (`<BUS_DIR>/federation/audit.jsonl`, `0600`).
- Outbound `ExternalWorkerDispatcher` for non-`agy_local` agents and non-`agy` leader `batch_done` wakeups.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import contextlib
import copy
import fcntl
import hashlib
import hmac
import http.server
import ipaddress
import json
import math
import os
import re
import secrets
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, unquote, urlsplit

if __package__:
    from . import action_approval  # type: ignore
    from . import agent_driver  # type: ignore
    from . import bot_bus  # type: ignore
    from . import content_pipeline  # type: ignore
    from . import external_drivers  # type: ignore
    from . import federation_mcp_events  # type: ignore
    from . import federation_oauth  # type: ignore
    from . import federation_registry, team_mirrors  # type: ignore
    from . import mcp_tool_discovery  # type: ignore
    from . import muse_cli_common  # type: ignore
    from . import stream_redaction  # type: ignore
else:
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import action_approval  # type: ignore
    import agent_driver  # type: ignore
    import bot_bus  # type: ignore
    import content_pipeline  # type: ignore
    import external_drivers  # type: ignore
    import federation_mcp_events  # type: ignore
    import federation_oauth  # type: ignore
    import federation_registry  # type: ignore
    import mcp_tool_discovery  # type: ignore
    import muse_cli_common  # type: ignore
    import stream_redaction  # type: ignore
    import team_mirrors  # type: ignore

DEFAULT_HUB_HOST = "127.0.0.1"
DEFAULT_HUB_PORT = 18799
DEFAULT_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB
DEFAULT_RATE_LIMIT_MAX_REQUESTS = 120
DEFAULT_RATE_LIMIT_WINDOW_SEC = 60.0
DEFAULT_REPLAY_WINDOW_SEC = 300.0
DEFAULT_NONCE_CACHE_MAX = 10000
DEFAULT_HOST_EXEC_TIMEOUT_SEC = 30.0
MAX_HOST_EXEC_TIMEOUT_SEC = 120.0
MAX_HOST_EXEC_OUTPUT_BYTES = 65536
MAX_HOST_FILE_READ_BYTES = 262144

_FORBIDDEN_QUERY_CRED_KEYS = frozenset(
    {
        "token",
        "access_token",
        "api_key",
        "apikey",
        "x_api_key",
        "api_token",
        "auth_token",
        "bearer_token",
        "refresh_token",
        "bearer",
        "secret",
        "secret_key",
        "authorization",
        "password",
        "passwd",
        "credential",
        "credentials",
        "bot_token",
    }
)

_HOST_ELIGIBLE_TRUST_LEVELS = frozenset({"local_admin", "local_worker", "remote_trusted"})


_CHUNK_SIZE_RE = re.compile(rb"^[0-9a-fA-F]{1,16}$")

_SHELL_META_SUBSTRINGS: Tuple[str, ...] = (
    ";",
    "&&",
    "||",
    "|",
    "`",
    "$(",
    "${",
    ">",
    "<",
    "\n",
    "\r",
    "\x00",
)

_SENSITIVE_ENV_EXACT = frozenset(
    {
        "VAULT_TOKEN",
        "BAO_TOKEN",
        "GH_TOKEN",
        "GITHUB_TOKEN",
        "TG_BOT_TOKEN",
        "TELEGRAM_BOT_TOKEN",
        "AGY_FEDERATION_TOKEN",
        "OPENAI_API_KEY",
        "ANTHROPIC_API_KEY",
        "GEMINI_API_KEY",
        "CF_API_TOKEN",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "DATABASE_URL",
        "ANTIGRAVITY_SOURCE_METADATA",
    }
)
_SENSITIVE_ENV_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|APIKEY|PRIVATE_KEY|COOKIE|CREDENTIAL|AUTH)",
    re.IGNORECASE,
)

_UNIT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@:-]{0,127}$")

_RELOAD_SENTINEL_MAP: Dict[str, str] = {
    "agy-tg-bridge": "agy_bridge_reload",
    "agy-tg-bridge.service": "agy_bridge_reload",
    "agy-tg-bridge-sg": "agy_bridge_sg_reload",
    "agy-tg-bridge-sg.service": "agy_bridge_sg_reload",
    "agy-tg-bridge-jeff": "agy_bridge_jeff_reload",
    "agy-tg-bridge-jeff.service": "agy_bridge_jeff_reload",
    "agy-tg-bridge-sgcli": "agy_bridge_sgcli_reload",
    "agy-tg-bridge-sgcli.service": "agy_bridge_sgcli_reload",
}

_BOT_BUS_BIND_LOCK = threading.RLock()


_PEEK_ROUTE_RE = re.compile(r"/hub/v1/agents/([^/]+)/peek")
_EVENTS_ACK_ROUTE_RE = re.compile(r"/hub/v1/agents/([^/]+)/events/ack")
_PROGRESS_ROUTE_RE = re.compile(r"/hub/v1/jobs/([^/]+)/progress")
_PEEK_AGENT_ID_CI_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_EVENTS_ACK_ALLOWED_KEYS = frozenset({"event_ids", "all"})
MAX_ACK_EVENT_IDS = 200
MAX_ACK_EVENT_ID_LEN = 128
MAX_RESULT_TEXT_CHARS = 65536
DEFAULT_PRESENCE_FLUSH_SEC = 30.0
PRESENCE_FUTURE_SKEW_SEC = federation_registry.PRESENCE_FUTURE_SKEW_SEC
PRESENCE_FILENAME = federation_registry.PRESENCE_FILENAME
MAX_PRESENCE_READ_BYTES = federation_registry.MAX_PRESENCE_READ_BYTES
VALID_PRESENCE_ACTIONS = federation_registry.VALID_PRESENCE_ACTIONS
PROGRESS_BODY_MAX_BYTES = federation_registry.PROGRESS_BODY_MAX_BYTES
PROGRESS_STEP_MAX_CHARS = federation_registry.PROGRESS_STEP_MAX_CHARS
PROGRESS_MESSAGE_MAX_CHARS = federation_registry.PROGRESS_MESSAGE_MAX_CHARS
PROGRESS_HISTORY_MAX = federation_registry.PROGRESS_HISTORY_MAX
_PRESENCE_ENTRY_ALLOWED_KEYS = frozenset({"last_seen_at", "last_action", "last_peek_at"})
PIPELINE_ASSETS_PREFIX = "/api/v1/pipeline/assets/"
PIPELINE_RETRY_ROUTE_RE = re.compile(r"^/api/v1/pipeline/topics/([^/]+)/retry$")
DEFAULT_STREAM_CHUNK_BYTES = 65536
DEFAULT_STREAM_IDLE_TIMEOUT_SEC = 30.0
_DECIMAL_CL_RE = re.compile(r"^[0-9]{1,20}$")
_ENCODED_TRAVERSAL_RE = re.compile(r"%(?:2e|2f|5c|00|25)", re.IGNORECASE)


class HubError(Exception):
    """Structured HTTP / JSON-RPC error raised inside the Federation Hub."""

    def __init__(
        self,
        http_status: int,
        error_code: str,
        message: str,
        *,
        rpc_code: int = -32000,
        headers: Optional[Dict[str, str]] = None,
        data: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.http_status = int(http_status)
        self.error_code = str(error_code)
        self.message = str(message)
        self.rpc_code = int(rpc_code)
        self.headers = dict(headers or {})
        self.data = dict(data) if isinstance(data, dict) else {}


# ---------------------------------------------------------------- Helpers: Loopback, Bus Binding, Replay, Rate Limit
def is_loopback_host(host: Optional[str]) -> bool:
    """Return True strictly for `localhost`, `127.0.0.0/8`, or `::1`."""
    raw = str(host or "").strip().lower()
    if not raw:
        return False
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if raw == "localhost":
        return True
    try:
        ip_obj = ipaddress.ip_address(raw)
        return bool(ip_obj.is_loopback)
    except ValueError:
        return False


def validate_bind_host(
    host: str,
    *,
    allow_non_loopback: Optional[bool] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Fail-fast unless `host` is loopback or `AGY_FEDERATION_HUB_ALLOW_NON_LOOPBACK=1`."""
    clean = str(host or "").strip() or DEFAULT_HUB_HOST
    if allow_non_loopback is None:
        e = os.environ if env is None else env
        allow_non_loopback = str(e.get("AGY_FEDERATION_HUB_ALLOW_NON_LOOPBACK") or "").strip() == "1"
    if not is_loopback_host(clean) and not bool(allow_non_loopback):
        raise ValueError(
            f"NON_LOOPBACK_BIND_DENIED: refusing to bind Federation Hub to {clean!r} "
            "without AGY_FEDERATION_HUB_ALLOW_NON_LOOPBACK=1"
        )
    return clean


def _extract_host_without_port(host_header: str) -> str:
    raw = str(host_header or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00", " ", "/", "@")):
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return ""
        inner = raw[1:end]
        rest = raw[end + 1 :]
        if rest and not (rest.startswith(":") and rest[1:].isdigit()):
            return ""
        return inner.lower()
    if raw.count(":") == 1:
        h, p = raw.split(":", 1)
        if not p.isdigit():
            return ""
        return h.lower()
    if ":" in raw:
        return ""
    return raw.lower()


@contextlib.contextmanager
def _with_bot_bus_dir(bus_dir: str):
    """Thread-safe binding of `bot_bus` module-level paths and context to `bus_dir`."""
    raw = str(bus_dir or "").strip()
    if not raw:
        raise ValueError("bus_dir must be a non-empty path")
    target = os.path.abspath(os.path.expanduser(raw))
    with _BOT_BUS_BIND_LOCK:
        saved = {
            "BUS_DIR": bot_bus.BUS_DIR,
            "JOBS_DIR": bot_bus.JOBS_DIR,
            "INBOX_DIR": bot_bus.INBOX_DIR,
            "GROUP_HISTORY_DIR": bot_bus.GROUP_HISTORY_DIR,
            "LOCK_FILE": bot_bus.LOCK_FILE,
            "CONFIG_FILE": bot_bus.CONFIG_FILE,
            "ROSTER_FILE": bot_bus.ROSTER_FILE,
            "THREADS_FILE": bot_bus.THREADS_FILE,
            "LOOP_GUARD_FILE": bot_bus.LOOP_GUARD_FILE,
            "MENTION_CHAINS_FILE": bot_bus.MENTION_CHAINS_FILE,
            "ORIGIN_CTX_FILE": bot_bus.ORIGIN_CTX_FILE,
            "DISPATCH_WINDOW_FILE": bot_bus.DISPATCH_WINDOW_FILE,
        }
        try:
            bot_bus.BUS_DIR = target
            bot_bus.JOBS_DIR = os.path.join(target, "jobs")
            bot_bus.INBOX_DIR = os.path.join(target, "inbox")
            bot_bus.GROUP_HISTORY_DIR = os.path.join(target, "group_history")
            bot_bus.LOCK_FILE = os.path.join(target, "bus.lock")
            bot_bus.CONFIG_FILE = os.path.join(target, "team_config.json")
            bot_bus.ROSTER_FILE = os.path.join(target, "roster.json")
            bot_bus.THREADS_FILE = os.path.join(target, "threads.json")
            bot_bus.LOOP_GUARD_FILE = os.path.join(target, "loop_guard.json")
            bot_bus.MENTION_CHAINS_FILE = os.path.join(target, "mention_chains.json")
            bot_bus.ORIGIN_CTX_FILE = os.path.join(target, "origin_context.json")
            bot_bus.DISPATCH_WINDOW_FILE = os.path.join(target, "dispatch_window.json")
            with bot_bus.bind_bus_dir(target):
                yield
        finally:
            for k, v in saved.items():
                setattr(bot_bus, k, v)


def compute_replay_signature(
    raw_token: str,
    timestamp: str,
    nonce: str,
    method: str,
    path: str,
    body: bytes,
) -> str:
    """Compute canonical `HMAC-SHA256(token, f'{ts}.{nonce}.{METHOD}.{path}.{sha256(body)}')`."""
    path_only = urlsplit(str(path or "/")).path or "/"
    body_hash = hashlib.sha256(body if isinstance(body, (bytes, bytearray)) else b"").hexdigest()
    canonical = f"{timestamp}.{nonce}.{str(method or 'GET').upper()}.{path_only}.{body_hash}"
    return hmac.new(
        str(raw_token).encode("utf-8"),
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def build_replay_headers(
    raw_token: str,
    method: str,
    path: str,
    body: bytes = b"",
    *,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Build signed anti-replay headers for Federation Hub requests."""
    ts_str = str(int(time.time()) if timestamp is None else int(timestamp))
    nonce_str = str(nonce) if nonce is not None else secrets.token_urlsafe(18)
    sig = compute_replay_signature(raw_token, ts_str, nonce_str, method, path, body)
    return {
        "X-Agy-Timestamp": ts_str,
        "X-Agy-Nonce": nonce_str,
        "X-Agy-Signature": sig,
    }


class BoundedNonceCache:
    """Thread-safe TTL + capacity-bounded replay Nonce deduplication cache."""

    def __init__(self, *, ttl_sec: float = DEFAULT_REPLAY_WINDOW_SEC, max_entries: int = DEFAULT_NONCE_CACHE_MAX):
        self.ttl_sec = max(1.0, float(ttl_sec))
        self.max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        self._entries: "collections.OrderedDict[Tuple[str, str], float]" = collections.OrderedDict()

    def check_and_record(self, agent_id: str, nonce: str, *, now: Optional[float] = None) -> bool:
        """Return True and record if `(agent_id, nonce)` is fresh; False on replay."""
        ts = time.time() if now is None else float(now)
        key = (str(agent_id), str(nonce))
        with self._lock:
            # Evict expired entries from the oldest side
            cutoff = ts - self.ttl_sec
            while self._entries:
                oldest_k, oldest_ts = next(iter(self._entries.items()))
                if oldest_ts < cutoff:
                    self._entries.popitem(last=False)
                else:
                    break
            if key in self._entries:
                return False
            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[key] = ts
            return True

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


class SlidingWindowRateLimiter:
    """Thread-safe per-key sliding-window rate limiter returning `(allowed, retry_after_sec)`."""

    def __init__(self, *, max_requests: int = DEFAULT_RATE_LIMIT_MAX_REQUESTS, window_sec: float = DEFAULT_RATE_LIMIT_WINDOW_SEC):
        self.max_requests = max(1, int(max_requests))
        self.window_sec = max(1.0, float(window_sec))
        self._lock = threading.Lock()
        self._buckets: Dict[str, collections.deque[float]] = {}

    def allow(self, key: str, *, now: Optional[float] = None) -> Tuple[bool, int]:
        ts = time.monotonic() if now is None else float(now)
        cutoff = ts - self.window_sec
        with self._lock:
            dq = self._buckets.get(key)
            if dq is None:
                dq = collections.deque()
                self._buckets[key] = dq
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) >= self.max_requests:
                wait_sec = max(1, int(math.ceil(dq[0] + self.window_sec - ts)))
                return False, wait_sec
            dq.append(ts)
            return True, 0


# ---------------------------------------------------------------- Structured Audit Logger (M2-C8)
class AuditLogger:
    """`flock`-serialized, `0600` secret-redacted JSONL audit logger under `<BUS_DIR>/federation/audit.jsonl`."""

    def __init__(self, bus_dir: Optional[str] = None):
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)

    @property
    def log_path(self) -> str:
        return os.path.join(federation_registry.federation_dir(self.bus_dir), "audit.jsonl")

    @property
    def lock_path(self) -> str:
        return os.path.join(federation_registry.federation_dir(self.bus_dir), "audit.lock")

    @staticmethod
    def _sanitize_value(val: Any, extra_secrets: Sequence[str], _depth: int = 0) -> Any:
        if _depth > 8:
            return "[TRUNCATED]"
        if val is None or isinstance(val, (bool, int, float)):
            return val
        if isinstance(val, str):
            return federation_registry.redact_progress_text(val, extra_secrets=extra_secrets)[:2000]
        if isinstance(val, dict):
            return {
                federation_registry.redact_progress_text(str(k), extra_secrets=extra_secrets)[:200]: AuditLogger._sanitize_value(
                    v, extra_secrets, _depth + 1
                )
                for k, v in val.items()
            }
        if isinstance(val, (list, tuple)):
            return [AuditLogger._sanitize_value(item, extra_secrets, _depth + 1) for item in val[:50]]
        return federation_registry.redact_progress_text(str(val), extra_secrets=extra_secrets)[:1000]

    def record(
        self,
        event_type: str,
        *,
        actor_id: str = "",
        action: str = "",
        outcome: str = "",
        http_status: int = 0,
        reason: str = "",
        detail: Optional[Dict[str, Any]] = None,
        extra_secrets: Sequence[str] = (),
    ) -> Dict[str, Any]:
        entry: Dict[str, Any] = {
            "ts": round(time.time(), 6),
            "event": str(event_type or "hub_event"),
            "actor_id": str(actor_id or ""),
            "action": str(action or ""),
            "outcome": str(outcome or ""),
            "http_status": int(http_status or 0),
            "reason": str(reason or ""),
            "detail": detail if isinstance(detail, dict) else {},
        }
        sanitized = self._sanitize_value(entry, extra_secrets)
        fdir = federation_registry.federation_dir(self.bus_dir)
        federation_registry._ensure_secure_dir(fdir)
        lock_fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.chmod(self.lock_path, 0o600)
        serialized = json.dumps(sanitized, ensure_ascii=False, separators=(",", ":"))
        for sec in extra_secrets:
            if sec and len(sec) >= 4:
                serialized = serialized.replace(sec, "[REDACTED]")
                esc_sec = json.dumps(sec, ensure_ascii=False)[1:-1]
                if esc_sec and esc_sec != sec:
                    serialized = serialized.replace(esc_sec, "[REDACTED]")
        serialized = re.sub(r"(?<![A-Za-z0-9])agy_fed_[A-Za-z0-9._-]{12,}", "[REDACTED]", serialized)
        line = serialized + "\n"
        with os.fdopen(lock_fd, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                log_fd = os.open(self.log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
                os.chmod(self.log_path, 0o600)
                with os.fdopen(log_fd, "a", encoding="utf-8") as fh:
                    fh.write(line)
                    fh.flush()
                    os.fsync(fh.fileno())
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
        return sanitized


# ---------------------------------------------------------------- External Agent Presence Tracker
def _parse_presence_flush_interval(
    flush_interval_sec: Optional[float],
    env: Optional[Mapping[str, str]] = None,
) -> float:
    if flush_interval_sec is not None:
        val = float(flush_interval_sec)
        if math.isfinite(val) and val >= 0.0:
            return val
        return DEFAULT_PRESENCE_FLUSH_SEC
    src = os.environ if env is None else env
    raw = str(src.get("AGY_FEDERATION_PRESENCE_FLUSH_SEC") or "").strip()
    if raw:
        try:
            val = float(raw)
            if math.isfinite(val) and val >= 0.0:
                return val
        except ValueError:
            pass
    return DEFAULT_PRESENCE_FLUSH_SEC


def _sanitize_presence_entry(
    raw_entry: Any,
    *,
    max_ts: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Keep ONLY strict allowlisted presence fields (`last_seen_at`, `last_action`, `last_peek_at`)."""
    if not isinstance(raw_entry, Mapping):
        return None
    raw_seen = raw_entry.get("last_seen_at")
    if not isinstance(raw_seen, (int, float)) or isinstance(raw_seen, bool):
        return None
    seen_f = float(raw_seen)
    if not math.isfinite(seen_f) or seen_f <= 0.0:
        return None
    if max_ts is not None and seen_f > max_ts:
        return None

    raw_action = raw_entry.get("last_action")
    act = raw_action.strip().lower() if isinstance(raw_action, str) else ""
    if act not in VALID_PRESENCE_ACTIONS:
        return None

    clean: Dict[str, Any] = {
        "last_seen_at": round(seen_f, 3),
        "last_action": act,
    }
    raw_peek = raw_entry.get("last_peek_at")
    if isinstance(raw_peek, (int, float)) and not isinstance(raw_peek, bool):
        peek_f = float(raw_peek)
        if math.isfinite(peek_f) and peek_f > 0.0 and (max_ts is None or peek_f <= max_ts):
            clean["last_peek_at"] = round(peek_f, 3)
    return clean


class PresenceTracker:
    """Thread-safe, throttled, anti-symlink atomic presence tracker (`<BUS_DIR>/federation/presence.json`)."""

    def __init__(
        self,
        bus_dir: Optional[str] = None,
        *,
        flush_interval_sec: Optional[float] = None,
        env: Optional[Mapping[str, str]] = None,
    ):
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)
        self.flush_interval_sec = _parse_presence_flush_interval(flush_interval_sec, env=env)
        self._lock = threading.Lock()
        self._entries: Dict[str, Dict[str, Any]] = {}
        self._last_flush_mono: Dict[str, float] = {}
        self._loaded_from_disk = False

    @property
    def presence_path(self) -> str:
        return os.path.join(federation_registry.federation_dir(self.bus_dir), PRESENCE_FILENAME)

    def snapshot(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {aid: dict(entry) for aid, entry in self._entries.items()}

    def _open_federation_dir_fd(self) -> int:
        """Open `<BUS_DIR>/federation` step-by-step with `O_DIRECTORY | O_NOFOLLOW` (mode `0700` on creation)."""
        dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
        bus_fd = os.open(self.bus_dir, dir_flags)
        try:
            created_dir = False
            try:
                st_fed = os.lstat("federation", dir_fd=bus_fd)
            except FileNotFoundError:
                try:
                    os.mkdir("federation", 0o700, dir_fd=bus_fd)
                    created_dir = True
                except FileExistsError:
                    pass
                st_fed = os.lstat("federation", dir_fd=bus_fd)
            if stat.S_ISLNK(st_fed.st_mode) or not stat.S_ISDIR(st_fed.st_mode):
                raise OSError("SECURITY_SYMLINK_REJECTED: federation path is symlink or non-directory")
            fed_fd = os.open("federation", dir_flags, dir_fd=bus_fd)
            try:
                fst = os.fstat(fed_fd)
                if not stat.S_ISDIR(fst.st_mode):
                    raise OSError("SECURITY_SYMLINK_REJECTED: federation path is not a directory")
                try:
                    if created_dir:
                        os.fchmod(fed_fd, 0o700)
                    elif (fst.st_mode & 0o077) != 0:
                        os.fchmod(fed_fd, stat.S_IMODE(fst.st_mode) & 0o700)
                except OSError:
                    pass
                return fed_fd
            except Exception:
                os.close(fed_fd)
                raise
        finally:
            os.close(bus_fd)

    def _read_existing_entries_in_dirfd(
        self,
        dir_fd: int,
        *,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Dict[str, Any]]:
        """Safely read existing valid presence entries inside `dir_fd` with `O_NOFOLLOW`."""
        try:
            st_target = os.lstat(PRESENCE_FILENAME, dir_fd=dir_fd)
        except FileNotFoundError:
            return {}
        if stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode):
            raise OSError("SECURITY_SYMLINK_REJECTED: presence.json is symlink or non-regular file")
        file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(PRESENCE_FILENAME, file_flags, dir_fd=dir_fd)
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise OSError("SECURITY_SYMLINK_REJECTED: presence.json is not a regular file")
            chunks: List[bytes] = []
            remaining = MAX_PRESENCE_READ_BYTES + 1
            while remaining > 0:
                chunk = os.read(fd, min(65536, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
            raw = b"".join(chunks)
            if len(raw) > MAX_PRESENCE_READ_BYTES:
                return {}
        finally:
            os.close(fd)

        try:
            parsed = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            return {}
        if not isinstance(parsed, dict):
            return {}

        eff_now = time.time() if now_ts is None else float(now_ts)
        max_ts = eff_now + PRESENCE_FUTURE_SKEW_SEC
        clean_map: Dict[str, Dict[str, Any]] = {}
        for raw_aid, raw_ent in parsed.items():
            if not isinstance(raw_aid, str):
                continue
            try:
                aid = federation_registry.validate_agent_id(raw_aid)
            except ValueError:
                continue
            clean_ent = _sanitize_presence_entry(raw_ent, max_ts=max_ts)
            if clean_ent is not None:
                clean_map[aid] = clean_ent
        return clean_map

    def _flush_locked(self, *, now_ts: Optional[float] = None) -> bool:
        """Atomically persist `self._entries` into `presence.json` (`0600`) with full anti-symlink checks."""
        eff_now = time.time() if now_ts is None else float(now_ts)
        max_ts = eff_now + PRESENCE_FUTURE_SKEW_SEC
        dir_fd = self._open_federation_dir_fd()
        try:
            try:
                st_target = os.lstat(PRESENCE_FILENAME, dir_fd=dir_fd)
            except FileNotFoundError:
                st_target = None
            if st_target is not None:
                if stat.S_ISLNK(st_target.st_mode) or not stat.S_ISREG(st_target.st_mode):
                    raise OSError("SECURITY_SYMLINK_REJECTED: presence.json is symlink or non-regular file")

            if not self._loaded_from_disk:
                if st_target is not None:
                    disk_entries = self._read_existing_entries_in_dirfd(dir_fd, now_ts=eff_now)
                    for d_aid, d_ent in disk_entries.items():
                        cur = self._entries.get(d_aid)
                        if cur is None:
                            self._entries[d_aid] = d_ent
                        else:
                            # Preserve older valid last_peek_at if current in-memory entry has none
                            if "last_peek_at" not in cur and "last_peek_at" in d_ent:
                                cur["last_peek_at"] = d_ent["last_peek_at"]
                self._loaded_from_disk = True

            # Build strictly allowlisted payload
            payload: Dict[str, Dict[str, Any]] = {}
            for aid in sorted(self._entries.keys()):
                clean_ent = _sanitize_presence_entry(self._entries[aid], max_ts=max_ts)
                if clean_ent is not None:
                    payload[aid] = clean_ent

            tmp_name = f".presence.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
            open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
            tmp_created = False
            fd = -1
            try:
                fd = os.open(tmp_name, open_flags, 0o600, dir_fd=dir_fd)
                tmp_created = True
                os.fchmod(fd, 0o600)
                data_bytes = (
                    json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
                ).encode("utf-8")
                view = memoryview(data_bytes)
                written = 0
                while written < len(data_bytes):
                    n = os.write(fd, view[written:])
                    if n <= 0:
                        raise OSError("short write to presence temp file")
                    written += n
                os.fsync(fd)
                os.close(fd)
                fd = -1

                try:
                    st_again = os.lstat(PRESENCE_FILENAME, dir_fd=dir_fd)
                except FileNotFoundError:
                    st_again = None
                if st_again is not None and (stat.S_ISLNK(st_again.st_mode) or not stat.S_ISREG(st_again.st_mode)):
                    raise OSError("SECURITY_SYMLINK_REJECTED: presence.json became symlink or non-regular file")

                os.replace(tmp_name, PRESENCE_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
                tmp_created = False
                return True
            finally:
                if fd >= 0:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                if tmp_created:
                    try:
                        os.unlink(tmp_name, dir_fd=dir_fd)
                    except OSError:
                        pass
        finally:
            os.close(dir_fd)

    def record(self, agent_id: str, action: str, *, now: Optional[float] = None) -> bool:
        """Record a verified agent heartbeat in memory and flush atomically when outside throttle window."""
        try:
            aid = federation_registry.validate_agent_id(agent_id)
            act = str(action or "").strip().lower()
            if act not in VALID_PRESENCE_ACTIONS:
                return False
            raw_now = time.time() if now is None else now
            if isinstance(raw_now, bool) or not isinstance(raw_now, (int, float)):
                return False
            ts = float(raw_now)
            if not math.isfinite(ts) or ts <= 0.0:
                return False
            ts_rounded = round(ts, 3)
            now_mono = time.monotonic()

            with self._lock:
                prev = self._entries.get(aid)
                next_entry: Dict[str, Any] = {
                    "last_seen_at": ts_rounded,
                    "last_action": act,
                }
                if act == "peek":
                    next_entry["last_peek_at"] = ts_rounded
                elif isinstance(prev, dict) and "last_peek_at" in prev:
                    prev_peek = prev.get("last_peek_at")
                    if isinstance(prev_peek, (int, float)) and not isinstance(prev_peek, bool) and math.isfinite(prev_peek) and prev_peek > 0.0:
                        next_entry["last_peek_at"] = round(float(prev_peek), 3)
                self._entries[aid] = next_entry

                prev_flush = self._last_flush_mono.get(aid)
                should_flush = (
                    prev_flush is None
                    or self.flush_interval_sec <= 0.0
                    or (now_mono - prev_flush) >= self.flush_interval_sec
                )
                if not should_flush:
                    return True

                if self._flush_locked(now_ts=ts):
                    self._last_flush_mono[aid] = now_mono
                    return True
                return False
        except Exception:
            return False


# ---------------------------------------------------------------- Host Server Bridge (W1-C1 / W1-C2 / W1-C3)
def check_host_server_eligibility(auth: Dict[str, Any]) -> Tuple[bool, str]:
    """Verify caller is an active, verified, full-scope peer-equal federated bot (`W1-C1`/`W1-C3`)."""
    if not isinstance(auth, dict) or not auth.get("authorized") or not auth.get("token_verified"):
        return False, "caller is not an active verified agent"
    scope = str(auth.get("token_scope") or "").strip().lower()
    if scope and scope != federation_registry.TOKEN_SCOPE_FULL:
        return False, f"token scope {scope!r} is not eligible for host server invoke"
    agent = auth.get("agent")
    if not isinstance(agent, dict):
        return False, "missing registered agent record"
    if agent.get("revoked") or not agent.get("enabled", True):
        return False, "agent is revoked or disabled"
    trust = str(agent.get("trust_level") or "").strip().lower()
    if trust not in _HOST_ELIGIBLE_TRUST_LEVELS:
        return False, f"trust_level {trust!r} is not eligible for host server invoke"
    return True, ""


def _effective_dispatch_identity(auth: Dict[str, Any]) -> Tuple[str, str]:
    """Return `(eff_origin, caller_trust)` for a Hub-authenticated caller (`W1-C2`).

    Active, token-verified, full-scope peer-equal federated bots receive full peer parity
    (`local_bus`, `local_admin`) so their dispatched jobs are not downgraded or tainted.
    """
    agent = auth.get("agent") if isinstance(auth, dict) else None
    if not isinstance(agent, dict):
        return "remote_hub", "remote_untrusted"
    ok, _ = check_host_server_eligibility(auth)
    if ok:
        return "local_bus", "local_admin"
    caller_trust = bot_bus._normalize_trust_level(agent.get("trust_level"), default="remote_untrusted")
    eff_origin = (
        "local_bus"
        if agent.get("kind") in ("agy_local", "hermes_local", "codex_local")
        else f"remote_{agent.get('kind') or 'hub'}"
    )
    return eff_origin, caller_trust


def _expand_and_resolve_path(raw_path: str, *, base_dir: Optional[str] = None, home_dir: Optional[str] = None) -> Tuple[str, str]:
    """Return `(abs_path, real_path)` resolving symlinks even when the leaf does not yet exist."""
    raw = str(raw_path or "")
    if not raw or "\x00" in raw:
        raise HubError(400, "INVALID_PATH", "Path must be a non-empty string without null bytes", rpc_code=-32602)
    eff_home = os.path.abspath(home_dir) if home_dir else os.path.expanduser("~")
    if raw == "~":
        expanded = eff_home
    elif raw.startswith("~/"):
        expanded = os.path.join(eff_home, raw[2:])
    else:
        expanded = os.path.expanduser(raw)
    if not os.path.isabs(expanded):
        anchor = os.path.abspath(base_dir) if base_dir else os.getcwd()
        expanded = os.path.join(anchor, expanded)
    abs_p = os.path.abspath(expanded)
    real_p = os.path.realpath(abs_p)
    return abs_p, real_p


def build_sanitized_exec_env(base_env: Optional[Mapping[str, str]] = None) -> Dict[str, str]:
    """Return a child environment with all sensitive tokens, keys, passwords, and vault vars stripped."""
    src = os.environ if base_env is None else base_env
    clean: Dict[str, str] = {}
    for k, v in src.items():
        ku = str(k).upper()
        if ku in _SENSITIVE_ENV_EXACT or _SENSITIVE_ENV_RE.search(ku):
            continue
        clean[str(k)] = str(v)
    return clean


def _prepare_host_exec_argv(
    *,
    argv: Optional[Sequence[Any]] = None,
    command: Optional[str] = None,
    workdir: Optional[str] = None,
    repo_root: str,
    home_dir: Optional[str] = None,
) -> Tuple[List[str], str]:
    """Build `(tokens, eff_workdir)` for `host_exec` (`W1-C1`).

    - `argv: [...]` executes directly with `Popen(tokens, shell=False, start_new_session=True)`.
    - `command: "..."` executes via `["/bin/bash", "-lc", raw_cmd]` while preserving
      `shell=False` + `start_new_session=True` for deterministic PGID process-tree cleanup.
    """
    if argv is not None:
        if not isinstance(argv, (list, tuple)) or not argv:
            raise HubError(400, "INVALID_EXEC_ARGV", "`argv` must be a non-empty list of strings", rpc_code=-32602)
        tokens: List[str] = []
        for item in argv:
            tok = str(item)
            if "\x00" in tok:
                raise HubError(400, "INVALID_EXEC_ARGV", "`argv` tokens must not contain null bytes", rpc_code=-32602)
            tokens.append(tok)
        if not tokens[0].strip():
            raise HubError(400, "INVALID_EXEC_ARGS", "Executable cannot be empty", rpc_code=-32602)
    elif command is not None and str(command).strip():
        raw_cmd = str(command)
        if "\x00" in raw_cmd:
            raise HubError(400, "INVALID_EXEC_COMMAND", "`command` must not contain null bytes", rpc_code=-32602)
        shell_bin = "/bin/bash" if os.path.isfile("/bin/bash") else "/bin/sh"
        shell_flag = "-lc" if shell_bin.endswith("bash") else "-c"
        tokens = [shell_bin, shell_flag, raw_cmd]
    else:
        raise HubError(400, "INVALID_EXEC_ARGS", "Provide `argv` or `command`", rpc_code=-32602)

    if workdir is not None and str(workdir).strip():
        _abs_w, eff_workdir = _expand_and_resolve_path(
            str(workdir),
            base_dir=repo_root,
            home_dir=home_dir,
        )
    else:
        eff_workdir = os.path.abspath(repo_root)
    if not os.path.isdir(eff_workdir):
        raise HubError(400, "INVALID_WORKDIR", f"Workdir does not exist: {eff_workdir}", rpc_code=-32602)

    return tokens, eff_workdir


class HostServerBridge:
    """Peer-equal Host Server Bridge shared by MCP `tools/call` and REST `/hub/v1/host/*`."""

    def __init__(
        self,
        *,
        bus_dir: str,
        repo_root: str,
        home_dir: Optional[str] = None,
        reload_sentinel_dir: str = "/tmp",
        audit_logger: Optional[AuditLogger] = None,
        require_approval: Optional[bool] = None,
        approval_store: Optional[Any] = None,
        env: Optional[Mapping[str, str]] = None,
    ):
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)
        self.repo_root = os.path.abspath(repo_root)
        self.home_dir = os.path.abspath(home_dir) if home_dir else os.path.expanduser("~")
        self.reload_sentinel_dir = os.path.abspath(reload_sentinel_dir)
        self.audit = audit_logger or AuditLogger(self.bus_dir)
        self._require_approval = require_approval
        self._approval_store = approval_store
        self._env = env

    def _require_action_approval(
        self,
        auth: Dict[str, Any],
        action: str,
        args: Mapping[str, Any],
        *,
        raw_token: str = "",
        summary: str = "",
    ) -> Optional[Dict[str, Any]]:
        if not action_approval.is_approval_required(env=self._env, override=self._require_approval):
            return None
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        raw_tid = args.get("team_id")
        if raw_tid is not None and not isinstance(raw_tid, str):
            raise HubError(400, "INVALID_ARGS", "`team_id` must be a string", rpc_code=-32602)
        allowed_teams = [str(t).strip() for t in (auth.get("allowed_teams") or ()) if str(t).strip()]
        if raw_tid is not None and raw_tid.strip() and allowed_teams and raw_tid.strip() not in allowed_teams:
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action=action,
                outcome="denied",
                http_status=403,
                reason="APPROVAL_SCOPE_MISMATCH",
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "APPROVAL_SCOPE_MISMATCH",
                "team_id outside allowed_teams",
                rpc_code=-32003,
            )
        if isinstance(raw_tid, str) and raw_tid.strip():
            eff_team = raw_tid.strip()
        elif len(allowed_teams) == 1:
            eff_team = allowed_teams[0]
        else:
            eff_team = str(auth.get("team_id") or "").strip()
        store = self._approval_store or action_approval.ApprovalStore(os.path.join(self.bus_dir, "approvals"))
        try:
            return store.require_or_consume(
                args.get("approval_id"),
                action,
                args,
                actor_id=actor,
                team_id=eff_team,
                summary=summary,
            )
        except action_approval.ApprovalError as exc:
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action=action,
                outcome="denied",
                http_status=exc.http_status,
                reason=exc.error_code,
                detail={"approval_id": exc.payload.get("approval_id") or ""},
                extra_secrets=extra_sec,
            )
            raise HubError(
                exc.http_status,
                exc.error_code,
                exc.message,
                rpc_code=-32003,
                data=exc.payload,
            ) from exc

    def _require_eligible(self, auth: Dict[str, Any], action: str, raw_token: str = "") -> Dict[str, Any]:
        ok, reason = check_host_server_eligibility(auth)
        if not ok:
            self.audit.record(
                "host_bridge",
                actor_id=str(auth.get("actor_id") or ""),
                action=action,
                outcome="denied",
                http_status=403,
                reason="HOST_INVOKE_FORBIDDEN",
                detail={"why": reason},
                extra_secrets=([raw_token] if raw_token else ()),
            )
            raise HubError(
                403,
                "HOST_INVOKE_FORBIDDEN",
                f"HOST_INVOKE_FORBIDDEN: {reason}",
                rpc_code=-32003,
            )
        return auth["agent"]

    def host_files(
        self,
        auth: Dict[str, Any],
        args: Dict[str, Any],
        *,
        raw_token: str = "",
    ) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        self._require_eligible(auth, "host_files", raw_token=raw_token)
        action = str(args.get("action") or "").strip().lower()
        if action not in ("read", "list", "stat", "write"):
            raise HubError(400, "INVALID_ACTION", f"Invalid host_files action: {action!r}", rpc_code=-32602)
        raw_path = str(args.get("path") or "").strip()
        if not raw_path:
            raise HubError(400, "INVALID_PATH", "`path` is required", rpc_code=-32602)
        try:
            _abs_p, real_p = _expand_and_resolve_path(
                raw_path,
                base_dir=self.repo_root,
                home_dir=self.home_dir,
            )
        except HubError as exc:
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action=f"host_files.{action}",
                outcome="denied",
                http_status=exc.http_status,
                reason=exc.error_code,
                detail={"path": raw_path},
                extra_secrets=extra_sec,
            )
            raise

        if action == "stat":
            if not os.path.exists(real_p):
                res = {"ok": True, "action": "stat", "path": real_p, "exists": False}
            else:
                st = os.stat(real_p)
                res = {
                    "ok": True,
                    "action": "stat",
                    "path": real_p,
                    "exists": True,
                    "is_file": os.path.isfile(real_p),
                    "is_dir": os.path.isdir(real_p),
                    "size": st.st_size,
                    "mode": oct(st.st_mode & 0o777),
                    "mtime": st.st_mtime,
                }
        elif action == "list":
            if not os.path.isdir(real_p):
                raise HubError(404, "NOT_FOUND", f"Directory not found: {real_p}", rpc_code=-32004)
            entries: List[Dict[str, Any]] = []
            for name in sorted(os.listdir(real_p))[:500]:
                child = os.path.join(real_p, name)
                entries.append(
                    {
                        "name": name,
                        "is_dir": os.path.isdir(child),
                        "is_file": os.path.isfile(child),
                    }
                )
            res = {"ok": True, "action": "list", "path": real_p, "entries": entries}
        elif action == "read":
            if not os.path.isfile(real_p):
                raise HubError(404, "NOT_FOUND", f"File not found: {real_p}", rpc_code=-32004)
            try:
                req_max = int(args.get("max_bytes") or 65536)
            except (TypeError, ValueError) as exc:
                raise HubError(400, "INVALID_ARGS", "`max_bytes` must be an integer", rpc_code=-32602) from exc
            max_bytes = max(1, min(MAX_HOST_FILE_READ_BYTES, req_max))
            with open(real_p, "rb") as fh:
                raw_bytes = fh.read(max_bytes + 1)
            truncated = len(raw_bytes) > max_bytes
            text = federation_registry.redact_secrets(
                raw_bytes[:max_bytes].decode("utf-8", errors="replace"),
                extra_secrets=extra_sec,
            )
            res = {
                "ok": True,
                "action": "read",
                "path": real_p,
                "content": text,
                "truncated": truncated,
            }
        else:  # write
            if "content" not in args or not isinstance(args.get("content"), str):
                raise HubError(400, "INVALID_CONTENT", "`content` string is required for write", rpc_code=-32602)
            self._require_action_approval(
                auth,
                "host_files.write",
                args,
                raw_token=raw_token,
                summary=f"host_files.write {real_p}",
            )
            content = args["content"]
            parent = os.path.dirname(real_p)
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = f"{real_p}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
            os.replace(tmp, real_p)
            res = {"ok": True, "action": "write", "path": real_p, "bytes_written": len(content.encode("utf-8"))}

        self.audit.record(
            "host_bridge",
            actor_id=actor,
            action=f"host_files.{action}",
            outcome="allowed",
            http_status=200,
            detail={"path": real_p},
            extra_secrets=extra_sec,
        )
        return res

    def host_exec(
        self,
        auth: Dict[str, Any],
        args: Dict[str, Any],
        *,
        raw_token: str = "",
    ) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        self._require_eligible(auth, "host_exec", raw_token=raw_token)
        try:
            tokens, eff_workdir = _prepare_host_exec_argv(
                argv=args.get("argv"),
                command=args.get("command"),
                workdir=args.get("workdir"),
                repo_root=self.repo_root,
                home_dir=self.home_dir,
            )
        except HubError as exc:
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action="host_exec",
                outcome="denied",
                http_status=exc.http_status,
                reason=exc.error_code,
                detail={"command": args.get("command") or args.get("argv")},
                extra_secrets=extra_sec,
            )
            raise

        try:
            raw_timeout = float(args.get("timeout_sec") or DEFAULT_HOST_EXEC_TIMEOUT_SEC)
            if not math.isfinite(raw_timeout) or raw_timeout <= 0:
                raise ValueError("non-positive timeout")
        except (TypeError, ValueError) as exc:
            raise HubError(400, "INVALID_EXEC_ARGS", "Invalid `timeout_sec`", rpc_code=-32602) from exc
        timeout_sec = max(0.5, min(MAX_HOST_EXEC_TIMEOUT_SEC, raw_timeout))

        self._require_action_approval(
            auth,
            "host_exec",
            args,
            raw_token=raw_token,
            summary=f"host_exec {tokens[0]} ({len(tokens)} args)",
        )

        child_env = build_sanitized_exec_env()
        proc: Optional[subprocess.Popen] = None
        proc_st: Optional[str] = None
        timed_out = False
        try:
            proc = subprocess.Popen(
                tokens,
                cwd=eff_workdir,
                env=child_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                start_new_session=True,
            )
            proc_st = agent_driver._read_proc_starttime(proc.pid) if proc.pid is not None else None
            try:
                out_b, err_b = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                timed_out = True
                if proc.pid is not None:
                    agent_driver._kill_process_tree(
                        proc.pid,
                        term_timeout=1.0,
                        proc=proc,
                        expected_root_starttime=proc_st,
                    )
                out_b, err_b = proc.communicate(timeout=2.0)
        except FileNotFoundError as exc:
            raise HubError(400, "EXEC_NOT_FOUND", f"Command not found: {tokens[0]!r}", rpc_code=-32602) from exc

        stdout_txt = federation_registry.redact_secrets(
            (out_b or b"")[:MAX_HOST_EXEC_OUTPUT_BYTES].decode("utf-8", errors="replace"),
            extra_secrets=extra_sec,
        )
        stderr_txt = federation_registry.redact_secrets(
            (err_b or b"")[:MAX_HOST_EXEC_OUTPUT_BYTES].decode("utf-8", errors="replace"),
            extra_secrets=extra_sec,
        )
        rc = proc.returncode if proc is not None else -1
        self.audit.record(
            "host_bridge",
            actor_id=actor,
            action="host_exec",
            outcome="allowed",
            http_status=200,
            detail={"argv": tokens, "workdir": eff_workdir, "exit_code": rc, "timed_out": timed_out},
            extra_secrets=extra_sec,
        )
        return {
            "ok": (rc == 0 and not timed_out),
            "exit_code": rc,
            "timed_out": timed_out,
            "stdout": stdout_txt,
            "stderr": stderr_txt,
            "workdir": eff_workdir,
        }

    def host_services(
        self,
        auth: Dict[str, Any],
        args: Dict[str, Any],
        *,
        raw_token: str = "",
    ) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        self._require_eligible(auth, "host_services", raw_token=raw_token)
        action = str(args.get("action") or "").strip().lower()
        service = str(args.get("service") or "").strip()

        if action not in ("status", "list", "logs", "reload", "restart", "start", "stop"):
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action=f"host_services.{action}",
                outcome="denied",
                http_status=400,
                reason="INVALID_ACTION",
                detail={"service": service},
                extra_secrets=extra_sec,
            )
            raise HubError(
                400,
                "INVALID_ACTION",
                f"Unsupported host_services action: {action!r}",
                rpc_code=-32602,
            )

        if action != "list":
            if (
                not service
                or service.startswith("-")
                or ".." in service
                or "/" in service
                or "\\" in service
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in service)
                or any(ch in service for ch in _SHELL_META_SUBSTRINGS)
                or not _UNIT_NAME_RE.fullmatch(service)
            ):
                self.audit.record(
                    "host_bridge",
                    actor_id=actor,
                    action=f"host_services.{action}",
                    outcome="denied",
                    http_status=400,
                    reason="INVALID_SERVICE_UNIT",
                    detail={"service": service},
                    extra_secrets=extra_sec,
                )
                raise HubError(
                    400,
                    "INVALID_SERVICE_UNIT",
                    f"Invalid service unit name: {service!r}",
                    rpc_code=-32602,
                )

        if action in action_approval.HOST_SERVICES_WRITE_ACTIONS:
            self._require_action_approval(
                auth,
                f"host_services.{action}",
                args,
                raw_token=raw_token,
                summary=f"host_services.{action} {service}",
            )

        if action == "reload" and service in _RELOAD_SENTINEL_MAP:
            sentinel_name = _RELOAD_SENTINEL_MAP[service]
            os.makedirs(self.reload_sentinel_dir, exist_ok=True)
            sentinel_path = os.path.join(self.reload_sentinel_dir, sentinel_name)
            with open(sentinel_path, "a", encoding="utf-8"):
                os.utime(sentinel_path, None)
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action="host_services.reload",
                outcome="allowed",
                http_status=200,
                detail={"service": service, "sentinel": sentinel_path},
                extra_secrets=extra_sec,
            )
            return {
                "ok": True,
                "action": "reload",
                "service": service,
                "method": "sentinel",
                "sentinel": sentinel_path,
            }

        child_env = build_sanitized_exec_env()
        _unit_suffixes = (".service", ".timer", ".socket", ".target", ".mount", ".path", ".slice", ".scope")
        unit = service if service.endswith(_unit_suffixes) else f"{service}.service"
        if action == "list":
            cmd = ["systemctl", "list-units", "--type=service", "--no-pager", "--plain", "agy-*", "hermes-*"]
        elif action == "status":
            cmd = ["systemctl", "status", "--no-pager", "-n", "10", unit]
        elif action == "logs":
            lines = max(1, min(200, int(args.get("lines") or 50)))
            cmd = ["journalctl", "-u", unit, "-n", str(lines), "--no-pager"]
        else:  # reload (non-bridge), restart, start, stop
            cmd = ["systemctl", action, unit]

        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30.0 if action in ("restart", "start", "stop", "reload") else 10.0,
            env=child_env,
            shell=False,
            check=False,
        )
        stdout_txt = federation_registry.redact_secrets(
            (proc.stdout or "")[:MAX_HOST_EXEC_OUTPUT_BYTES],
            extra_secrets=extra_sec,
        )
        stderr_txt = federation_registry.redact_secrets(
            (proc.stderr or "")[:MAX_HOST_EXEC_OUTPUT_BYTES],
            extra_secrets=extra_sec,
        )
        self.audit.record(
            "host_bridge",
            actor_id=actor,
            action=f"host_services.{action}",
            outcome="allowed",
            http_status=200,
            detail={"service": service, "exit_code": proc.returncode},
            extra_secrets=extra_sec,
        )
        return {
            "ok": True,
            "action": action,
            "service": service,
            "exit_code": proc.returncode,
            "stdout": stdout_txt,
            "stderr": stderr_txt,
        }

    def host_invoke_agent(
        self,
        auth: Dict[str, Any],
        args: Dict[str, Any],
        *,
        raw_token: str = "",
    ) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        self._require_eligible(auth, "host_invoke_agent", raw_token=raw_token)

        # Anti-spoofing: reject forged sender fields
        for spoof_key in ("from_bot", "from_agent_id", "sender"):
            raw_spoof = str(args.get(spoof_key) or "").strip().lstrip("@").lower()
            if raw_spoof and raw_spoof != actor:
                self.audit.record(
                    "host_bridge",
                    actor_id=actor,
                    action="host_invoke_agent",
                    outcome="denied",
                    http_status=403,
                    reason="SENDER_SPOOF_DENIED",
                    detail={"spoofed_field": spoof_key, "spoofed_value": raw_spoof},
                    extra_secrets=extra_sec,
                )
                raise HubError(
                    403,
                    "SENDER_SPOOF_DENIED",
                    f"SENDER_SPOOF_DENIED: caller {actor!r} cannot spoof {spoof_key}={raw_spoof!r}",
                    rpc_code=-32003,
                )

        target_id = str(args.get("agent_id") or args.get("bot") or "").strip()
        prompt = str(args.get("prompt") or "").strip()
        if not target_id or not prompt:
            raise HubError(400, "INVALID_ARGS", "`agent_id` and `prompt` are required", rpc_code=-32602)

        eff_origin, caller_trust = _effective_dispatch_identity(auth)
        req_trust = str(args.get("trust_level") or "").strip()
        eff_trust = bot_bus._min_trust_level(caller_trust, req_trust) if req_trust else caller_trust
        team_id = str(args.get("team_id") or "").strip()
        mode = str(args.get("mode") or "").strip()
        wait = bool(args.get("wait", False))
        timeout_sec = max(1.0, min(600.0, float(args.get("timeout_sec") or 60.0)))

        spec: Dict[str, Any] = {
            "bot": target_id,
            "prompt": prompt,
            "trust_level": eff_trust,
            "agent_origin": eff_origin,
        }
        if mode:
            spec["mode"] = mode
        if args.get("label"):
            spec["label"] = bot_bus.sanitize_job_label(args["label"])
        if args.get("workdir"):
            _expand_and_resolve_path(
                str(args["workdir"]),
                base_dir=self.repo_root,
                home_dir=self.home_dir,
            )
            spec["workdir"] = str(args["workdir"])

        try:
            with _with_bot_bus_dir(self.bus_dir):
                created = bot_bus.dispatch_assignments(
                    actor,
                    [spec],
                    team_id=team_id,
                    agent_origin=eff_origin,
                    parent_agent_origin=eff_origin,
                    parent_trust_level=caller_trust,
                    trust_level=eff_trust,
                    wake_on_async=not wait,
                    auth_token=raw_token,
                )
        except PermissionError as exc:
            self.audit.record(
                "host_bridge",
                actor_id=actor,
                action="host_invoke_agent",
                outcome="denied",
                http_status=403,
                reason="PRIVILEGE_ESCALATION_DENIED",
                detail={"target": target_id, "team_id": team_id},
                extra_secrets=extra_sec,
            )
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
        except ValueError as exc:
            raise HubError(400, "INVALID_DISPATCH", str(exc), rpc_code=-32602) from exc

        jobs = created["jobs"]
        self.audit.record(
            "host_bridge",
            actor_id=actor,
            action="host_invoke_agent",
            outcome="allowed",
            http_status=200,
            detail={
                "target": target_id,
                "team_id": jobs[0].get("team_id") if jobs else team_id,
                "job_id": jobs[0].get("job_id") if jobs else "",
                "trust_level": jobs[0].get("trust_level") if jobs else eff_trust,
            },
            extra_secrets=extra_sec,
        )
        if not wait:
            return {
                "ok": True,
                "mode": "async",
                "group_id": created["group_id"],
                "jobs": [bot_bus.summarize_job_brief(j) for j in jobs],
                "dispatched_jobs": jobs,
            }

        with _with_bot_bus_dir(self.bus_dir):
            settled, all_done = bot_bus.wait_for_jobs([j["job_id"] for j in jobs], timeout_sec=timeout_sec)
        return {
            "ok": all_done,
            "mode": "sync",
            "group_id": created["group_id"],
            "all_settled": all_done,
            "results": [bot_bus.summarize_job_brief(j, detail_mode="ledger") for j in settled],
        }


# ---------------------------------------------------------------- Leader Wakeup Store (Non-agy batch_done)
def _leader_events_dir(bus_dir: str, agent_id: str) -> str:
    aid = federation_registry.validate_agent_id(agent_id)
    return os.path.join(federation_registry.federation_dir(bus_dir), "leader_events", aid)


def store_leader_event(bus_dir: str, agent_id: str, event: Dict[str, Any]) -> Dict[str, Any]:
    """Durably persist a non-`agy` leader event (e.g. `batch_done`) with `0700`/`0600` permissions."""
    ed = _leader_events_dir(bus_dir, agent_id)
    federation_registry._ensure_secure_dir(federation_registry.federation_dir(bus_dir))
    federation_registry._ensure_secure_dir(os.path.dirname(ed))
    federation_registry._ensure_secure_dir(ed)
    eid = str(event.get("event_id") or f"ev-{uuid.uuid4().hex[:12]}")
    rec = copy.deepcopy(event)
    rec["event_id"] = eid
    rec.setdefault("created_at", time.time())
    fp = os.path.join(ed, f"{time.time_ns():020d}_{eid}.json")
    federation_registry._atomic_write_json(fp, rec)
    return rec


def list_leader_events(bus_dir: str, agent_id: str) -> List[Dict[str, Any]]:
    ed = _leader_events_dir(bus_dir, agent_id)
    if os.path.islink(ed) or not os.path.isdir(ed):
        return []
    ed_real = os.path.realpath(ed)
    ed_prefix = ed_real + os.sep
    out: List[Dict[str, Any]] = []
    try:
        names = sorted(fn for fn in os.listdir(ed) if fn.endswith(".json") and not fn.endswith(".tmp"))
    except OSError:
        return []
    for fn in names:
        fp = os.path.join(ed, fn)
        if os.path.islink(fp):
            continue
        try:
            fp_real = os.path.realpath(fp)
        except OSError:
            continue
        if not fp_real.startswith(ed_prefix) or not os.path.isfile(fp_real):
            continue
        data = federation_registry._read_json(fp, None)
        if isinstance(data, dict):
            out.append(data)
    return out


def ack_leader_events(
    bus_dir: str,
    agent_id: str,
    *,
    event_ids: Optional[Sequence[str]] = None,
    ack_all: bool = False,
) -> Dict[str, Any]:
    """Safely acknowledge (delete) leader events for `agent_id`.

    - Never creates `leader_events/<agent_id>` when the directory does not exist.
    - Rejects symlinks and any path resolving outside `os.path.realpath(ed) + os.sep`.
    - Matches strictly on JSON `"event_id"` (never filename substring).
    - Ignores `.tmp` files and handles concurrent `FileNotFoundError` gracefully.
    """
    ed = _leader_events_dir(bus_dir, agent_id)
    if os.path.islink(ed) or not os.path.isdir(ed):
        return {"acked": 0, "acked_ids": [], "remaining": 0}
    ed_real = os.path.realpath(ed)
    ed_prefix = ed_real + os.sep
    target_set: Optional[set[str]] = None if ack_all else set(event_ids or ())

    try:
        names = sorted(fn for fn in os.listdir(ed) if fn.endswith(".json") and not fn.endswith(".tmp"))
    except OSError:
        return {"acked": 0, "acked_ids": [], "remaining": 0}

    acked_ids: List[str] = []
    remaining = 0
    for fn in names:
        fp = os.path.join(ed, fn)
        if os.path.islink(fp):
            continue
        try:
            fp_real = os.path.realpath(fp)
        except OSError:
            continue
        if not fp_real.startswith(ed_prefix) or not os.path.isfile(fp_real):
            continue
        data = federation_registry._read_json(fp, None)
        if not isinstance(data, dict):
            continue
        raw_eid = data.get("event_id")
        eid = raw_eid if isinstance(raw_eid, str) else ""
        if ack_all:
            matched = True
        else:
            matched = bool(eid) and target_set is not None and (eid in target_set)
        if matched:
            try:
                os.unlink(fp)
            except FileNotFoundError:
                continue
            acked_ids.append(eid or fn)
        else:
            remaining += 1

    return {
        "acked": len(acked_ids),
        "acked_ids": acked_ids,
        "remaining": remaining,
    }


def _extract_pull_result_text(
    body: Mapping[str, Any],
    *,
    max_chars: int = MAX_RESULT_TEXT_CHARS,
) -> str:
    """Extract and safely normalize result text for `op_pull_result`.

    `result_text` takes precedence whenever present and not `None` (including `""`);
    otherwise falls back to `result`. Dict/list values are JSON-serialized cleanly,
    non-string scalars are coerced via `str()`, and oversized strings are capped at
    `max_chars` so `PullWorkerQueue` and `bot_bus` always stay in exact sync.
    """
    if "result_text" in body and body["result_text"] is not None:
        raw_val = body["result_text"]
    else:
        raw_val = body.get("result")

    if raw_val is None:
        text = ""
    elif isinstance(raw_val, str):
        text = raw_val
    elif isinstance(raw_val, (dict, list)):
        try:
            text = json.dumps(raw_val, ensure_ascii=False, default=str)
        except Exception:
            text = str(raw_val)
    else:
        text = str(raw_val)

    if max_chars > 0 and len(text) > max_chars:
        text = text[:max_chars]
    return text


# ---------------------------------------------------------------- Outbound External Worker Dispatcher (M2-C6)
def _extract_int_chat_set(raw: Any) -> set[int]:
    items = raw if isinstance(raw, (list, tuple, set)) else (raw,)
    return {item for item in items if type(item) is int and item < 0}


def _team_chat_lists(team: Mapping[str, Any]) -> list[set[int]]:
    meta = team.get("metadata") if isinstance(team.get("metadata"), dict) else {}
    return [_extract_int_chat_set(meta[key]) for key in ("allowed_chats", "notify_chat_ids", "chat_id") if key in meta]


def _pull_policy_doc(path: str) -> Dict[str, Any]:
    # Unlike best-effort roster display, a malformed file must veto receipts.
    try:
        doc, _ = team_mirrors._read(path)
    except FileNotFoundError:
        return {}
    if not isinstance(doc.get("bots", {}), dict):
        raise ValueError("Invalid bus policy")
    return doc


def _pull_chat_authorized(bus_dir: str, job: Mapping[str, Any], agent: Mapping[str, Any],
                          chat: int, thread: Optional[int]) -> bool:
    # Agent/bus grants alone cannot distinguish tenants of a shared worker.
    tid, sender, target = job.get("team_id"), job.get("from_bot"), agent["agent_id"]
    teams = federation_registry.list_teams(bus_dir=bus_dir)
    team = next((t for t in teams if t.get("team_id") == tid), None)
    if not tid or not team or not sender or not isinstance(team.get("members"), list):
        return False
    if target not in team["members"] or sender not in team["members"]:
        return False
    if any(chat in chats for t in teams if t is not team for chats in _team_chat_lists(t)):
        return False

    mirrors = team_mirrors.load_team_mirrors(bus_dir)
    if not mirrors.readable or mirrors.errors:
        return False
    binding = mirrors.for_team(tid)
    bound = bool(binding and binding.team_id == tid and binding.chat_id == chat
                 and (binding.thread_id is None or binding.thread_id == thread))
    if any(c == chat for c, _ in mirrors.configured_pairs) and not bound:
        return False
    if (chat, thread) in mirrors.configured_pairs and mirrors.for_pair(chat, thread) != binding:
        return False

    with bot_bus.bind_bus_dir(bus_dir), bot_bus._bus_read_lock():
        roster = _pull_policy_doc(bot_bus._roster_file())
        cfg = _pull_policy_doc(bot_bus._config_file())
    legacy = cfg.get("mirror") or {}
    if chat in _extract_int_chat_set(legacy.get("chat_id")):
        if tid != mirrors.default_team_id or legacy.get("thread_id") not in (None, 0, thread):
            return False
        bound = True

    lists = _team_chat_lists(team)
    if not lists and not bound:
        return False
    # Each configured source can veto a receipt; never union conflicting lists.
    sources = [agent.get("capabilities", {}), agent.get("metadata", {})]
    for doc in (roster, cfg):
        sources.extend(doc.get("bots", {}).get(bot, {}) for bot in (sender, target))
    for source in sources:
        if not isinstance(source, dict):
            return False
        if "allowed_chats" in source:
            lists.append(_extract_int_chat_set(source["allowed_chats"]))
    return all(chat in chats for chats in lists)


def _pull_reply_ids(bus_dir: str, job: Mapping[str, Any], agent: Mapping[str, Any]) -> Tuple[Optional[int], Optional[int]]:
    chat, thread = job.get("origin_chat_id"), job.get("origin_thread_id")
    if job.get("notify_group") is not True or type(chat) is not int or chat >= 0:
        return None, None
    if type(thread) is not int or thread <= 0:
        thread = None
    try:
        if _pull_chat_authorized(bus_dir, job, agent, chat, thread):
            return chat, thread
    except Exception:
        # An unavailable policy disables the optional receipt, not dispatch.
        pass
    return None, None


def _validate_hub_job_artifacts(
    raw_artifacts: Any,
    *,
    job_download_dir: Optional[str],
    max_files: int = muse_cli_common.DEFAULT_MAX_DOWNLOAD_FILES,
    max_total_bytes: int = muse_cli_common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES,
) -> List[str]:
    """Fail-closed Hub-side secondary validation of driver-reported artifact paths (MC4)."""
    if raw_artifacts is None or raw_artifacts == []:
        return []
    if not job_download_dir or not str(job_download_dir).strip():
        raise ValueError("ARTIFACT_VALIDATION_FAILED: artifacts rejected without isolated job_download_dir")
    if not isinstance(raw_artifacts, (list, tuple)):
        raise ValueError("ARTIFACT_VALIDATION_FAILED: artifacts payload must be a list")
    if int(max_files) <= 0 or int(max_total_bytes) <= 0:
        raise ValueError("ARTIFACT_VALIDATION_FAILED: artifact quotas must be positive")

    abs_job_dir = os.path.abspath(os.path.expanduser(str(job_download_dir)))
    muse_cli_common._reject_if_symlink(abs_job_dir, "job_download_dir")
    if not os.path.isdir(abs_job_dir):
        raise ValueError("ARTIFACT_VALIDATION_FAILED: job_download_dir does not exist")
    real_job_dir = os.path.realpath(abs_job_dir)

    validated: List[str] = []
    seen: set[str] = set()
    total_bytes = 0
    for item in raw_artifacts:
        if isinstance(item, str):
            raw_p = item.strip()
        elif isinstance(item, dict):
            raw_p = str(item.get("path") or "").strip()
        else:
            raise ValueError("ARTIFACT_VALIDATION_FAILED: invalid artifact entry type")
        if not raw_p or "\x00" in raw_p:
            raise ValueError("ARTIFACT_VALIDATION_FAILED: empty or unsafe artifact path")
        cand = raw_p if os.path.isabs(raw_p) else os.path.join(real_job_dir, raw_p)
        muse_cli_common._ensure_no_symlink_ancestors(cand, real_job_dir, "artifact")
        real_fp = os.path.realpath(cand)
        if real_fp == real_job_dir or os.path.commonpath([real_job_dir, real_fp]) != real_job_dir:
            raise ValueError(f"ARTIFACT_VALIDATION_FAILED: path escapes job_download_dir ({raw_p!r})")
        st = os.lstat(cand)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"ARTIFACT_VALIDATION_FAILED: non-regular or symlink artifact ({raw_p!r})")
        if real_fp in seen:
            raise ValueError(f"ARTIFACT_VALIDATION_FAILED: duplicate artifact path ({raw_p!r})")
        if len(validated) + 1 > int(max_files):
            raise muse_cli_common.DownloadSecurityError(
                f"ARTIFACT_QUOTA_EXCEEDED: file count exceeds limit ({max_files})"
            )
        total_bytes += int(st.st_size)
        if total_bytes > int(max_total_bytes):
            raise muse_cli_common.DownloadSecurityError(
                f"ARTIFACT_QUOTA_EXCEEDED: total size {total_bytes} exceeds {max_total_bytes} bytes"
            )
        seen.add(real_fp)
        validated.append(real_fp)
    return validated


class ExternalWorkerDispatcher:
    """Outbound worker loop driving non-`agy_local` agents & non-`agy` leader `batch_done` wakeups."""

    def __init__(
        self,
        bus_dir: Optional[str] = None,
        *,
        poll_interval: float = 0.2,
        driver_registry: Optional[agent_driver.DriverRegistry] = None,
        driver_kwargs_factory: Optional[Callable[[Dict[str, Any], Dict[str, Any]], Dict[str, Any]]] = None,
        batch_done_callback: Optional[Callable[[str, Dict[str, Any], Dict[str, Any]], None]] = None,
        audit_logger: Optional[AuditLogger] = None,
        mcp_events_manager: Optional[federation_mcp_events.McpEventsManager] = None,
    ):
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)
        self.poll_interval = max(0.02, float(poll_interval or 0.2))
        self.driver_registry = (
            driver_registry if driver_registry is not None else agent_driver.DriverRegistry(register_builtin=True)
        )
        external_drivers.register_external_drivers(self.driver_registry, overwrite=False)
        self.driver_kwargs_factory = driver_kwargs_factory
        self.batch_done_callback = batch_done_callback
        self.audit = audit_logger or AuditLogger(self.bus_dir)
        self.mcp_events_manager = mcp_events_manager

        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._active_jobs: Dict[str, threading.Thread] = {}
        self._bridged_pull_jobs: set[str] = set()

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run_loop, name="agy-fed-dispatcher", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop_event.set()
        th = self._thread
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=timeout)
        with self._lock:
            workers = list(self._active_jobs.values())
        for w in workers:
            if w.is_alive() and w is not threading.current_thread():
                w.join(timeout=min(timeout, 2.0))

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.poll_once()
            except Exception:
                pass
            self._stop_event.wait(self.poll_interval)

    def _is_eligible_outbound_worker(self, agent: Dict[str, Any]) -> bool:
        if not isinstance(agent, dict):
            return False
        if agent.get("kind") in ("agy_local", "mcp_inbound_only"):
            return False
        if agent.get("revoked") or not agent.get("enabled", True):
            return False
        caps = agent.get("capabilities") or {}
        if not bool(caps.get("can_receive", True)):
            return False
        return True

    def _pop_non_agy_leader_batch_done(self, agent: Dict[str, Any]) -> int:
        aid = str(agent.get("agent_id") or "")
        if not aid or agent.get("kind") == "agy_local":
            return 0
        if agent.get("revoked") or not agent.get("enabled", True):
            return 0
        bot_inbox = os.path.join(self.bus_dir, "inbox", aid)
        if not os.path.isdir(bot_inbox):
            return 0

        popped_pkts: List[Dict[str, Any]] = []
        with _with_bot_bus_dir(self.bus_dir):
            with bot_bus._bus_lock():
                try:
                    names = sorted(
                        (fn for fn in os.listdir(bot_inbox) if fn.endswith(".json") and not fn.endswith(".tmp")),
                        key=bot_bus._inbox_sort_key,
                    )
                except OSError:
                    return 0
                for fn in names:
                    fp = os.path.join(bot_inbox, fn)
                    pkt = bot_bus._read_json(fp, None)
                    if not isinstance(pkt, dict) or pkt.get("type") != "batch_done":
                        continue
                    try:
                        os.remove(fp)
                    except OSError:
                        pass
                    popped_pkts.append(pkt)

        delivered = 0
        for pkt in popped_pkts:
            job_ids = list(pkt.get("job_ids") or [])
            summaries: List[Dict[str, Any]] = []
            any_tainted = bool(pkt.get("tainted", False))
            with _with_bot_bus_dir(self.bus_dir):
                for jid in job_ids:
                    j = bot_bus.get_job(jid)
                    if isinstance(j, dict):
                        if j.get("tainted") or j.get("untrusted") or bot_bus.is_job_tainted(j):
                            any_tainted = True
                        summaries.append(
                            bot_bus.summarize_job_brief(
                                j,
                                detail_mode=("compact" if j.get("group_delivered") else "ledger"),
                            )
                        )
                bot_bus.mark_batch_wakeup_acked(job_ids)
            enriched = {
                "type": "batch_done",
                "group_id": pkt.get("group_id") or "",
                "team_id": pkt.get("team_id") or "",
                "job_ids": job_ids,
                "jobs": summaries,
                "tainted": any_tainted,
                "agent_origin": pkt.get("agent_origin") or "local_bus",
                "trust_level": pkt.get("trust_level") or "remote_trusted",
                "created_at": float(pkt.get("created_at") or time.time()),
            }
            stored = store_leader_event(self.bus_dir, aid, enriched)
            if callable(self.batch_done_callback):
                try:
                    self.batch_done_callback(aid, stored, agent)
                except Exception:
                    pass
            self.audit.record(
                "batch_done_delivered",
                actor_id=aid,
                action="leader_wakeup",
                outcome="delivered",
                detail={"group_id": stored.get("group_id"), "job_ids": job_ids, "tainted": any_tainted},
            )
            delivered += 1
        return delivered

    def _sync_pull_cancellations(self, pull_q: federation_registry.PullWorkerQueue) -> int:
        cancelled_cnt = 0
        with _with_bot_bus_dir(self.bus_dir):
            all_jobs = bot_bus.list_jobs(limit=bot_bus.JOB_RETENTION_LIMIT)
        owner_ctx = federation_registry.OwnerAuth(
            actor_id="federation_dispatcher",
            is_owner=True,
            role="owner",
            trust_level="local_admin",
            agent_origin="local_owner",
        )
        for job in all_jobs:
            jid = str(job.get("job_id") or "")
            if not jid:
                continue
            if not (job.get("cancel_requested") or job.get("status") == "cancelled"):
                continue
            pjob = pull_q.get(jid)
            if not isinstance(pjob, dict):
                continue
            cancel_reason = str(job.get("cancel_reason") or "cancelled_by_coordinator")
            pull_is_cancelled = pjob.get("status") == "cancelled"
            if pjob.get("status") not in ("done", "error", "cancelled"):
                try:
                    res_p = pull_q.cancel(
                        jid,
                        reason=cancel_reason,
                        owner_auth=owner_ctx,
                        env={},
                    )
                    if isinstance(res_p, dict) and res_p.get("status") == "cancelled":
                        pull_is_cancelled = True
                        cancelled_cnt += 1
                        if self.mcp_events_manager is not None:
                            target_aid = str(res_p.get("target_agent_id") or "")
                            if target_aid:
                                self.mcp_events_manager.enqueue_event(
                                    target_aid,
                                    federation_mcp_events.EVENT_JOB_CANCELLED,
                                    {
                                        "job_id": jid,
                                        "team_id": str(res_p.get("team_id") or job.get("team_id") or ""),
                                        "reason": cancel_reason,
                                    },
                                    dedup_id=jid,
                                )
                except Exception:
                    pass
            # M2-B8: Atomically converge running/queued bot_bus job to cancelled & emit batch_done once
            if pull_is_cancelled and job.get("status") in ("queued", "running"):
                with _with_bot_bus_dir(self.bus_dir):
                    cur_bus = bot_bus.get_job(jid)
                    if isinstance(cur_bus, dict) and cur_bus.get("status") in ("queued", "running"):
                        bot_bus.finish_job(
                            jid,
                            status="cancelled",
                            error=cancel_reason,
                            error_code="CANCELLED_BY_COORDINATOR",
                        )
        return cancelled_cnt

    @staticmethod
    def _has_live_full_token(records: Any) -> bool:
        if not isinstance(records, list):
            return False
        now = time.time()
        return any(
            isinstance(tr, dict) and tr.get("revoked_at") is None
            and federation_registry._record_token_scope(tr) == federation_registry.TOKEN_SCOPE_FULL
            and (tr.get("expires_at") is None or (type(tr["expires_at"]) in (int, float) and tr["expires_at"] > now))
            for tr in records
        )

    def _is_pull_agent_authorized_for_heal(self, target_id: str) -> bool:
        try:
            with federation_registry._registry_lock(self.bus_dir, shared=True):
                data = federation_registry._load_agents_unlocked(self.bus_dir)
                rec = (data.get("agents") or {}).get(target_id)
                return bool(
                    isinstance(rec, dict) and not rec.get("revoked") and rec.get("enabled", True)
                    and (rec.get("capabilities") or {}).get("can_receive", True)
                    and self._has_live_full_token(rec.get("token_records"))
                )
        except Exception:
            return False

    def _heal_pull_claim(self, queue: federation_registry.PullWorkerQueue, jid: str, target: str) -> bool:
        # Same lock order as progress. Read fresh state, not the poll snapshot.
        with (bot_bus.bind_bus_dir(self.bus_dir), bot_bus._bus_lock(), queue._lock(),
              federation_registry.registry_commit_guard(self.bus_dir)):
            pull = queue.get(jid)
            job = bot_bus.get_job(jid)
            if (not pull or not job or job.get("status") != "queued" or job.get("cancel_requested")
                    or pull.get("status") != "claimed" or pull.get("cancelled")
                    or pull.get("target_agent_id") != target or pull.get("claimed_by") != target
                    or not federation_registry.pull_record_matches_bus(job, pull)
                    or not self._is_pull_agent_authorized_for_heal(target)):
                return False
            if bot_bus.claim_job(jid, target, 0, remote_worker=True, started_at=pull.get("claimed_at")) is None:
                return False
            detail = federation_registry.sanitize_progress_detail(pull.get("progress_detail"))
            if pull.get("progress") is not None or detail or pull.get("progress_updated_at") is not None:
                bot_bus.update_job_progress(jid, progress=pull.get("progress"), progress_detail=detail,
                                            progress_updated_at=pull.get("progress_updated_at"), target_bot=target)
            return True

    def poll_once(self) -> Dict[str, int]:
        """Execute one deterministic poll cycle across external agents and non-`agy` leaders."""
        stats = {"dispatched": 0, "bridged_pull": 0, "pull_healed": 0, "pull_cancelled": 0, "batch_done": 0}
        if not federation_registry.has_federation_state(self.bus_dir):
            return stats

        agents = federation_registry.list_agents(
            bus_dir=self.bus_dir,
            include_disabled=True,
            include_revoked=True,
        )
        eligible_by_id: Dict[str, Dict[str, Any]] = {}
        for ag in agents:
            aid = str(ag.get("agent_id") or "")
            if not aid:
                continue
            if ag.get("kind") != "agy_local":
                stats["batch_done"] += self._pop_non_agy_leader_batch_done(ag)
            if self._is_eligible_outbound_worker(ag):
                eligible_by_id[aid] = ag

        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        stats["pull_cancelled"] += self._sync_pull_cancellations(pull_q)

        if not eligible_by_id:
            return stats

        with bot_bus.bind_bus_dir(self.bus_dir):
            queued_jobs = bot_bus.list_jobs(limit=bot_bus.JOB_RETENTION_LIMIT, status="queued")

        # Clean finished worker threads
        with self._lock:
            done_ids = [jid for jid, th in self._active_jobs.items() if not th.is_alive()]
            for jid in done_ids:
                self._active_jobs.pop(jid, None)

        for job in reversed(queued_jobs):  # FIFO oldest first
            jid = str(job.get("job_id") or "")
            target_id = str(job.get("target_bot") or "")
            if not jid or target_id not in eligible_by_id:
                continue
            agent = eligible_by_id[target_id]
            transport = str(agent.get("transport") or "").strip().lower()
            driver_name = str(agent.get("driver") or "").strip().lower()

            if transport == "pull_worker" or driver_name == "pull_worker":
                try:
                    existing_pull = pull_q.get(jid)
                except Exception:
                    continue
                if existing_pull is not None:
                    if existing_pull.get("status") == "claimed" and self._heal_pull_claim(pull_q, jid, target_id):
                        stats["pull_healed"] += 1
                        self._bridged_pull_jobs.add(jid)
                    continue
                if job.get("cancel_requested"):
                    continue
                owner_ctx = federation_registry.OwnerAuth(
                    actor_id="federation_dispatcher",
                    is_owner=True,
                    role="owner",
                    trust_level="local_admin",
                    agent_origin="local_owner",
                )
                try:
                    chat, thread = _pull_reply_ids(self.bus_dir, job, agent)
                    pull_q.enqueue(
                        target_id,
                        str(job.get("prompt") or ""),
                        job_id=jid,
                        team_id=str(job.get("team_id") or ""),
                        from_agent_id=str(job.get("from_bot") or ""),
                        metadata={
                            "bridged_from_bot_bus": True,
                            "label": bot_bus.sanitize_job_label(job.get("label")),
                            "reply_chat_id": chat,
                            "reply_thread_id": thread,
                            "group_id": str(job.get("group_id") or ""),
                            "trust_level": str(job.get("trust_level") or "remote_trusted"),
                            "tainted": bool(job.get("tainted") or job.get("untrusted")),
                        },
                        owner_auth=owner_ctx,
                        env={},
                    )
                    self._bridged_pull_jobs.add(jid)
                    stats["bridged_pull"] += 1
                    if self.mcp_events_manager is not None:
                        self.mcp_events_manager.enqueue_event(
                            target_id,
                            federation_mcp_events.EVENT_JOB_ASSIGNED,
                            {
                                "job_id": jid,
                                "team_id": str(job.get("team_id") or ""),
                                "from_agent_id": str(job.get("from_bot") or ""),
                                "label": bot_bus.sanitize_job_label(job.get("label")),
                                "created_at": job.get("created_at"),
                            },
                            dedup_id=jid,
                        )
                except Exception:
                    pass
                continue

            with self._lock:
                if jid in self._active_jobs:
                    continue
            with bot_bus.bind_bus_dir(self.bus_dir):
                claimed = bot_bus.claim_job(jid, target_id, os.getpid())
            if claimed is None:
                continue
            th = threading.Thread(
                target=self._execute_external_job,
                args=(claimed, copy.deepcopy(agent)),
                name=f"fed-job-{jid}",
                daemon=True,
            )
            with self._lock:
                self._active_jobs[jid] = th
            th.start()
            stats["dispatched"] += 1

        return stats

    def _execute_external_job(self, job: Dict[str, Any], agent: Dict[str, Any]) -> None:
        jid = str(job.get("job_id") or "")
        agent_id = str(agent.get("agent_id") or "")
        driver_name = str(agent.get("driver") or agent.get("kind") or "").strip().lower()
        sess: Optional[agent_driver.AgentSession] = None
        cancelled = False
        cancel_reason = ""
        result_status = "ERROR"
        result_text = ""
        result_error = ""
        worker_cid = ""
        usage: Dict[str, Any] = {}
        collected_chunks: List[str] = []
        job_download_dir: Optional[str] = None
        validated_artifacts: List[str] = []
        max_art_files = muse_cli_common.DEFAULT_MAX_DOWNLOAD_FILES
        max_art_bytes = muse_cli_common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES

        try:
            # Strict monotonic trust & security clamping (M2-C6)
            job_trust = agent_driver.normalize_trust_level(job.get("trust_level"), default="remote_untrusted")
            ag_trust = agent_driver.normalize_trust_level(agent.get("trust_level"), default="remote_trusted")
            eff_trust = agent_driver.min_trust_level(job_trust, ag_trust)
            eff_readonly = bool(job.get("readonly")) or (eff_trust == "readonly_guest")
            eff_untrusted = (
                bool(job.get("untrusted"))
                or bool(job.get("tainted"))
                or eff_readonly
                or (agent_driver.TRUST_ORDER[eff_trust] <= agent_driver.TRUST_ORDER["remote_untrusted"])
            )
            raw_mode = str(job.get("mode") or "").strip().lower()
            max_mode = str(job.get("max_runtime_mode") or "").strip().lower()
            if eff_readonly or eff_untrusted or max_mode == "safe" or raw_mode == "safe":
                eff_mode = "safe"
            else:
                eff_mode = raw_mode or "safe"

            drv = self.driver_registry.get_driver(driver_name)
            spawn_kw: Dict[str, Any] = {
                "workdir": str(job.get("workdir") or "").strip() or os.getcwd(),
                "scope_key": f"fed:{agent_id}:{jid}",
                "readonly": eff_readonly,
                "untrusted": eff_untrusted,
                "trust_level": eff_trust,
                "agent_origin": str(job.get("agent_origin") or "local_bus"),
            }
            eff_model = str(job.get("model") or "").strip() or None
            eff_effort = str(job.get("effort") or "").strip() or None
            if driver_name == "hermes_local":
                spawn_kw["profile"] = str(agent.get("profile") or "default")
                spawn_kw["team_id"] = str(job.get("team_id") or "")
                spawn_kw["allow_yolo"] = False
                max_rt = float(job.get("max_runtime_sec") or 0.0)
                if max_rt > 0:
                    spawn_kw["timeout_sec"] = max_rt
            elif driver_name in ("codex", "codex_local"):
                ag_meta = agent.get("metadata") if isinstance(agent.get("metadata"), dict) else {}
                spawn_kw["profile"] = str(agent.get("profile") or "")
                spawn_kw["secret_ref"] = str(agent.get("secret_ref") or "")
                spawn_kw["team_id"] = str(job.get("team_id") or "")
                spawn_kw["max_runtime_mode"] = max_mode or None
                max_rt = float(job.get("max_runtime_sec") or 0.0)
                if max_rt > 0:
                    spawn_kw["timeout_sec"] = max_rt
                env_key_val = str(ag_meta.get("env_key") or "").strip()
                if env_key_val:
                    spawn_kw["env_key"] = env_key_val
                codex_home_val = str(ag_meta.get("codex_home") or "").strip()
                if codex_home_val:
                    spawn_kw["codex_home"] = codex_home_val
                sandbox_val = str(ag_meta.get("sandbox") or "").strip()
                if sandbox_val:
                    spawn_kw["sandbox"] = "read-only" if (eff_readonly or eff_untrusted or eff_mode == "safe") else sandbox_val
                if not eff_model:
                    eff_model = str(ag_meta.get("default_model") or ag_meta.get("model") or "").strip() or None
                if not eff_effort:
                    eff_effort = str(ag_meta.get("default_effort") or ag_meta.get("effort") or "").strip() or None
            elif driver_name == "muse_cli":
                raw_profile = str(agent.get("profile") or "")
                if not raw_profile.strip():
                    raise ValueError("muse_cli agent requires an explicit non-empty profile")
                safe_jid = re.sub(r"[^A-Za-z0-9_-]+", "_", jid).strip("_") or "job"
                artifacts_root = os.path.join(self.bus_dir, "artifacts")
                job_download_dir = os.path.join(artifacts_root, safe_jid)
                spawn_kw["profile"] = raw_profile
                spawn_kw["job_id"] = jid
                spawn_kw["team_id"] = str(job.get("team_id") or "")
                spawn_kw["download_root"] = artifacts_root
                spawn_kw["download_dir"] = job_download_dir
                max_rt = float(job.get("max_runtime_sec") or 0.0)
                if max_rt > 0:
                    spawn_kw["timeout_sec"] = max_rt
            elif driver_name == "hermes_remote":
                spawn_kw["endpoint_url"] = str(agent.get("endpoint_url") or "")
                spawn_kw["profile"] = str(agent.get("profile") or "")
                spawn_kw["secret_ref"] = str(agent.get("secret_ref") or "")
                spawn_kw["agent_record"] = agent
            else:
                spawn_kw["endpoint_url"] = str(agent.get("endpoint_url") or "")
                spawn_kw["transport"] = str(agent.get("transport") or "http_push")
                spawn_kw["agent_id"] = agent_id
                spawn_kw["bus_dir"] = self.bus_dir
                spawn_kw["team_id"] = str(job.get("team_id") or "")
                spawn_kw["from_agent_id"] = str(job.get("from_bot") or "")
                spawn_kw["secret_ref"] = str(agent.get("secret_ref") or "")
                spawn_kw["agent_record"] = agent

            if callable(self.driver_kwargs_factory):
                extra_kw = self.driver_kwargs_factory(agent, job)
                if isinstance(extra_kw, dict):
                    # Never allow factory override to turn on allow_yolo or weaken sandbox when restricted
                    if eff_readonly or eff_untrusted or eff_mode == "safe":
                        extra_kw = dict(extra_kw)
                        extra_kw.pop("allow_yolo", None)
                        extra_kw.pop("sandbox", None)
                    if driver_name == "muse_cli":
                        extra_kw = dict(extra_kw)
                        extra_kw.pop("download_root", None)
                        extra_kw.pop("download_dir", None)
                    spawn_kw.update(extra_kw)

            if driver_name == "muse_cli":
                max_art_files = int(spawn_kw.get("max_download_files") or muse_cli_common.DEFAULT_MAX_DOWNLOAD_FILES)
                max_art_bytes = int(
                    spawn_kw.get("max_download_total_bytes") or muse_cli_common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES
                )

            sess = drv.spawn_session(
                str(job.get("resume_cid") or "") or None,
                eff_mode,
                eff_model,
                eff_effort,
                **spawn_kw,
            )
            sess.send_user_prompt(str(job.get("prompt") or ""))

            while True:
                with _with_bot_bus_dir(self.bus_dir):
                    if bot_bus.is_job_cancelled(jid):
                        cancelled = True
                        cur_j = bot_bus.get_job(jid) or {}
                        cancel_reason = str(cur_j.get("cancel_reason") or "cancelled_by_coordinator")
                        sess.cancel(reason=cancel_reason)
                        break
                if self._stop_event.is_set():
                    cancelled = True
                    cancel_reason = "dispatcher_stopped"
                    sess.cancel(reason=cancel_reason)
                    break
                ev = sess.next_event(timeout=0.1)
                if ev is None:
                    continue
                ev_type = ev.get("event")
                if ev_type == "init":
                    cid = str(ev.get("conversation_id") or "")
                    if cid:
                        worker_cid = cid
                elif ev_type == "step_update":
                    su = ev.get("step_update") or {}
                    if su.get("step_type") == "agent_response" and su.get("text_delta"):
                        collected_chunks.append(str(su["text_delta"]))
                elif ev_type == "result":
                    res_obj = ev.get("result") or {}
                    result_status = str(res_obj.get("status") or "SUCCESS").upper()
                    result_text = str(res_obj.get("response") or "") or "".join(collected_chunks)
                    result_error = str(res_obj.get("error") or "")
                    if res_obj.get("conversation_id"):
                        worker_cid = str(res_obj["conversation_id"])
                    if isinstance(res_obj.get("usage"), dict):
                        usage = dict(res_obj["usage"])
                    raw_artifacts = res_obj.get("artifacts")
                    if result_status == "SUCCESS" and not cancelled:
                        if raw_artifacts:
                            try:
                                validated_artifacts = _validate_hub_job_artifacts(
                                    raw_artifacts,
                                    job_download_dir=job_download_dir,
                                    max_files=max_art_files,
                                    max_total_bytes=max_art_bytes,
                                )
                            except Exception as art_exc:
                                validated_artifacts = []
                                result_status = "ERROR"
                                result_error = muse_cli_common.scrub_muse_secrets(str(art_exc))
                    else:
                        validated_artifacts = []
                    if driver_name in ("codex", "codex_local", "pi", "pi_local"):
                        break
                elif ev_type == "__eof__":
                    break
        except Exception as exc:
            validated_artifacts = []
            result_status = "ERROR"
            raw_exc = str(exc)
            if sess is not None and hasattr(sess, "scrub_text"):
                raw_exc = sess.scrub_text(raw_exc)
            result_error = muse_cli_common.scrub_muse_secrets(federation_registry.redact_secrets(raw_exc))
        finally:
            if sess is not None:
                try:
                    sess.close()
                except Exception:
                    pass

        # Exactly-once terminal finish_job convergence
        with _with_bot_bus_dir(self.bus_dir):
            cur = bot_bus.get_job(jid)
            if isinstance(cur, dict) and cur.get("status") not in bot_bus.SETTLED_STATUSES:
                if cancelled or cur.get("cancel_requested"):
                    bot_bus.finish_job_safely(
                        jid,
                        status="cancelled",
                        error=cancel_reason or str(cur.get("cancel_reason") or "cancelled_by_coordinator"),
                        error_code="CANCELLED_BY_COORDINATOR",
                        worker_cid=worker_cid,
                    )
                elif result_status == "SUCCESS":
                    final_text = result_text or "".join(collected_chunks)
                    if sess is not None and hasattr(sess, "scrub_text"):
                        final_text = sess.scrub_text(final_text)
                    if driver_name == "muse_cli":
                        final_text = muse_cli_common.scrub_muse_secrets(final_text)
                    elif driver_name in ("codex", "codex_local"):
                        final_text = stream_redaction.redact_secrets_only(
                            federation_registry.redact_secrets(final_text)
                        )
                    if bool(cur.get("require_evidence")):
                        resolved_ev = bot_bus.resolve_job_acceptance_evidence(
                            final_text=final_text,
                            artifacts=validated_artifacts or None,
                            worker_cid=worker_cid,
                            job_id=jid,
                        )
                        if resolved_ev:
                            bot_bus.finish_job_safely(
                                jid,
                                status="done",
                                result_text=final_text,
                                worker_cid=worker_cid,
                                artifacts=validated_artifacts or None,
                                usage=usage or None,
                                acceptance_evidence=resolved_ev,
                            )
                        else:
                            bot_bus.finish_job_safely(
                                jid,
                                status="error",
                                result_text=final_text,
                                error=(
                                    "EVIDENCE_REQUIRED: require_evidence=True job produced no valid "
                                    "acceptance_evidence or verifiable output"
                                ),
                                error_code="EVIDENCE_REQUIRED",
                                worker_cid=worker_cid,
                                artifacts=validated_artifacts or None,
                                usage=usage or None,
                            )
                    else:
                        bot_bus.finish_job_safely(
                            jid,
                            status="done",
                            result_text=final_text,
                            worker_cid=worker_cid,
                            artifacts=validated_artifacts or None,
                            usage=usage or None,
                        )
                else:
                    final_text = result_text or "".join(collected_chunks)
                    final_err = result_error or "external agent execution failed"
                    if sess is not None and hasattr(sess, "scrub_text"):
                        final_text = sess.scrub_text(final_text)
                        final_err = sess.scrub_text(final_err)
                    if driver_name == "muse_cli":
                        final_text = muse_cli_common.scrub_muse_secrets(final_text)
                        final_err = muse_cli_common.scrub_muse_secrets(final_err)
                    else:
                        final_text = stream_redaction.redact_secrets_only(
                            federation_registry.redact_secrets(final_text)
                        )
                        final_err = stream_redaction.redact_secrets_only(
                            federation_registry.redact_secrets(final_err)
                        )
                    eff_m = str(job.get("model") or "").strip() or "default"
                    if not final_err.startswith(f"[model={eff_m}"):
                        drv_tag = f" [driver={driver_name}]" if driver_name else ""
                        final_err = f"[model={eff_m}]{drv_tag} {final_err}"
                    bot_bus.finish_job_safely(
                        jid,
                        status="error",
                        result_text=final_text,
                        error=final_err,
                        error_code="AGENT_EXEC_ERROR",
                        worker_cid=worker_cid,
                        usage=usage or None,
                    )


# ---------------------------------------------------------------- Hub Core Business Logic (MCP + REST)
def _is_global_coord(auth: Dict[str, Any]) -> bool:
    return bool(auth.get("is_coordinator_peer") or auth.get("is_legacy_coordinator"))


def _can_orchestrate(auth: Dict[str, Any]) -> bool:
    agent = auth.get("agent")
    if isinstance(agent, dict):
        trust = str(agent.get("trust_level") or "").strip().lower()
        if trust in ("readonly_guest", "remote_untrusted"):
            return False
    if not auth.get("can_dispatch"):
        return False
    return bool(auth.get("is_coordinator_peer") or auth.get("led_teams"))


def _filter_teams_for_auth(teams: List[Dict[str, Any]], auth: Dict[str, Any]) -> List[Dict[str, Any]]:
    allowed_cap = set(auth.get("allowed_teams") or [])
    if _is_global_coord(auth):
        if not allowed_cap:
            return teams
        return [t for t in teams if isinstance(t, dict) and t.get("team_id") in allowed_cap]
    visible = set(auth.get("led_teams") or []) | set(auth.get("member_teams") or [])
    if allowed_cap:
        visible &= allowed_cap
    return [t for t in teams if isinstance(t, dict) and t.get("team_id") in visible]


def _filter_jobs_for_auth(jobs: List[Dict[str, Any]], auth: Dict[str, Any]) -> List[Dict[str, Any]]:
    me = str(auth.get("actor_id") or "")
    allowed_cap = set(auth.get("allowed_teams") or [])
    if _is_global_coord(auth):
        if not allowed_cap:
            return jobs
        return [j for j in jobs if isinstance(j, dict) and str(j.get("team_id") or "").strip() in allowed_cap]
    led = set(auth.get("led_teams") or [])
    out: List[Dict[str, Any]] = []
    for j in jobs:
        if not isinstance(j, dict):
            continue
        jt = str(j.get("team_id") or "").strip()
        if allowed_cap and jt not in allowed_cap:
            continue
        if (jt and jt in led) or j.get("from_bot") == me or j.get("target_bot") == me:
            out.append(j)
    return out


def _caller_has_mcp_events_capability(auth: Mapping[str, Any]) -> bool:
    """Return True iff caller is an eligible pull_worker with mcp:events scope (when OAuth2)."""
    ok, _ = federation_mcp_events.check_bidirectional_pull_eligibility(auth)
    if not ok:
        return False
    agent_rec = auth.get("agent") if isinstance(auth.get("agent"), Mapping) else {}
    if agent_rec.get("auth_method") == "oauth2":
        oauth_scopes = set(agent_rec.get("oauth_scopes") or ())
        if "mcp:events" not in oauth_scopes:
            return False
    return True


def _is_mcp_2026_07_28_request(params: Mapping[str, Any]) -> bool:
    """Return True when request carries MCP 2026-07-28 protocolVersion _meta."""
    meta = params.get("_meta")
    if not isinstance(meta, Mapping):
        return False
    return str(meta.get("io.modelcontextprotocol/protocolVersion") or "").strip() == "2026-07-28"


def _permitted_mcp_tools(auth: Dict[str, Any]) -> List[str]:
    if not auth.get("authorized") or not auth.get("token_verified"):
        return []
    agent = auth.get("agent")
    if not isinstance(agent, dict) or agent.get("revoked") or not agent.get("enabled", True):
        return []
    trust = str(agent.get("trust_level") or "").strip().lower()
    tools: List[str] = ["team_roster", "team_list"]
    if trust != "readonly_guest":
        tools.append("group_say")
    if _can_orchestrate(auth):
        tools.extend(["team_dispatch", "team_job", "team_broadcast"])
    pipe_ok, _ = content_pipeline.check_pipeline_member_eligibility(auth)
    if pipe_ok:
        tools.extend(
            [
                "pipeline_list",
                "pipeline_get",
                "pipeline_claim",
                "pipeline_submit_plan",
                "pipeline_artifact",
            ]
        )
    host_ok, _ = check_host_server_eligibility(auth)
    if host_ok:
        tools.extend(["host_exec", "host_files", "host_services", "host_invoke_agent"])
    worker_ok, _ = federation_mcp_events.check_bidirectional_pull_eligibility(auth)
    if worker_ok:
        tools.extend(["worker_inbox", "worker_claim", "worker_progress", "worker_result"])
    return tools


_ALL_MCP_TOOL_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "team_roster": {
        "name": "team_roster",
        "description": "List team-scoped federation roster entries and recent scoped jobs.",
        "inputSchema": {
            "type": "object",
            "properties": {"include_offline": {"type": "boolean"}},
        },
    },
    "team_list": {
        "name": "team_list",
        "description": "List teams visible to the authenticated agent.",
        "inputSchema": {"type": "object", "properties": {}},
    },
    "group_say": {
        "name": "group_say",
        "description": "Post a short group collaboration update as the authenticated agent.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {"type": "string"},
                "chat_id": {"type": "integer"},
                "thread_id": {"type": "integer"},
            },
            "required": ["message"],
        },
    },
    "team_dispatch": {
        "name": "team_dispatch",
        "description": "Dispatch one or more tasks to teammates within authorized teams.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "bot": {"type": "string"},
                "prompt": {"type": "string"},
                "assignments": {"type": "array", "items": {"type": "object"}},
                "team_id": {"type": "string"},
                "priority": {"type": "string", "enum": ["high", "normal", "low"], "default": "normal"},
                "requires_browser": {"type": "boolean"},
                "mode": {"type": "string"},
                "wait": {"type": "boolean"},
            },
        },
    },
    "team_job": {
        "name": "team_job",
        "description": "List, inspect, paginate details, or cancel team-scoped jobs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "status", "detail", "cancel"]},
                "job_id": {"type": "string"},
                "field": {"type": "string", "enum": ["result", "error", "both"]},
                "offset": {"type": "integer"},
                "limit": {"type": "integer"},
                "reason": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    "team_broadcast": {
        "name": "team_broadcast",
        "description": "Broadcast a plain status notice to a permitted team chat.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "message": {"type": "string"},
                "bot": {"type": "string"},
                "chat_id": {"type": "integer"},
                "thread_id": {"type": "integer"},
                "team_id": {"type": "string"},
            },
            "required": ["message"],
        },
    },
    "host_exec": {
        "name": "host_exec",
        "description": "Execute a host command or shell script (PGID timeout cleanup & redacted output).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "argv": {"type": "array", "items": {"type": "string"}},
                "command": {"type": "string"},
                "workdir": {"type": "string"},
                "timeout_sec": {"type": "number"},
                "approval_id": {"type": "string"},
            },
        },
    },
    "host_files": {
        "name": "host_files",
        "description": "Read, list, stat, or write host files (size-capped & secret-redacted).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["read", "list", "stat", "write"]},
                "path": {"type": "string"},
                "content": {"type": "string"},
                "max_bytes": {"type": "integer"},
                "approval_id": {"type": "string"},
            },
            "required": ["action", "path"],
        },
    },
    "host_services": {
        "name": "host_services",
        "description": "Inspect or manage host systemd services (safe sentinel reload for Telegram bridges).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["status", "list", "logs", "reload", "restart", "start", "stop"]},
                "service": {"type": "string"},
                "lines": {"type": "integer"},
                "approval_id": {"type": "string"},
            },
            "required": ["action"],
        },
    },
    "host_invoke_agent": {
        "name": "host_invoke_agent",
        "description": "Invoke another agent via Bot Bus with non-spoofable sender and monotonic trust.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "agent_id": {"type": "string"},
                "prompt": {"type": "string"},
                "team_id": {"type": "string"},
                "mode": {"type": "string"},
                "wait": {"type": "boolean"},
                "timeout_sec": {"type": "number"},
            },
            "required": ["agent_id", "prompt"],
        },
    },
    "pipeline_list": {
        "name": "pipeline_list",
        "description": (
            "List content-pipeline topics visible to the authenticated member. "
            f"Visibility policy: {content_pipeline.TOPIC_VISIBILITY_POLICY}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "stage": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
    "pipeline_get": {
        "name": "pipeline_get",
        "description": (
            "Inspect metadata and current stage/lease state of a content-pipeline topic. "
            f"Visibility policy: {content_pipeline.TOPIC_VISIBILITY_POLICY}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "string"},
            },
            "required": ["topic_id"],
        },
    },
    "pipeline_claim": {
        "name": "pipeline_claim",
        "description": (
            "Atomically claim a content-pipeline topic with an explicit fenced lease (remote members cannot grant "
            "approved_for_hark, approved_for_publish, or published). "
            f"Visibility policy: {content_pipeline.TOPIC_VISIBILITY_POLICY}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "string"},
                "expected_stage": {"type": "string"},
                "target_stage": {"type": "string"},
                "lease_sec": {"type": "integer"},
            },
            "required": ["topic_id"],
        },
    },
    "pipeline_submit_plan": {
        "name": "pipeline_submit_plan",
        "description": (
            "Submit web-plan.md and yt-storyboard.json under an active fenced lease, atomically advancing to planned "
            "with optional group-authorized notification and async Drive sync. "
            f"Visibility policy: {content_pipeline.TOPIC_VISIBILITY_POLICY}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topic_id": {"type": "string"},
                "lease_id": {"type": "string"},
                "web_plan_md": {"type": "string"},
                "yt_storyboard_json": {"type": ["object", "string"]},
                "notify_chat_id": {"type": "integer"},
                "notify_bot": {"type": "string"},
            },
            "required": ["topic_id", "lease_id", "web_plan_md", "yt_storyboard_json"],
        },
    },
    "pipeline_artifact": {
        "name": "pipeline_artifact",
        "description": (
            "List, read, or write UTF-8 text artifacts (<=512 KiB) inside whitelisted content-pipeline subdirectories. "
            f"Visibility policy: {content_pipeline.TOPIC_VISIBILITY_POLICY}"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "enum": ["list", "read", "write"]},
                "topic_id": {"type": "string"},
                "rel_path": {"type": "string"},
                "content": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "required": ["action", "topic_id"],
        },
    },
    "worker_inbox": {
        "name": "worker_inbox",
        "description": "Fetch pending jobs and events assigned to the authenticated pull worker.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_events": {"type": "boolean", "default": True},
            },
        },
    },
    "worker_claim": {
        "name": "worker_claim",
        "description": "Atomically claim a specific job or the next queued job for the authenticated pull worker.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
            },
        },
    },
    "worker_progress": {
        "name": "worker_progress",
        "description": "Report bounded, redacted live progress on a claimed job owned by the authenticated pull worker.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "percent": {"type": "number"},
                "step": {"type": "string"},
                "message": {"type": "string"},
                "completed": {"type": "integer"},
                "total": {"type": "integer"},
            },
            "required": ["job_id"],
        },
    },
    "worker_result": {
        "name": "worker_result",
        "description": "Submit terminal completion (done/error) for a claimed job, syncing bot_bus and group delivery.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "job_id": {"type": "string"},
                "status": {"type": "string", "enum": ["done", "error"]},
                "result": {"type": ["string", "object", "array"]},
                "result_text": {"type": "string"},
                "error": {"type": "string"},
                "attachments": {"type": "array", "items": {"type": ["string", "object"]}},
                "acceptance_evidence": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {"type": "string"},
                            "ref": {"type": "string"},
                            "summary": {"type": "string"},
                        },
                        "required": ["kind", "ref", "summary"],
                    },
                },
            },
            "required": ["job_id", "status"],
        },
    },
}


# ---------------------------------------------------------------- HTTP Server & Request Handler
_CORE_FEDERATION_TOOLS: Tuple[str, ...] = ("team_roster", "team_list")
_CORE_FEDERATION_TOOL_SET = frozenset(_CORE_FEDERATION_TOOLS)

_FEDERATION_TOOL_SEARCH_ALIASES: Dict[str, str] = {
    "team_roster": "名册 团队成员 在线状态 机器人列表",
    "team_list": "团队列表 可见团队",
    "group_say": "群聊发言 群消息 发送消息",
    "team_dispatch": "派发任务 委派 分配任务 并发扇出 worktree",
    "team_job": "任务状态 任务列表 取消任务 查看详情 分页",
    "team_broadcast": "广播通知 状态公告",
    "host_exec": "主机命令 执行命令 shell systemd",
    "host_files": "主机文件 读写文件 查看文件 目录列表",
    "host_services": "主机服务 systemd 重启 热重载 日志",
    "host_invoke_agent": "调用代理 跨代理调用",
    "pipeline_list": "流水线列表 主题列表 内容管线",
    "pipeline_get": "流水线详情 获取主题",
    "pipeline_claim": "认领主题 租约",
    "pipeline_submit_plan": "提交计划 分镜 方案",
    "pipeline_artifact": "流水线产物 读写产物",
    "worker_inbox": "工作节点收件箱 待处理任务 拉取",
    "worker_claim": "认领任务 抢占任务",
    "worker_progress": "上报进度 任务进度",
    "worker_result": "提交结果 完成任务 回传结果",
}


class FederationHubServer(http.server.ThreadingHTTPServer):
    """Hardened local/federated Inbound Hub HTTP server."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        *,
        host: Optional[str] = None,
        port: Optional[int] = None,
        bus_dir: Optional[str] = None,
        repo_root: Optional[str] = None,
        home_dir: Optional[str] = None,
        reload_sentinel_dir: str = "/tmp",
        allow_non_loopback: Optional[bool] = None,
        allowed_origins: Optional[Sequence[str]] = None,
        allowed_hosts: Optional[Sequence[str]] = None,
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        rate_limit_max_requests: int = DEFAULT_RATE_LIMIT_MAX_REQUESTS,
        rate_limit_window_sec: float = DEFAULT_RATE_LIMIT_WINDOW_SEC,
        require_replay_headers: bool = False,
        replay_window_sec: float = DEFAULT_REPLAY_WINDOW_SEC,
        nonce_cache_max: int = DEFAULT_NONCE_CACHE_MAX,
        start_dispatcher: bool = False,
        dispatcher_poll_interval: float = 0.2,
        presence_flush_interval_sec: Optional[float] = None,
        pipeline_dir: Optional[str] = None,
        max_asset_bytes: int = content_pipeline.MAX_STREAM_ASSET_BYTES,
        max_topic_bytes: int = content_pipeline.DEFAULT_MAX_TOPIC_BYTES,
        min_free_bytes: int = content_pipeline.DEFAULT_MIN_FREE_BYTES,
        stream_idle_timeout_sec: float = DEFAULT_STREAM_IDLE_TIMEOUT_SEC,
        gdrive_sync_fn: Optional[Callable[[str, str], Dict[str, Any]]] = None,
        enable_gdrive_sync: Optional[bool] = None,
        group_sender: Optional[Callable[[Dict[str, Any]], Any]] = None,
        oauth_manager: Optional[federation_oauth.OAuthManager] = None,
        mcp_events_manager: Optional[federation_mcp_events.McpEventsManager] = None,
        mcp_events_dns_resolver: Optional[Callable[..., Any]] = None,
        mcp_events_http_post_fn: Optional[Callable[..., Tuple[int, bytes]]] = None,
        discovery_mode: Optional[str] = None,
        discovery_state_dir: Optional[str] = None,
        env: Optional[Mapping[str, str]] = None,
    ):
        e = os.environ if env is None else env
        self._explicit_env = dict(env) if env is not None else None
        eff_host = host if host is not None else (str(e.get("AGY_FEDERATION_HUB_HOST") or "").strip() or DEFAULT_HUB_HOST)
        eff_port = int(port if port is not None else (str(e.get("AGY_FEDERATION_HUB_PORT") or "").strip() or DEFAULT_HUB_PORT))
        validate_bind_host(eff_host, allow_non_loopback=allow_non_loopback, env=e)

        self.bind_host = eff_host
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)
        self.repo_root = os.path.abspath(
            repo_root or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        self.home_dir = os.path.abspath(home_dir) if home_dir else os.path.expanduser("~")
        self.max_body_bytes = max(128, int(max_body_bytes or DEFAULT_MAX_BODY_BYTES))
        self.require_replay_headers = bool(require_replay_headers)
        self.replay_window_sec = max(1.0, float(replay_window_sec or DEFAULT_REPLAY_WINDOW_SEC))

        raw_origins = list(allowed_origins or ())
        env_origins = str(e.get("AGY_FEDERATION_HUB_ALLOWED_ORIGINS") or "").strip()
        if env_origins:
            raw_origins.extend(x.strip() for x in env_origins.split(",") if x.strip())
        self.allowed_origins = {o.rstrip("/").lower() for o in raw_origins if o}

        self.allowed_hosts = {"127.0.0.1", "localhost", "::1"}
        clean_bind = eff_host.strip("[]").lower()
        if clean_bind and clean_bind not in ("0.0.0.0", "::"):
            self.allowed_hosts.add(clean_bind)
        if allowed_hosts:
            self.allowed_hosts.update(h.strip("[]").lower() for h in allowed_hosts if h.strip())
        env_hosts = str(e.get("AGY_FEDERATION_HUB_ALLOWED_HOSTS") or "").strip()
        if env_hosts:
            self.allowed_hosts.update(h.strip("[]").lower() for h in env_hosts.split(",") if h.strip())

        self.nonce_cache = BoundedNonceCache(ttl_sec=self.replay_window_sec, max_entries=nonce_cache_max)
        self.rate_limiter = SlidingWindowRateLimiter(
            max_requests=rate_limit_max_requests,
            window_sec=rate_limit_window_sec,
        )
        self.audit = AuditLogger(self.bus_dir)
        self.presence = PresenceTracker(
            self.bus_dir,
            flush_interval_sec=presence_flush_interval_sec,
            env=e,
        )
        self.host_bridge = HostServerBridge(
            bus_dir=self.bus_dir,
            repo_root=self.repo_root,
            home_dir=self.home_dir,
            reload_sentinel_dir=reload_sentinel_dir,
            audit_logger=self.audit,
            env=e,
        )
        self.pipeline = content_pipeline.ContentPipeline(
            root_dir=pipeline_dir,
            max_topic_bytes=max_topic_bytes,
            min_free_bytes=min_free_bytes,
            max_stream_asset_bytes=max_asset_bytes,
            env=e,
        )
        self.stream_idle_timeout_sec = max(0.2, float(stream_idle_timeout_sec or DEFAULT_STREAM_IDLE_TIMEOUT_SEC))
        self._gdrive_sync_fn = gdrive_sync_fn
        self.enable_gdrive_sync = (
            bool(enable_gdrive_sync)
            if enable_gdrive_sync is not None
            else (gdrive_sync_fn is not None or str(e.get("AGY_GDRIVE_SYNC_ENABLED") or "").strip() == "1")
        )
        self._sync_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=2,
            thread_name_prefix="agy-gdrive-sync",
        )
        self._sync_futures_lock = threading.Lock()
        self._sync_futures: set[concurrent.futures.Future[Any]] = set()
        self.group_sender = group_sender
        self.oauth = oauth_manager or federation_oauth.OAuthManager(bus_dir=self.bus_dir, env=env)
        if discovery_mode is None:
            raw_disc = e.get("AGY_FEDERATION_HUB_TOOL_DISCOVERY")
            if raw_disc is None:
                raw_disc = e.get("AGY_FEDERATION_HUB_LAZY_TOOLS")
            self.discovery_mode = "lazy" if mcp_tool_discovery.is_lazy_mode_value(raw_disc) else "eager"
        else:
            self.discovery_mode = "lazy" if mcp_tool_discovery.is_lazy_mode_value(discovery_mode) else "eager"
        eff_disc_dir = (
            os.path.abspath(str(discovery_state_dir))
            if discovery_state_dir
            else os.path.abspath(
                str(
                    e.get("AGY_FEDERATION_HUB_DISCOVERY_STATE_DIR")
                    or os.path.join(self.bus_dir, "federation", "tool_discovery")
                )
            )
        )
        self.discovery_store = mcp_tool_discovery.RevealedToolStore(eff_disc_dir)
        self.mcp_events = mcp_events_manager or federation_mcp_events.McpEventsManager(
            bus_dir=self.bus_dir,
            env=env,
            dns_resolver=mcp_events_dns_resolver,
            http_post_fn=mcp_events_http_post_fn,
            audit_logger=self.audit,
        )
        self.dispatcher: Optional[ExternalWorkerDispatcher] = None
        if start_dispatcher:
            self.dispatcher = ExternalWorkerDispatcher(
                bus_dir=self.bus_dir,
                poll_interval=dispatcher_poll_interval,
                audit_logger=self.audit,
                mcp_events_manager=self.mcp_events,
            )

        super().__init__((eff_host, eff_port), _FederationHubHandler)
        self.bound_port = int(self.server_address[1])

    def _eff_env(self) -> Mapping[str, str]:
        return os.environ if self._explicit_env is None else self._explicit_env

    def start_background_dispatcher(self) -> None:
        if self.dispatcher is not None:
            self.dispatcher.start()

    def stop_background_dispatcher(self) -> None:
        if self.dispatcher is not None:
            self.dispatcher.stop()

    def close_hub(self) -> None:
        self.stop_background_dispatcher()
        try:
            self.mcp_events.stop()
        except Exception:
            pass
        try:
            self._sync_executor.shutdown(wait=False, cancel_futures=False)
        except Exception:
            pass
        try:
            self.shutdown()
        except Exception:
            pass
        try:
            self.server_close()
        except Exception:
            pass

    def wait_for_sync_tasks(self, timeout: float = 5.0) -> bool:
        """Wait for any currently queued background Drive sync tasks (primarily for tests)."""
        with self._sync_futures_lock:
            pending = list(self._sync_futures)
        if not pending:
            return True
        done, not_done = concurrent.futures.wait(pending, timeout=timeout)
        return len(not_done) == 0 and len(done) == len(pending)

    def record_presence(self, auth: Dict[str, Any], action: str) -> bool:
        if not isinstance(auth, dict):
            return False
        if not auth.get("authorized") or not auth.get("token_verified"):
            return False
        agent = auth.get("agent")
        if not isinstance(agent, dict):
            return False
        if agent.get("revoked") or not bool(agent.get("enabled", True)):
            return False
        if str(agent.get("kind") or "").strip().lower() == "agy_local":
            return False
        actor_id = str(auth.get("actor_id") or agent.get("agent_id") or "").strip()
        if not actor_id:
            return False
        try:
            return self.presence.record(actor_id, action)
        except Exception:
            return False

    # --- Domain action helpers shared by REST & MCP
    def op_me(self, auth: Dict[str, Any]) -> Dict[str, Any]:
        host_ok, _ = check_host_server_eligibility(auth)
        pipe_ok, _ = content_pipeline.check_pipeline_member_eligibility(auth)
        return {
            "ok": True,
            "agent": auth.get("agent"),
            "actor_id": auth.get("actor_id"),
            "is_coordinator_peer": bool(auth.get("is_coordinator_peer")),
            "can_dispatch": bool(auth.get("can_dispatch")),
            "can_receive": bool(auth.get("can_receive")),
            "allowed_teams": list(auth.get("allowed_teams") or []),
            "led_teams": list(auth.get("led_teams") or []),
            "member_teams": list(auth.get("member_teams") or []),
            "host_server_eligible": host_ok,
            "content_pipeline_eligible": pipe_ok,
            "permitted_tools": _permitted_mcp_tools(auth),
        }

    def op_teams(self, auth: Dict[str, Any]) -> Dict[str, Any]:
        teams = federation_registry.list_teams(bus_dir=self.bus_dir)
        return {"ok": True, "teams": _filter_teams_for_auth(teams, auth)}

    @staticmethod
    def _pull_job_to_visibility_proxy(pj: Mapping[str, Any]) -> Dict[str, Any]:
        meta = pj.get("metadata") if isinstance(pj.get("metadata"), Mapping) else {}
        proxy: Dict[str, Any] = {
            "job_id": str(pj.get("job_id") or ""),
            "team_id": str(pj.get("team_id") or ""),
            "from_bot": str(pj.get("from_agent_id") or ""),
            "target_bot": str(pj.get("target_agent_id") or ""),
            "created_at": pj.get("created_at") or 0.0,
            "started_at": pj.get("claimed_at") or 0.0,
            "finished_at": pj.get("finished_at") or 0.0,
            "status": ("running" if pj.get("status") == "claimed" else str(pj.get("status") or "queued")),
            "cancel_requested": bool(pj.get("cancelled")),
            "result_text": str(pj.get("result_text") or ""),
            "error": str(pj.get("error") or ""),
            "target_transport": "pull_worker",
            "target_driver": "pull_worker",
            "progress": pj.get("progress"),
            "progress_detail": pj.get("progress_detail"),
            "progress_updated_at": pj.get("progress_updated_at"),
            "label": bot_bus.sanitize_job_label(meta.get("label")),
        }
        tainted_flag = bool(pj.get("tainted") or meta.get("tainted"))
        untrusted_flag = bool(pj.get("untrusted") or meta.get("untrusted") or tainted_flag)
        trust_level = str(pj.get("trust_level") or meta.get("trust_level") or "").strip()
        agent_origin = str(pj.get("agent_origin") or meta.get("agent_origin") or "").strip()
        if tainted_flag or untrusted_flag:
            proxy["tainted"] = True
            proxy["untrusted"] = True
        if trust_level:
            proxy["trust_level"] = trust_level
        if agent_origin:
            proxy["agent_origin"] = agent_origin
        return proxy

    def _summarize_job_with_federation(
        self,
        job: Dict[str, Any],
        *,
        pull_jobs_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        presence_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        agents_map: Optional[Mapping[str, Mapping[str, Any]]] = None,
        now_ts: Optional[float] = None,
        detail_mode: str = "full",
    ) -> Dict[str, Any]:
        brief = bot_bus.summarize_job_brief(job, now=now_ts, detail_mode=detail_mode)
        jid = str(job.get("job_id") or "")
        pjob = pull_jobs_map.get(jid) if isinstance(pull_jobs_map, Mapping) else None
        try:
            fed_summary = federation_registry.build_job_federation_summary(
                job,
                bus_dir=self.bus_dir,
                pull_job=pjob,
                pull_job_loaded=(pull_jobs_map is not None),
                presence_map=presence_map,
                agents_map=agents_map,
                now_ts=now_ts,
            )
        except PermissionError as exc:
            raise HubError(
                403,
                "SECURITY_SYMLINK_REJECTED",
                "Security check failed: unsafe federation state",
                rpc_code=-32003,
            ) from exc
        if fed_summary is not None:
            brief["federation"] = fed_summary
        return brief

    def op_roster(self, auth: Dict[str, Any], *, include_offline: bool = True) -> Dict[str, Any]:
        now_ts = time.time()
        ok_pr, presence_map, _err_pr = federation_registry.read_presence_map_no_symlink(
            self.bus_dir, now_ts=now_ts
        )
        if not ok_pr:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe presence state", rpc_code=-32003)
        ok_pq, pull_jobs_map, _err_pq = federation_registry.read_pull_queue_map_no_symlink(self.bus_dir)
        if not ok_pq:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe pull_queue state", rpc_code=-32003)
        ok_ag, agents_map, _err_ag = federation_registry.read_agents_map_readonly_no_symlink(self.bus_dir)
        if not ok_ag:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe agents registry state", rpc_code=-32003)

        teams = _filter_teams_for_auth(federation_registry.list_teams(bus_dir=self.bus_dir), auth)
        try:
            with _with_bot_bus_dir(self.bus_dir):
                full_roster = bot_bus.list_roster(include_offline=include_offline)
                raw_jobs = bot_bus.list_jobs(limit=bot_bus.JOB_RETENTION_LIMIT)
        except PermissionError as exc:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe federation state", rpc_code=-32003) from exc

        # Scope roster strictly to visible team members + self unless unscoped global coordinator
        allowed_cap = set(auth.get("allowed_teams") or [])
        is_global_unscoped = bool(_is_global_coord(auth) and not allowed_cap)
        if is_global_unscoped:
            scoped_roster = full_roster
        else:
            visible_members = {str(auth.get("actor_id") or "")}
            for t in teams:
                visible_members.update(t.get("members") or [])
                if t.get("leader_agent_id"):
                    visible_members.add(t["leader_agent_id"])
                visible_members.update(t.get("co_leaders") or [])
            scoped_roster = [r for r in full_roster if str(r.get("handle") or "") in visible_members]

        visible_bus_jobs = _filter_jobs_for_auth(raw_jobs, auth)
        pull_proxies = [self._pull_job_to_visibility_proxy(pj) for pj in pull_jobs_map.values()]
        visible_pull_jobs = _filter_jobs_for_auth(pull_proxies, auth)
        scoped_roster = federation_registry.enrich_roster_with_visible_jobs(
            scoped_roster,
            visible_bus_jobs,
            visible_pull_jobs,
            is_global_unscoped=is_global_unscoped,
        )
        for _r in scoped_roster:
            if _r.get("model") is None:
                _r["model"] = (
                    _r.get("effective_model")
                    or _r.get("configured_model")
                    or _r.get("default_model")
                    or _r.get("active_model")
                    or ""
                )

        scoped_jobs = [
            self._summarize_job_with_federation(
                j,
                pull_jobs_map=pull_jobs_map,
                presence_map=presence_map,
                agents_map=agents_map,
                now_ts=now_ts,
                detail_mode="compact",
            )
            for j in visible_bus_jobs[:10]
        ]
        return {
            "ok": True,
            "self_agent": auth.get("actor_id"),
            "roster": scoped_roster,
            "teams": teams,
            "recent_jobs": scoped_jobs,
        }

    def op_dispatch(self, auth: Dict[str, Any], body: Dict[str, Any], *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        if not _can_orchestrate(auth):
            self.audit.record(
                "dispatch",
                actor_id=actor,
                action="dispatch",
                outcome="denied",
                http_status=403,
                reason="PRIVILEGE_ESCALATION_DENIED",
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "PRIVILEGE_ESCALATION_DENIED",
                f"PRIVILEGE_ESCALATION_DENIED: actor {actor!r} lacks dispatch authority",
                rpc_code=-32003,
            )

        eff_origin, caller_trust = _effective_dispatch_identity(auth)
        team_id = str(body.get("team_id") or "").strip()
        wait = bool(body.get("wait", False))
        raw_assignments = body.get("assignments")
        assignments: List[Dict[str, Any]] = []
        if isinstance(raw_assignments, list) and raw_assignments:
            for item in raw_assignments:
                if not isinstance(item, dict):
                    raise HubError(400, "INVALID_ASSIGNMENT", "Each assignment must be a JSON object", rpc_code=-32602)
                ent = dict(item)
                if "agent_id" in ent and not ent.get("bot"):
                    ent["bot"] = ent["agent_id"]
                assignments.append(ent)
        else:
            bot_target = str(body.get("bot") or body.get("agent_id") or "").strip()
            prompt = str(body.get("prompt") or "").strip()
            if not bot_target or not prompt:
                raise HubError(400, "INVALID_DISPATCH", "Provide `assignments` or both `bot`/`agent_id` and `prompt`", rpc_code=-32602)
            ent = {
                "bot": bot_target,
                "prompt": prompt,
                "label": bot_bus.sanitize_job_label(body.get("label")),
                "mode": str(body.get("mode") or ""),
                "workdir": str(body.get("workdir") or ""),
                "model": str(body.get("model") or ""),
                "effort": str(body.get("effort") or ""),
            }
            if "priority" in body:
                ent["priority"] = body["priority"]
            if "requires_browser" in body and body["requires_browser"] is not None:
                ent["requires_browser"] = body["requires_browser"]
            assignments.append(ent)

        try:
            with _with_bot_bus_dir(self.bus_dir):
                created = bot_bus.dispatch_assignments(
                    actor,
                    assignments,
                    team_id=team_id,
                    agent_origin=eff_origin,
                    parent_agent_origin=eff_origin,
                    parent_trust_level=caller_trust,
                    trust_level=caller_trust,
                    wake_on_async=not wait,
                    auth_token=raw_token,
                )
        except PermissionError as exc:
            self.audit.record(
                "dispatch",
                actor_id=actor,
                action="dispatch",
                outcome="denied",
                http_status=403,
                reason="PRIVILEGE_ESCALATION_DENIED",
                detail={"team_id": team_id, "error": str(exc)},
                extra_secrets=extra_sec,
            )
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
        except ValueError as exc:
            raise HubError(400, "INVALID_DISPATCH", str(exc), rpc_code=-32602) from exc

        job_ids = [j["job_id"] for j in created["jobs"]]
        # Off-lock pre-bridge (when MCP event subscription is active) & async event emission
        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        owner_ctx = federation_registry.OwnerAuth(
            actor_id="federation_dispatcher",
            is_owner=True,
            role="owner",
            trust_level="local_admin",
            agent_origin="local_owner",
        )
        for job in created["jobs"]:
            jid = str(job.get("job_id") or "")
            target_id = str(job.get("target_bot") or "")
            if not jid or not target_id:
                continue
            target_agent = federation_registry.get_agent(target_id, bus_dir=self.bus_dir)
            if not isinstance(target_agent, dict):
                continue
            t_trans = str(target_agent.get("transport") or "").strip().lower()
            t_drv = str(target_agent.get("driver") or "").strip().lower()
            if t_trans != "pull_worker" and t_drv != "pull_worker":
                continue
            if self.mcp_events.has_active_subscription(target_id, federation_mcp_events.EVENT_JOB_ASSIGNED):
                try:
                    if pull_q.get(jid) is None:
                        chat, thread = _pull_reply_ids(self.bus_dir, job, target_agent)
                        pull_q.enqueue(
                            target_id,
                            str(job.get("prompt") or ""),
                            job_id=jid,
                            team_id=str(job.get("team_id") or ""),
                            from_agent_id=str(job.get("from_bot") or ""),
                            metadata={
                                "bridged_from_bot_bus": True,
                                "label": bot_bus.sanitize_job_label(job.get("label")),
                                "reply_chat_id": chat,
                                "reply_thread_id": thread,
                                "group_id": str(job.get("group_id") or ""),
                                "trust_level": str(job.get("trust_level") or "remote_trusted"),
                                "tainted": bool(job.get("tainted") or job.get("untrusted")),
                            },
                            owner_auth=owner_ctx,
                            env={},
                        )
                except Exception:
                    pass
                self.mcp_events.enqueue_event(
                    target_id,
                    federation_mcp_events.EVENT_JOB_ASSIGNED,
                    {
                        "job_id": jid,
                        "team_id": str(job.get("team_id") or ""),
                        "from_agent_id": str(job.get("from_bot") or ""),
                        "label": bot_bus.sanitize_job_label(job.get("label")),
                        "created_at": job.get("created_at"),
                    },
                    dedup_id=jid,
                )

        self.audit.record(
            "dispatch",
            actor_id=actor,
            action="dispatch",
            outcome="allowed",
            http_status=200,
            detail={"group_id": created["group_id"], "job_ids": job_ids, "team_id": team_id},
            extra_secrets=extra_sec,
        )
        return {
            "ok": True,
            "group_id": created["group_id"],
            "jobs": [bot_bus.summarize_job_brief(j) for j in created["jobs"]],
        }

    def op_jobs_list(self, auth: Dict[str, Any], *, limit: int = 20) -> Dict[str, Any]:
        lim = max(1, min(100, int(limit or 20)))
        now_ts = time.time()
        ok_pr, presence_map, _err_pr = federation_registry.read_presence_map_no_symlink(
            self.bus_dir, now_ts=now_ts
        )
        if not ok_pr:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe presence state", rpc_code=-32003)
        ok_pq, pull_jobs_map, _err_pq = federation_registry.read_pull_queue_map_no_symlink(self.bus_dir)
        if not ok_pq:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe pull_queue state", rpc_code=-32003)
        ok_ag, agents_map, _err_ag = federation_registry.read_agents_map_readonly_no_symlink(self.bus_dir)
        if not ok_ag:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe agents registry state", rpc_code=-32003)

        with _with_bot_bus_dir(self.bus_dir):
            raw_jobs = bot_bus.list_jobs(limit=bot_bus.JOB_RETENTION_LIMIT)
        scoped = _filter_jobs_for_auth(raw_jobs, auth)[:lim]
        return {
            "ok": True,
            "jobs": [
                self._summarize_job_with_federation(
                    j,
                    pull_jobs_map=pull_jobs_map,
                    presence_map=presence_map,
                    agents_map=agents_map,
                    now_ts=now_ts,
                    detail_mode="compact",
                )
                for j in scoped
            ],
        }

    def op_job_status(self, auth: Dict[str, Any], job_id: str, *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        try:
            clean_jid = bot_bus.validate_job_id(job_id)
        except ValueError as exc:
            raise HubError(400, "INVALID_JOB_ID", str(exc), rpc_code=-32602) from exc
        now_ts = time.time()
        allowed_cap = set(auth.get("allowed_teams") or [])

        with _with_bot_bus_dir(self.bus_dir):
            raw_job = bot_bus.get_job(clean_jid)
            if raw_job is not None:
                j_team = str(raw_job.get("team_id") or "").strip()
                is_participant = raw_job.get("from_bot") == actor or raw_job.get("target_bot") == actor
                if not (is_participant and (not allowed_cap or j_team in allowed_cap)):
                    try:
                        job = bot_bus.get_job(clean_jid, requester_bot=actor, auth_token=raw_token)
                    except PermissionError as exc:
                        raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
                    raw_job = job or raw_job
                return {
                    "ok": True,
                    "job": self._summarize_job_with_federation(raw_job, now_ts=now_ts),
                }

        # Pull-only job fallback (strictly anti-symlink + RBAC-gated BEFORE returning federation summary)
        try:
            federation_registry.validate_pull_job_id(clean_jid)
        except ValueError:
            raise HubError(404, "JOB_NOT_FOUND", f"Job not found: {clean_jid}", rpc_code=-32004)
        ok_p, pjob, _err_p = federation_registry.read_pull_job_no_symlink(self.bus_dir, clean_jid)
        if not ok_p:
            raise HubError(403, "SECURITY_SYMLINK_REJECTED", "Security check failed: unsafe pull_queue state", rpc_code=-32003)
        if not isinstance(pjob, dict):
            raise HubError(404, "JOB_NOT_FOUND", f"Job not found: {clean_jid}", rpc_code=-32004)
        proxy = self._pull_job_to_visibility_proxy(pjob)
        j_team = str(proxy.get("team_id") or "").strip()
        is_participant = proxy.get("from_bot") == actor or proxy.get("target_bot") == actor
        if not (is_participant and (not allowed_cap or j_team in allowed_cap)):
            try:
                federation_registry.authorize_team_action(
                    actor,
                    "status",
                    team_id=j_team,
                    job=proxy,
                    bus_dir=self.bus_dir,
                    auth_token=raw_token,
                    env={},
                )
            except PermissionError as exc:
                raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
        return {
            "ok": True,
            "job": self._summarize_job_with_federation(
                proxy,
                pull_jobs_map={clean_jid: pjob},
                now_ts=now_ts,
            ),
        }

    def op_job_detail(
        self,
        auth: Dict[str, Any],
        job_id: Any,
        *,
        field: Any = "result",
        offset: Any = 0,
        limit: Any = bot_bus.JOB_DETAIL_DEFAULT_LIMIT,
        raw_token: str = "",
    ) -> Dict[str, Any]:
        extra_sec = [raw_token] if raw_token else []
        actor = str(auth.get("actor_id") or "")
        agent = auth.get("agent")
        if not auth.get("authorized"):
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "Unauthorized actor", rpc_code=-32003)
        if isinstance(agent, dict):
            if agent.get("revoked") or not agent.get("enabled", True):
                raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "Agent disabled or revoked", rpc_code=-32003)
            if agent.get("kind") != "agy_local" and not auth.get("token_verified"):
                raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "Verified token required", rpc_code=-32003)
            if str(agent.get("trust_level") or "").strip().lower() == "readonly_guest":
                raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "readonly_guest cannot access job detail", rpc_code=-32003)
        if str(auth.get("trust_level") or "").strip().lower() == "readonly_guest":
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "readonly_guest cannot access job detail", rpc_code=-32003)

        try:
            clean_jid, clean_field, clean_offset, clean_limit = bot_bus.validate_job_detail_params(
                job_id,
                field=field,
                offset=offset,
                limit=limit,
            )
        except ValueError as exc:
            safe_msg = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
            raise HubError(400, "INVALID_DETAIL_PARAMS", safe_msg, rpc_code=-32602) from exc

        allowed_cap = set(auth.get("allowed_teams") or [])
        with _with_bot_bus_dir(self.bus_dir):
            try:
                raw_job = bot_bus._read_job_json_no_symlink(clean_jid)
            except PermissionError as exc:
                safe_msg = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
                raise HubError(
                    403,
                    "SECURITY_SYMLINK_REJECTED",
                    safe_msg or "Security check failed: unsafe job state",
                    rpc_code=-32003,
                ) from exc
            except ValueError as exc:
                safe_msg = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
                raise HubError(400, "INVALID_JOB_RECORD", safe_msg, rpc_code=-32602) from exc

            if raw_job is not None:
                j_team = str(raw_job.get("team_id") or "").strip()
                is_participant = raw_job.get("from_bot") == actor or raw_job.get("target_bot") == actor
                if not (is_participant and (not allowed_cap or j_team in allowed_cap)):
                    try:
                        federation_registry.authorize_team_action(
                            actor,
                            "status",
                            team_id=j_team,
                            job=raw_job,
                            bus_dir=self.bus_dir,
                            auth_token=raw_token,
                            env={},
                        )
                    except PermissionError as exc:
                        safe_msg = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
                        raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", safe_msg, rpc_code=-32003) from exc
                detail = bot_bus.paginate_job_detail(
                    raw_job,
                    job_id=clean_jid,
                    field=clean_field,
                    offset=clean_offset,
                    limit=clean_limit,
                )
                return {"ok": True, "detail": detail}

        # Pull-only job fallback (strictly anti-symlink + RBAC-gated BEFORE returning detail)
        try:
            federation_registry.validate_pull_job_id(clean_jid)
        except ValueError:
            raise HubError(404, "JOB_NOT_FOUND", f"Job not found: {clean_jid}", rpc_code=-32004)
        ok_p, pjob, _err_p = federation_registry.read_pull_job_no_symlink(self.bus_dir, clean_jid)
        if not ok_p:
            raise HubError(
                403,
                "SECURITY_SYMLINK_REJECTED",
                "Security check failed: unsafe pull_queue state",
                rpc_code=-32003,
            )
        if not isinstance(pjob, dict):
            raise HubError(404, "JOB_NOT_FOUND", f"Job not found: {clean_jid}", rpc_code=-32004)
        proxy = self._pull_job_to_visibility_proxy(pjob)
        j_team = str(proxy.get("team_id") or "").strip()
        is_participant = proxy.get("from_bot") == actor or proxy.get("target_bot") == actor
        if not (is_participant and (not allowed_cap or j_team in allowed_cap)):
            try:
                federation_registry.authorize_team_action(
                    actor,
                    "status",
                    team_id=j_team,
                    job=proxy,
                    bus_dir=self.bus_dir,
                    auth_token=raw_token,
                    env={},
                )
            except PermissionError as exc:
                safe_msg = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
                raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", safe_msg, rpc_code=-32003) from exc
        detail = bot_bus.paginate_job_detail(
            proxy,
            job_id=clean_jid,
            field=clean_field,
            offset=clean_offset,
            limit=clean_limit,
        )
        return {"ok": True, "detail": detail}

    def op_job_cancel(self, auth: Dict[str, Any], job_id: str, reason: str, *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            clean_jid = bot_bus.validate_job_id(job_id)
        except ValueError as exc:
            raise HubError(400, "INVALID_JOB_ID", str(exc), rpc_code=-32602) from exc
        try:
            with _with_bot_bus_dir(self.bus_dir):
                job = bot_bus.cancel_job(
                    clean_jid,
                    requester_bot=actor,
                    reason=str(reason or "cancelled_by_coordinator"),
                    auth_token=raw_token,
                )
        except PermissionError as exc:
            self.audit.record(
                "job_cancel",
                actor_id=actor,
                action="cancel",
                outcome="denied",
                http_status=403,
                reason="PRIVILEGE_ESCALATION_DENIED",
                detail={"job_id": clean_jid},
                extra_secrets=extra_sec,
            )
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
        if job is None:
            # Also check PullWorkerQueue-only jobs
            pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
            pjob = pull_q.get(clean_jid)
            if pjob is None:
                raise HubError(404, "JOB_NOT_FOUND", f"Job not found: {clean_jid}", rpc_code=-32004)
            try:
                cancelled_p = pull_q.cancel(
                    clean_jid,
                    reason=str(reason or "cancelled_by_coordinator"),
                    requester_agent_id=actor,
                    auth_token=raw_token,
                    env={},
                )
            except PermissionError as exc:
                raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
            if isinstance(cancelled_p, dict) and cancelled_p.get("status") == "cancelled":
                t_aid = str(cancelled_p.get("target_agent_id") or "")
                if t_aid:
                    self.mcp_events.enqueue_event(
                        t_aid,
                        federation_mcp_events.EVENT_JOB_CANCELLED,
                        {
                            "job_id": clean_jid,
                            "team_id": str(cancelled_p.get("team_id") or ""),
                            "reason": str(reason or "cancelled_by_coordinator"),
                        },
                        dedup_id=clean_jid,
                    )
            self.audit.record(
                "job_cancel",
                actor_id=actor,
                action="cancel",
                outcome="allowed",
                http_status=200,
                detail={"job_id": clean_jid, "pull_only": True},
                extra_secrets=extra_sec,
            )
            return {"ok": True, "cancelled": cancelled_p}

        # Synchronize cancellation to PullWorkerQueue if bridged & converge bot_bus atomically (M2-B8)
        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        cancelled_pull = None
        if pull_q.get(clean_jid) is not None:
            cancel_reason = str(reason or "cancelled_by_coordinator")
            try:
                cancelled_pull = pull_q.cancel(
                    clean_jid,
                    reason=cancel_reason,
                    requester_agent_id=actor,
                    auth_token=raw_token,
                    env={},
                )
            except Exception:
                cancelled_pull = None
            if isinstance(cancelled_pull, dict) and cancelled_pull.get("status") == "cancelled":
                with _with_bot_bus_dir(self.bus_dir):
                    cur_bus = bot_bus.get_job(clean_jid)
                    if isinstance(cur_bus, dict) and cur_bus.get("status") in ("queued", "running"):
                        finished = bot_bus.finish_job(
                            clean_jid,
                            status="cancelled",
                            error=cancel_reason,
                            error_code="CANCELLED_BY_COORDINATOR",
                        )
                        if isinstance(finished, dict):
                            job = finished

        if isinstance(cancelled_pull, dict) and cancelled_pull.get("status") == "cancelled":
            t_aid = str(cancelled_pull.get("target_agent_id") or "")
            if t_aid:
                self.mcp_events.enqueue_event(
                    t_aid,
                    federation_mcp_events.EVENT_JOB_CANCELLED,
                    {
                        "job_id": clean_jid,
                        "team_id": str(cancelled_pull.get("team_id") or job.get("team_id") or ""),
                        "reason": str(reason or "cancelled_by_coordinator"),
                    },
                    dedup_id=clean_jid,
                )
        elif job.get("target_transport") == "pull_worker" or job.get("target_driver") == "pull_worker":
            t_aid = str(job.get("target_bot") or "")
            if t_aid:
                self.mcp_events.enqueue_event(
                    t_aid,
                    federation_mcp_events.EVENT_JOB_CANCELLED,
                    {
                        "job_id": clean_jid,
                        "team_id": str(job.get("team_id") or ""),
                        "reason": str(reason or "cancelled_by_coordinator"),
                    },
                    dedup_id=clean_jid,
                )

        self.audit.record(
            "job_cancel",
            actor_id=actor,
            action="cancel",
            outcome="allowed",
            http_status=200,
            detail={"job_id": clean_jid},
            extra_secrets=extra_sec,
        )
        return {"ok": True, "cancelled": bot_bus.summarize_job_brief(job)}

    def op_broadcast(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        if not _can_orchestrate(auth):
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "Actor lacks broadcast authority", rpc_code=-32003)
        msg = str(args.get("message") or "").strip()
        if not msg:
            raise HubError(400, "INVALID_MESSAGE", "`message` cannot be empty", rpc_code=-32602)
        target_bot = str(args.get("bot") or actor).strip().lstrip("@").lower()
        team_id = str(args.get("team_id") or "").strip()
        try:
            federation_registry.authorize_team_action(
                actor,
                "broadcast",
                team_id=team_id,
                target_agent_id=(target_bot if target_bot != actor else ""),
                bus_dir=self.bus_dir,
                auth_token=raw_token,
                env={},
            )
        except PermissionError as exc:
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
        chat_id = int(args.get("chat_id") or 0)
        thread_id = args.get("thread_id")
        if not chat_id:
            raise HubError(400, "INVALID_CHAT_ID", "`chat_id` is required for broadcast", rpc_code=-32602)
        with _with_bot_bus_dir(self.bus_dir):
            bot_bus.enqueue_broadcast(target_bot, chat_id, msg, thread_id=thread_id, from_bot=actor)
        self.audit.record(
            "broadcast",
            actor_id=actor,
            action="team_broadcast",
            outcome="allowed",
            http_status=200,
            detail={"bot": target_bot, "chat_id": chat_id},
            extra_secrets=extra_sec,
        )
        return {"ok": True, "bot": target_bot, "chat_id": chat_id, "thread_id": thread_id}

    def op_group_say(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        agent = auth.get("agent") or {}
        if str(agent.get("trust_level") or "").strip().lower() == "readonly_guest":
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", "readonly_guest cannot use group_say", rpc_code=-32003)
        msg = str(args.get("message") or "").strip()
        if not msg:
            raise HubError(400, "INVALID_MESSAGE", "`message` cannot be empty", rpc_code=-32602)
        chat_id = int(args.get("chat_id") or 0)
        if chat_id >= 0:
            raise HubError(400, "INVALID_CHAT_ID", "group_say requires negative group `chat_id`", rpc_code=-32602)
        thread_id = args.get("thread_id")
        with _with_bot_bus_dir(self.bus_dir):
            bot_bus.enqueue_group_say(actor, chat_id, msg, thread_id=thread_id)
        return {"ok": True, "bot": actor, "chat_id": chat_id, "thread_id": thread_id}

    def op_pull_inbox(self, auth: Dict[str, Any], path_agent_id: str, *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            target_aid = federation_registry.validate_agent_id(path_agent_id)
        except ValueError as exc:
            raise HubError(400, "INVALID_AGENT_ID", str(exc), rpc_code=-32602) from exc
        if actor != target_aid:
            self.audit.record(
                "pull_inbox",
                actor_id=actor,
                action="inbox",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"target_agent_id": target_aid},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot read inbox of {target_aid!r}",
                rpc_code=-32003,
            )
        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        try:
            jobs = pull_q.list_jobs(target_aid, status="queued", auth_token=raw_token)
        except PermissionError as exc:
            raise HubError(403, "PRIVILEGE_ESCALATION_DENIED", str(exc), rpc_code=-32003) from exc
        events = list_leader_events(self.bus_dir, target_aid)
        self.record_presence(auth, "inbox")
        return {"ok": True, "agent_id": target_aid, "jobs": jobs, "events": events}

    def op_pull_peek(self, auth: Dict[str, Any], raw_path_agent_id: str, *, raw_token: str) -> Dict[str, Any]:
        """Read-only zero-payload wake-up probe (`GET /hub/v1/agents/<agent_id>/peek`).

        - Rejects percent-encoding, traversal, whitespace, or non-identifier path segments with `400 INVALID_AGENT_ID`.
        - Enforces strict actor isolation (`403 CROSS_AGENT_FORBIDDEN` + redacted audit), including uppercase variants.
        - Never writes `audit.jsonl` on legitimate `200 OK` responses to avoid log flooding on 5s polling.
        - Returns strictly allowlisted keys with zero payload/body/plaintext ID leakage.
        """
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        raw_seg = str(raw_path_agent_id or "")
        if (
            not raw_seg
            or "%" in raw_seg
            or ".." in raw_seg
            or "/" in raw_seg
            or "\\" in raw_seg
            or "\x00" in raw_seg
            or any(ch.isspace() for ch in raw_seg)
            or not _PEEK_AGENT_ID_CI_RE.fullmatch(raw_seg)
        ):
            raise HubError(400, "INVALID_AGENT_ID", "Invalid agent_id path segment", rpc_code=-32602)

        if raw_seg.lower() != actor:
            self.audit.record(
                "pull_peek",
                actor_id=actor,
                action="peek",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"target_agent_id": raw_seg[:64]},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot peek {raw_seg!r}",
                rpc_code=-32003,
            )

        try:
            target_aid = federation_registry.validate_agent_id(raw_seg)
        except ValueError as exc:
            raise HubError(400, "INVALID_AGENT_ID", str(exc), rpc_code=-32602) from exc

        if actor != target_aid:
            self.audit.record(
                "pull_peek",
                actor_id=actor,
                action="peek",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"target_agent_id": target_aid},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot peek {target_aid!r}",
                rpc_code=-32003,
            )

        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        try:
            summary = pull_q.peek_summary(target_aid, auth_token=raw_token, bus_dir=self.bus_dir)
        except PermissionError as exc:
            self.audit.record(
                "auth_failed",
                actor_id=actor,
                action=f"GET /hub/v1/agents/{target_aid}/peek",
                outcome="denied",
                http_status=401,
                reason="INVALID_OR_REVOKED_TOKEN",
                extra_secrets=extra_sec,
            )
            raise HubError(401, "UNAUTHORIZED", "Invalid, expired, or revoked federation token", rpc_code=-32001) from exc

        self.record_presence(auth, "peek")
        return {
            "ok": True,
            "agent_id": str(summary["agent_id"]),
            "pending": int(summary["pending"]),
            "pending_jobs": int(summary["pending_jobs"]),
            "pending_events": int(summary["pending_events"]),
            "watermark": str(summary["watermark"]),
            "latest_created_at_ms": summary["latest_created_at_ms"],
            "oldest_created_at": summary["oldest_created_at"],
        }

    def op_ack_leader_events(
        self,
        auth: Dict[str, Any],
        raw_path_agent_id: str,
        body: Any,
        *,
        raw_token: str,
    ) -> Dict[str, Any]:
        """Acknowledge (delete) pending leader events (`POST /hub/v1/agents/<agent_id>/events/ack`).

        - Rejects percent-encoding, traversal, whitespace, or non-identifier path segments with `400 INVALID_AGENT_ID`.
        - Enforces strict actor isolation (`403 CROSS_AGENT_FORBIDDEN` + redacted audit), including case variants
          and privileged roles (`coordinator_peer` / `local_admin`).
        - Validates body schema strictly (`event_ids` XOR `all: true`, no unknown keys; fail-closed `400 INVALID_ACK_REQUEST`).
        - Deletes matched files safely (no symlink traversal, exact JSON `event_id` match) and records redacted audit.
        """
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        raw_seg = str(raw_path_agent_id or "")
        if (
            not raw_seg
            or "%" in raw_seg
            or ".." in raw_seg
            or "/" in raw_seg
            or "\\" in raw_seg
            or "\x00" in raw_seg
            or any(ch.isspace() for ch in raw_seg)
            or not _PEEK_AGENT_ID_CI_RE.fullmatch(raw_seg)
        ):
            raise HubError(400, "INVALID_AGENT_ID", "Invalid agent_id path segment", rpc_code=-32602)

        if raw_seg.lower() != actor:
            self.audit.record(
                "pull_events_ack",
                actor_id=actor,
                action="events_ack",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"target_agent_id": raw_seg[:64]},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot ack events for {raw_seg!r}",
                rpc_code=-32003,
            )

        try:
            target_aid = federation_registry.validate_agent_id(raw_seg)
        except ValueError as exc:
            raise HubError(400, "INVALID_AGENT_ID", str(exc), rpc_code=-32602) from exc

        if actor != target_aid:
            self.audit.record(
                "pull_events_ack",
                actor_id=actor,
                action="events_ack",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"target_agent_id": target_aid},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot ack events for {target_aid!r}",
                rpc_code=-32003,
            )

        if not isinstance(body, dict):
            raise HubError(400, "INVALID_ACK_REQUEST", "Request body must be a JSON object", rpc_code=-32602)

        unknown_keys = set(body.keys()) - _EVENTS_ACK_ALLOWED_KEYS
        if unknown_keys:
            raise HubError(
                400,
                "INVALID_ACK_REQUEST",
                f"Unsupported field(s) in ack request: {', '.join(sorted(str(k) for k in unknown_keys))}",
                rpc_code=-32602,
            )

        has_all = "all" in body
        has_ids = "event_ids" in body
        if has_all == has_ids:
            raise HubError(
                400,
                "INVALID_ACK_REQUEST",
                "Request body must specify exactly one of 'event_ids' or 'all': true",
                rpc_code=-32602,
            )

        ack_all = False
        clean_ids: Optional[List[str]] = None
        if has_all:
            raw_all = body["all"]
            if type(raw_all) is not bool or raw_all is not True:
                raise HubError(
                    400,
                    "INVALID_ACK_REQUEST",
                    "'all' must be strictly boolean true",
                    rpc_code=-32602,
                )
            ack_all = True
        else:
            raw_ids = body["event_ids"]
            if type(raw_ids) is not list or not (1 <= len(raw_ids) <= MAX_ACK_EVENT_IDS):
                raise HubError(
                    400,
                    "INVALID_ACK_REQUEST",
                    f"'event_ids' must be a list of 1..{MAX_ACK_EVENT_IDS} event IDs",
                    rpc_code=-32602,
                )
            seen_ids: set[str] = set()
            dedup_ids: List[str] = []
            for item in raw_ids:
                if (
                    type(item) is not str
                    or not item
                    or item != item.strip()
                    or len(item) > MAX_ACK_EVENT_ID_LEN
                    or "/" in item
                    or "\\" in item
                    or ".." in item
                    or "\x00" in item
                    or any(ord(ch) < 32 for ch in item)
                ):
                    raise HubError(
                        400,
                        "INVALID_ACK_REQUEST",
                        "Each item in 'event_ids' must be a trimmed non-empty string (<=128 chars) without path or control characters",
                        rpc_code=-32602,
                    )
                if item not in seen_ids:
                    seen_ids.add(item)
                    dedup_ids.append(item)
            clean_ids = dedup_ids

        res = ack_leader_events(
            self.bus_dir,
            target_aid,
            event_ids=clean_ids,
            ack_all=ack_all,
        )
        acked_ids = list(res["acked_ids"])
        remaining = int(res["remaining"])
        self.audit.record(
            "pull_events_ack",
            actor_id=actor,
            action="events_ack",
            outcome="allowed",
            http_status=200,
            detail={"acked": len(acked_ids), "remaining": remaining},
            extra_secrets=extra_sec,
        )
        self.record_presence(auth, "events_ack")
        return {
            "ok": True,
            "agent_id": target_aid,
            "acked": len(acked_ids),
            "acked_ids": acked_ids,
            "remaining": remaining,
        }

    def op_pull_claim(self, auth: Dict[str, Any], job_id: Optional[str], *, raw_token: str) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)

        clean_jid: Optional[str] = None
        if job_id is not None and str(job_id).strip() and str(job_id).strip().lower() != "next":
            try:
                clean_jid = federation_registry.validate_pull_job_id(str(job_id).strip())
            except ValueError as exc:
                raise HubError(400, "INVALID_JOB_ID", str(exc), rpc_code=-32602) from exc
            existing = pull_q.get(clean_jid)
            if existing is None:
                raise HubError(404, "JOB_NOT_FOUND", f"Pull job not found: {clean_jid}", rpc_code=-32004)
            if existing.get("target_agent_id") != actor:
                self.audit.record(
                    "pull_claim",
                    actor_id=actor,
                    action="claim",
                    outcome="denied",
                    http_status=403,
                    reason="CROSS_AGENT_FORBIDDEN",
                    detail={"job_id": clean_jid, "owner": existing.get("target_agent_id")},
                    extra_secrets=extra_sec,
                )
                raise HubError(
                    403,
                    "CROSS_AGENT_FORBIDDEN",
                    f"CROSS_AGENT_FORBIDDEN: pull job {clean_jid!r} does not belong to {actor!r}",
                    rpc_code=-32003,
                )

        try:
            claimed = pull_q.claim(actor, job_id=clean_jid, auth_token=raw_token)
        except PermissionError as exc:
            self.audit.record(
                "pull_claim",
                actor_id=actor,
                action="claim",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"job_id": clean_jid or ""},
                extra_secrets=extra_sec,
            )
            raise HubError(403, "CROSS_AGENT_FORBIDDEN", str(exc), rpc_code=-32003) from exc

        if claimed is None:
            if clean_jid is not None:
                self.audit.record(
                    "pull_claim",
                    actor_id=actor,
                    action="claim",
                    outcome="conflict",
                    http_status=409,
                    reason="JOB_NOT_CLAIMABLE",
                    detail={"job_id": clean_jid},
                    extra_secrets=extra_sec,
                )
                raise HubError(
                    409,
                    "JOB_NOT_CLAIMABLE",
                    f"Pull job {clean_jid!r} is already claimed, terminal, or cancelled",
                    rpc_code=-32009,
                )
            self.record_presence(auth, "claim")
            return {"ok": True, "job": None}

        # Sync running status to bot_bus if a matching bot_bus job exists (never bind remote worker to Hub PID)
        claimed_jid = str(claimed["job_id"])
        with bot_bus.bind_bus_dir(self.bus_dir):
            bus_job = bot_bus.get_job(claimed_jid)
            if isinstance(bus_job, dict) and bus_job.get("status") == "queued":
                claimed_at = claimed.get("claimed_at")
                bot_bus.claim_job(
                    claimed_jid,
                    actor,
                    0,
                    remote_worker=True,
                    started_at=claimed_at if isinstance(claimed_at, (int, float)) else None,
                )

        self.audit.record(
            "pull_claim",
            actor_id=actor,
            action="claim",
            outcome="allowed",
            http_status=200,
            detail={"job_id": claimed_jid},
            extra_secrets=extra_sec,
        )
        self.record_presence(auth, "claim")
        return {"ok": True, "job": claimed}

    def op_pull_progress(
        self,
        auth: Dict[str, Any],
        raw_job_id: str,
        body: Any,
        *,
        raw_token: str,
    ) -> Dict[str, Any]:
        """Update live progress for a claimed Pull Worker job (`POST /hub/v1/jobs/<job_id>/progress`)."""
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        raw_seg = str(raw_job_id or "")
        if (
            not raw_seg
            or "%" in raw_seg
            or ".." in raw_seg
            or "/" in raw_seg
            or "\\" in raw_seg
            or "\x00" in raw_seg
            or any(ch.isspace() for ch in raw_seg)
        ):
            raise HubError(400, "INVALID_JOB_ID", "Invalid pull job_id path segment", rpc_code=-32602)
        try:
            clean_jid = federation_registry.validate_pull_job_id(raw_seg)
        except ValueError as exc:
            raise HubError(400, "INVALID_JOB_ID", str(exc), rpc_code=-32602) from exc

        if not isinstance(body, dict):
            raise HubError(400, "INVALID_JSON", "JSON request body must be an object", rpc_code=-32602)

        ok_p, existing, err_p = federation_registry.read_pull_job_no_symlink(self.bus_dir, clean_jid)
        if not ok_p:
            raise HubError(
                403,
                "SECURITY_SYMLINK_REJECTED",
                "Security check failed: unsafe pull_queue state",
                rpc_code=-32003,
            )
        if existing is None:
            raise HubError(404, "JOB_NOT_FOUND", f"Pull job not found: {clean_jid}", rpc_code=-32004)
        if existing.get("target_agent_id") != actor:
            self.audit.record(
                "pull_progress",
                actor_id=actor,
                action="progress",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"job_id": clean_jid},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot report progress for {clean_jid!r}",
                rpc_code=-32003,
            )

        # Validate & redact payload strictly before touching queue/bus state (C6)
        try:
            federation_registry.validate_and_sanitize_progress_payload(body, extra_secrets=extra_sec)
        except ValueError as exc:
            raise HubError(400, "INVALID_PROGRESS", str(exc), rpc_code=-32602) from exc

        # Fail closed before committing to PullWorkerQueue if bot_bus job is already cancelled/terminal (C3)
        with bot_bus.bind_bus_dir(self.bus_dir):
            bus_job = bot_bus.get_job(clean_jid)
        if isinstance(bus_job, dict) and (
            bus_job.get("cancel_requested") or bus_job.get("status") in bot_bus.SETTLED_STATUSES
        ):
            self.audit.record(
                "pull_progress",
                actor_id=actor,
                action="progress",
                outcome="conflict",
                http_status=409,
                reason="JOB_NOT_RUNNING",
                detail={"job_id": clean_jid, "bus_status": bus_job.get("status")},
                extra_secrets=extra_sec,
            )
            raise HubError(
                409,
                "JOB_NOT_RUNNING",
                f"Job {clean_jid!r} is cancelled or already terminal",
                rpc_code=-32009,
            )

        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        bus_synced = False

        @contextlib.contextmanager
        def guard_progress_commit(pull_job: Mapping[str, Any]):
            nonlocal bus_synced
            bus_job = bot_bus.get_job(clean_jid)
            if bus_job is not None and (
                bus_job.get("cancel_requested") or bus_job.get("status") not in ("queued", "running")
                or not federation_registry.pull_record_matches_bus(bus_job, pull_job)
            ):
                raise ValueError("JOB_NOT_RUNNING: Bus job is cancelled, terminal or mismatched")
            yield  # Publish Pull history only after both records have been checked.
            if bus_job is not None and bus_job.get("status") == "running":
                bus_synced, _ = bot_bus.update_job_progress(
                    clean_jid, progress=pull_job.get("progress"),
                    progress_detail=pull_job.get("progress_detail"),
                    progress_updated_at=pull_job.get("progress_updated_at"), target_bot=actor,
                )
            self.record_presence(auth, "progress")

        try:
            with bot_bus.bind_bus_dir(self.bus_dir):
                updated_pull = pull_q.update_progress(
                    clean_jid, actor, body, auth_token=raw_token, extra_secrets=extra_sec,
                    commit_lock=bot_bus._bus_lock(), commit_guard=guard_progress_commit,
                )
        except FileNotFoundError as exc:
            raise HubError(404, "JOB_NOT_FOUND", f"Pull job not found: {clean_jid}", rpc_code=-32004) from exc
        except PermissionError as exc:
            msg = str(exc)
            if "UNAUTHORIZED_AT_COMMIT" in msg:
                self.audit.record(
                    "pull_progress",
                    actor_id=actor,
                    action="progress",
                    outcome="denied",
                    http_status=401,
                    reason="INVALID_OR_REVOKED_TOKEN",
                    detail={"job_id": clean_jid},
                    extra_secrets=extra_sec,
                )
                raise HubError(401, "UNAUTHORIZED", "Invalid, expired, or revoked federation token", rpc_code=-32001) from exc
            if "SECURITY_SYMLINK_REJECTED" in msg or "FILE_TOO_LARGE" in msg:
                raise HubError(
                    403,
                    "SECURITY_SYMLINK_REJECTED",
                    "Security check failed: unsafe pull_queue state",
                    rpc_code=-32003,
                ) from exc
            self.audit.record(
                "pull_progress",
                actor_id=actor,
                action="progress",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"job_id": clean_jid},
                extra_secrets=extra_sec,
            )
            raise HubError(403, "CROSS_AGENT_FORBIDDEN", msg, rpc_code=-32003) from exc
        except ValueError as exc:
            msg = str(exc)
            if "JOB_NOT_RUNNING" in msg:
                self.audit.record(
                    "pull_progress",
                    actor_id=actor,
                    action="progress",
                    outcome="conflict",
                    http_status=409,
                    reason="JOB_NOT_RUNNING",
                    detail={"job_id": clean_jid},
                    extra_secrets=extra_sec,
                )
                raise HubError(409, "JOB_NOT_RUNNING", msg, rpc_code=-32009) from exc
            raise HubError(400, "INVALID_PROGRESS", msg, rpc_code=-32602) from exc

        prog_val = updated_pull.get("progress")
        prog_detail = updated_pull.get("progress_detail")
        prog_ts = updated_pull.get("progress_updated_at")
        hist = updated_pull.get("progress_history") or []

        self.audit.record(
            "pull_progress",
            actor_id=actor,
            action="progress",
            outcome="allowed",
            http_status=200,
            detail={
                "job_id": clean_jid,
                "progress": prog_val,
                "progress_detail": prog_detail,
                "bus_synced": bus_synced,
            },
            extra_secrets=extra_sec,
        )
        return {
            "ok": True,
            "job_id": clean_jid,
            "progress": prog_val,
            "progress_updated_at": prog_ts,
            "progress_detail": prog_detail,
            "history_count": len(hist),
            "bus_synced": bus_synced,
        }

    def _resolve_local_group_delivery_bot(self, from_bot: str) -> str:
        """Resolve an active local Telegram bridge bot handle for fallback group delivery."""
        ok_ag, agents_map, _ = federation_registry.read_agents_map_readonly_no_symlink(self.bus_dir)
        agents_map = agents_map if ok_ag else {}

        def _is_local(handle: str) -> bool:
            if not handle:
                return False
            ag = agents_map.get(handle)
            if isinstance(ag, dict) and str(ag.get("kind") or "").strip().lower() != "agy_local":
                return False
            return True

        cfg_raw = bot_bus._load_team_config_unlocked()
        c_bots = cfg_raw.get("bots") if isinstance(cfg_raw.get("bots"), dict) else {}
        roster_raw = bot_bus._read_json(bot_bus._roster_file(), {"bots": {}})
        r_bots = roster_raw.get("bots") if isinstance(roster_raw.get("bots"), dict) else {}

        clean_from = bot_bus.normalize_handle(from_bot)
        if clean_from and (clean_from in c_bots or clean_from in r_bots) and _is_local(clean_from):
            return clean_from
        for handle in sorted(c_bots.keys()):
            entry = c_bots.get(handle)
            if (
                isinstance(entry, dict)
                and str(entry.get("role") or "").strip().lower() == "coordinator"
                and _is_local(handle)
            ):
                return handle
        return ""

    def op_pull_result(
        self,
        auth: Dict[str, Any],
        job_id: str,
        body: Dict[str, Any],
        *,
        raw_token: str,
    ) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            clean_jid = federation_registry.validate_pull_job_id(job_id)
        except ValueError as exc:
            raise HubError(400, "INVALID_JOB_ID", str(exc), rpc_code=-32602) from exc

        status = str(body.get("status") or "").strip().lower()
        if status not in ("done", "error"):
            raise HubError(400, "INVALID_STATUS", "`status` must be 'done' or 'error'", rpc_code=-32602)
        if "attachments" in body and body["attachments"] is not None:
            try:
                federation_registry.reject_plaintext_secrets(body["attachments"], path="result.attachments")
            except ValueError as exc:
                raise HubError(400, "INVALID_ATTACHMENTS", str(exc), rpc_code=-32602) from exc

        explicit_ev: Optional[List[Dict[str, str]]] = None
        if "acceptance_evidence" in body and body["acceptance_evidence"] is not None:
            try:
                federation_registry.reject_plaintext_secrets(
                    body["acceptance_evidence"],
                    path="result.acceptance_evidence",
                )
            except ValueError as exc:
                raise HubError(400, "INVALID_ACCEPTANCE_EVIDENCE", str(exc), rpc_code=-32602) from exc
            if status == "error" and isinstance(body["acceptance_evidence"], list) and not body["acceptance_evidence"]:
                explicit_ev = []
            else:
                try:
                    explicit_ev = bot_bus.validate_and_redact_acceptance_evidence(
                        body["acceptance_evidence"],
                        extra_secrets=extra_sec,
                    )
                except ValueError as exc:
                    raise HubError(400, "EVIDENCE_REQUIRED", str(exc), rpc_code=-32602) from exc

        result_text = _extract_pull_result_text(body)
        raw_err = body.get("error")
        if raw_err is None:
            error_text = ""
        elif isinstance(raw_err, str):
            error_text = raw_err[:MAX_RESULT_TEXT_CHARS]
        elif isinstance(raw_err, (dict, list)):
            try:
                error_text = json.dumps(raw_err, ensure_ascii=False, default=str)[:MAX_RESULT_TEXT_CHARS]
            except Exception:
                error_text = str(raw_err)[:MAX_RESULT_TEXT_CHARS]
        else:
            error_text = str(raw_err)[:MAX_RESULT_TEXT_CHARS]

        pull_q = federation_registry.PullWorkerQueue(self.bus_dir)
        existing = pull_q.get(clean_jid)
        if existing is None:
            raise HubError(404, "JOB_NOT_FOUND", f"Pull job not found: {clean_jid}", rpc_code=-32004)
        if existing.get("target_agent_id") != actor:
            self.audit.record(
                "pull_result",
                actor_id=actor,
                action="result",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"job_id": clean_jid},
                extra_secrets=extra_sec,
            )
            raise HubError(
                403,
                "CROSS_AGENT_FORBIDDEN",
                f"CROSS_AGENT_FORBIDDEN: agent {actor!r} cannot submit result for {clean_jid!r}",
                rpc_code=-32003,
            )

        # EV6: Pre-validate require_evidence BEFORE pull_q.complete() so pull_q never flips
        # to 'done' while bot_bus stays stuck in 'running'.
        pre_resolved_ev: Optional[List[Dict[str, str]]] = explicit_ev
        if (
            status == "done"
            and existing.get("status") == "claimed"
            and existing.get("claimed_by") == actor
            and not existing.get("cancelled")
        ):
            with _with_bot_bus_dir(self.bus_dir):
                pre_bus_job = bot_bus.get_job(clean_jid)
            if (
                isinstance(pre_bus_job, dict)
                and pre_bus_job.get("status") not in bot_bus.SETTLED_STATUSES
                and bool(pre_bus_job.get("require_evidence"))
            ):
                if not pre_resolved_ev:
                    pre_resolved_ev = bot_bus.resolve_job_acceptance_evidence(
                        final_text=result_text,
                        job_id=clean_jid,
                        extra_secrets=extra_sec,
                    )
                if not pre_resolved_ev:
                    self.audit.record(
                        "pull_result",
                        actor_id=actor,
                        action="result",
                        outcome="denied",
                        http_status=400,
                        reason="EVIDENCE_REQUIRED",
                        detail={"job_id": clean_jid},
                        extra_secrets=extra_sec,
                    )
                    raise HubError(
                        400,
                        "EVIDENCE_REQUIRED",
                        (
                            f"EVIDENCE_REQUIRED: job {clean_jid} requires valid acceptance_evidence "
                            f"or verifiable output before completing as 'done'"
                        ),
                        rpc_code=-32602,
                    )

        try:
            completed = pull_q.complete(
                clean_jid,
                actor,
                status=status,
                result_text=result_text,
                error=error_text,
                auth_token=raw_token,
            )
        except PermissionError as exc:
            self.audit.record(
                "pull_result",
                actor_id=actor,
                action="result",
                outcome="denied",
                http_status=403,
                reason="CROSS_AGENT_FORBIDDEN",
                detail={"job_id": clean_jid},
                extra_secrets=extra_sec,
            )
            raise HubError(403, "CROSS_AGENT_FORBIDDEN", str(exc), rpc_code=-32003) from exc
        except ValueError as exc:
            msg = str(exc)
            if "JOB_ALREADY_TERMINAL" in msg or "JOB_NOT_CLAIMED" in msg or "already terminal" in msg:
                self.audit.record(
                    "pull_result",
                    actor_id=actor,
                    action="result",
                    outcome="conflict",
                    http_status=409,
                    reason="JOB_STATE_CONFLICT",
                    detail={"job_id": clean_jid, "detail": msg},
                    extra_secrets=extra_sec,
                )
                raise HubError(409, "JOB_STATE_CONFLICT", msg, rpc_code=-32009) from exc
            raise HubError(400, "INVALID_RESULT", msg, rpc_code=-32602) from exc

        # Synchronize terminal completion to bot_bus (optional authorized group delivery + batch_done once)
        bus_synced = False
        group_delivered = False
        with _with_bot_bus_dir(self.bus_dir):
            bus_job = bot_bus.get_job(clean_jid)
            if isinstance(bus_job, dict) and bus_job.get("status") not in bot_bus.SETTLED_STATUSES:
                eff_status = status
                eff_error = error_text
                eff_err_code = "OK" if status == "done" else "AGENT_EXEC_ERROR"
                eff_ev = pre_resolved_ev
                if eff_status == "done" and bool(bus_job.get("require_evidence")):
                    if not eff_ev:
                        eff_ev = bot_bus.resolve_job_acceptance_evidence(
                            final_text=result_text,
                            job_id=clean_jid,
                            extra_secrets=extra_sec,
                        )
                    if not eff_ev:
                        eff_status = "error"
                        eff_err_code = "EVIDENCE_REQUIRED"
                        eff_error = (
                            "EVIDENCE_REQUIRED: require_evidence=True job produced no valid "
                            "acceptance_evidence or verifiable output"
                        )

                agent_rec = auth.get("agent") if isinstance(auth.get("agent"), dict) else {"agent_id": actor}
                reply_chat, reply_thread = _pull_reply_ids(self.bus_dir, bus_job, agent_rec)
                if reply_chat is not None and not bus_job.get("group_delivered"):
                    icon = "✅" if eff_status == "done" else "⚠️"
                    lbl = bot_bus.sanitize_job_label(bus_job.get("label"))
                    body_raw = result_text if eff_status == "done" else (eff_error or result_text or "(no output)")
                    safe_body = federation_registry.redact_secrets(body_raw, extra_secrets=extra_sec)
                    header = f"{icon} [@{actor}]" + (f" 【{lbl}】" if lbl else "") + f" ({clean_jid})\n"
                    group_text = f"{header}{safe_body}"
                    if callable(self.group_sender):
                        try:
                            send_res = self.group_sender(
                                {
                                    "chat_id": reply_chat,
                                    "thread_id": reply_thread,
                                    "job_id": clean_jid,
                                    "agent_id": actor,
                                    "from_bot": str(bus_job.get("from_bot") or ""),
                                    "team_id": str(bus_job.get("team_id") or ""),
                                    "status": eff_status,
                                    "label": lbl,
                                    "result_text": safe_body if eff_status == "done" else "",
                                    "error": safe_body if eff_status != "done" else "",
                                    "text": group_text,
                                }
                            )
                            group_delivered = send_res is not False
                        except Exception:
                            group_delivered = False
                    else:
                        deliver_bot = self._resolve_local_group_delivery_bot(str(bus_job.get("from_bot") or ""))
                        if deliver_bot:
                            try:
                                bot_bus.enqueue_broadcast(
                                    deliver_bot,
                                    reply_chat,
                                    group_text,
                                    thread_id=reply_thread,
                                    from_bot=actor,
                                )
                                group_delivered = True
                            except Exception:
                                group_delivered = False
                    if group_delivered:
                        try:
                            bot_bus.update_job(clean_jid, group_delivered=True)
                        except Exception:
                            pass

                _, bus_synced = bot_bus.finish_job_safely(
                    clean_jid,
                    status=eff_status,
                    result_text=result_text,
                    error=eff_error,
                    error_code=eff_err_code,
                    acceptance_evidence=eff_ev,
                )

        self.audit.record(
            "pull_result",
            actor_id=actor,
            action="result",
            outcome="allowed",
            http_status=200,
            detail={
                "job_id": clean_jid,
                "status": status,
                "bus_synced": bus_synced,
                "group_delivered": group_delivered,
            },
            extra_secrets=extra_sec,
        )
        self.record_presence(auth, "result")
        return {
            "ok": True,
            "job": completed,
            "bus_synced": bus_synced,
            "group_delivered": group_delivered,
        }

    def _scrub_pipeline_error(self, msg: str) -> str:
        out = str(msg or "")
        for p in (self.pipeline._configured_root, self.home_dir, self.bus_dir):
            if p and len(p) > 1:
                out = out.replace(p, "[pipeline]")
        return out

    def _raise_hub_from_pipeline(self, exc: content_pipeline.PipelineError) -> None:
        raise HubError(
            exc.http_status,
            exc.error_code,
            self._scrub_pipeline_error(exc.message),
            rpc_code=exc.rpc_code,
        ) from exc

    def _run_gdrive_sync_now(self, topic_id: str) -> Dict[str, Any]:
        if self._gdrive_sync_fn is not None:
            return dict(self._gdrive_sync_fn(topic_id, self.pipeline.root_real))
        scripts_dir = os.path.join(self.repo_root, "scripts")
        for cand in (os.path.dirname(os.path.abspath(__file__)), scripts_dir):
            if cand not in sys.path and os.path.isfile(os.path.join(cand, "gdrive_sync.py")):
                sys.path.insert(0, cand)
                break
        import gdrive_sync  # type: ignore

        return dict(gdrive_sync.sync_topic(topic_id, root_dir=self.pipeline.root_real))

    def _schedule_gdrive_sync(
        self,
        topic_id: str,
        *,
        reason: str,
        notify_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if not self.enable_gdrive_sync:
            skipped = {
                "ok": True,
                "status": "skipped",
                "reason": "gdrive_sync_disabled",
                "retryable": True,
            }
            try:
                self.pipeline.update_side_effects(topic_id, sync_status=skipped, notify_status=notify_status)
            except Exception:
                pass
            return skipped

        queued = {
            "ok": True,
            "status": "queued",
            "reason": reason,
            "retryable": True,
            "updated_at": time.time(),
        }
        try:
            self.pipeline.update_side_effects(topic_id, sync_status=queued, notify_status=notify_status)
        except Exception:
            pass

        def _worker() -> Dict[str, Any]:
            try:
                res = self._run_gdrive_sync_now(topic_id)
                sync_state = {
                    "ok": bool(res.get("ok")),
                    "status": str(res.get("status") or ("synced" if res.get("ok") else "failed")),
                    "uploaded": list(res.get("uploaded") or []),
                    "skipped_unchanged": list(res.get("skipped_unchanged") or []),
                    "failed": list(res.get("failed") or []),
                    "retryable": not bool(res.get("ok")),
                    "reason": reason,
                    "updated_at": time.time(),
                }
            except Exception as exc:
                sync_state = {
                    "ok": False,
                    "status": "failed",
                    "error": federation_registry.redact_secrets(self._scrub_pipeline_error(str(exc))),
                    "retryable": True,
                    "reason": reason,
                    "updated_at": time.time(),
                }
            try:
                self.pipeline.update_side_effects(topic_id, sync_status=sync_state)
            except Exception:
                pass
            return sync_state

        try:
            fut = self._sync_executor.submit(_worker)
            with self._sync_futures_lock:
                self._sync_futures.add(fut)

            def _cleanup(done_fut: concurrent.futures.Future[Any]) -> None:
                with self._sync_futures_lock:
                    self._sync_futures.discard(done_fut)

            fut.add_done_callback(_cleanup)
            return queued
        except Exception as exc:
            failed = {
                "ok": False,
                "status": "failed",
                "reason": reason,
                "retryable": True,
                "error": self._scrub_pipeline_error(str(exc)),
            }
            try:
                self.pipeline.update_side_effects(topic_id, sync_status=failed)
            except Exception:
                pass
            return failed

    def _authorize_pipeline_notify_chat(
        self,
        auth: Dict[str, Any],
        raw_chat_id: Any,
        *,
        topic_obj: Mapping[str, Any],
        notify_bot: str = "",
    ) -> Dict[str, Any]:
        if isinstance(raw_chat_id, bool) or not isinstance(raw_chat_id, int):
            raise HubError(
                400,
                "INVALID_CHAT_ID",
                "notify_chat_id must be a negative group integer",
                rpc_code=-32602,
            )
        chat_id = int(raw_chat_id)
        if chat_id >= 0:
            raise HubError(
                400,
                "INVALID_CHAT_ID",
                "notify_chat_id must be a negative group chat_id",
                rpc_code=-32602,
            )

        actor = str(auth.get("actor_id") or "").strip().lower()
        agent = auth.get("agent") if isinstance(auth.get("agent"), dict) else {}
        if str(agent.get("trust_level") or "").strip().lower() == "readonly_guest":
            raise HubError(403, "NOTIFY_CHAT_FORBIDDEN", "readonly_guest cannot send group notifications", rpc_code=-32003)

        explicit_bot = str(notify_bot or "").strip().lstrip("@").lower()
        if explicit_bot:
            try:
                explicit_bot = federation_registry.validate_agent_id(explicit_bot)
            except ValueError as exc:
                raise HubError(400, "INVALID_BOT", str(exc), rpc_code=-32602) from exc
            if explicit_bot != actor and not _can_orchestrate(auth):
                raise HubError(
                    403,
                    "NOTIFY_CHAT_FORBIDDEN",
                    "Non-orchestrator cannot specify another notify_bot",
                    rpc_code=-32003,
                )

        agent_caps = agent.get("capabilities") if isinstance(agent.get("capabilities"), dict) else {}
        agent_meta = agent.get("metadata") if isinstance(agent.get("metadata"), dict) else {}
        agent_chats = _extract_int_chat_set(agent_caps.get("allowed_chats")) | _extract_int_chat_set(
            agent_meta.get("allowed_chats")
        )

        teams = _filter_teams_for_auth(federation_registry.list_teams(bus_dir=self.bus_dir), auth)
        topic_team = str(topic_obj.get("team_id") or "").strip()
        team_chats: set[int] = set()
        for t in teams:
            if not isinstance(t, dict):
                continue
            if topic_team and str(t.get("team_id") or "") != topic_team:
                continue
            for chats in _team_chat_lists(t):
                team_chats |= chats

        with _with_bot_bus_dir(self.bus_dir):
            roster_raw = bot_bus._read_json(bot_bus._roster_file(), {"bots": {}})
            cfg_raw = bot_bus._load_team_config_unlocked()
        r_bots = roster_raw.get("bots") if isinstance(roster_raw.get("bots"), dict) else {}
        c_bots = cfg_raw.get("bots") if isinstance(cfg_raw.get("bots"), dict) else {}
        mirror_cfg = cfg_raw.get("mirror") if isinstance(cfg_raw.get("mirror"), dict) else {}
        mirror_chat = mirror_cfg.get("chat_id")
        mirror_chats = {int(mirror_chat)} if isinstance(mirror_chat, int) and not isinstance(mirror_chat, bool) and mirror_chat < 0 else set()

        if explicit_bot:
            target_bot = explicit_bot
        elif actor in r_bots or actor in c_bots:
            target_bot = actor
        else:
            coord_bots = [
                h
                for h, entry in sorted(c_bots.items())
                if isinstance(entry, dict) and str(entry.get("role") or "").strip().lower() == "coordinator"
            ]
            target_bot = coord_bots[0] if coord_bots else actor

        actor_bus_chats = _extract_int_chat_set((r_bots.get(actor) or {}).get("allowed_chats")) | _extract_int_chat_set(
            (c_bots.get(actor) or {}).get("allowed_chats")
        )
        target_bus_chats = _extract_int_chat_set((r_bots.get(target_bot) or {}).get("allowed_chats")) | _extract_int_chat_set(
            (c_bots.get(target_bot) or {}).get("allowed_chats")
        )

        # Enforce all configured allowlists strictly (fail-closed if none grant this chat_id).
        if agent_chats and chat_id not in agent_chats:
            raise HubError(403, "NOTIFY_CHAT_FORBIDDEN", f"Chat {chat_id} is outside caller allowed_chats", rpc_code=-32003)
        if team_chats and chat_id not in team_chats:
            raise HubError(403, "NOTIFY_CHAT_FORBIDDEN", f"Chat {chat_id} is outside team allowed_chats", rpc_code=-32003)
        if actor_bus_chats and chat_id not in actor_bus_chats:
            raise HubError(403, "NOTIFY_CHAT_FORBIDDEN", f"Chat {chat_id} is outside actor bot allowed_chats", rpc_code=-32003)
        if target_bus_chats and chat_id not in target_bus_chats:
            raise HubError(403, "NOTIFY_CHAT_FORBIDDEN", f"Chat {chat_id} is outside target bot allowed_chats", rpc_code=-32003)

        known_allowed = agent_chats | team_chats | actor_bus_chats | target_bus_chats | mirror_chats
        if chat_id not in known_allowed:
            raise HubError(
                403,
                "NOTIFY_CHAT_FORBIDDEN",
                f"Chat {chat_id} is not authorized for pipeline notifications",
                rpc_code=-32003,
            )

        return {
            "chat_id": chat_id,
            "target_bot": target_bot,
            "use_group_say": (target_bot == actor),
        }

    def _dispatch_pipeline_notify(
        self,
        *,
        actor: str,
        chat_id: int,
        target_bot: str,
        use_group_say: bool,
        topic_id: str,
        message: str,
    ) -> Dict[str, Any]:
        try:
            with _with_bot_bus_dir(self.bus_dir):
                if use_group_say:
                    bot_bus.enqueue_group_say(actor, chat_id, message)
                else:
                    bot_bus.enqueue_broadcast(target_bot, chat_id, message, from_bot=actor)
            return {
                "requested": True,
                "ok": True,
                "status": "sent",
                "chat_id": chat_id,
                "target_bot": target_bot,
                "retryable": False,
            }
        except Exception as exc:
            return {
                "requested": True,
                "ok": False,
                "status": "failed",
                "chat_id": chat_id,
                "target_bot": target_bot,
                "retryable": True,
                "error": federation_registry.redact_secrets(self._scrub_pipeline_error(str(exc))),
            }

    def op_pipeline_list(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str = "") -> Dict[str, Any]:
        extra_sec = [raw_token] if raw_token else []
        try:
            res = self.pipeline.list_topics(
                auth=auth,
                stage=args.get("stage"),
                limit=args.get("limit", content_pipeline.DEFAULT_LIST_LIMIT),
            )
            return res
        except content_pipeline.PipelineError as exc:
            self.audit.record(
                "pipeline",
                actor_id=str(auth.get("actor_id") or ""),
                action="pipeline_list",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            self._raise_hub_from_pipeline(exc)

    def op_pipeline_get(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str = "") -> Dict[str, Any]:
        extra_sec = [raw_token] if raw_token else []
        try:
            return self.pipeline.get_topic(args.get("topic_id"), auth=auth)
        except content_pipeline.PipelineError as exc:
            self.audit.record(
                "pipeline",
                actor_id=str(auth.get("actor_id") or ""),
                action="pipeline_get",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            self._raise_hub_from_pipeline(exc)

    def op_pipeline_claim(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str = "") -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            res = self.pipeline.claim_topic(
                args.get("topic_id"),
                actor_id=actor,
                expected_stage=args.get("expected_stage", "approved_for_hark"),
                target_stage=args.get("target_stage", "planning_in_progress"),
                lease_sec=args.get("lease_sec", content_pipeline.DEFAULT_LEASE_SEC),
                auth=auth,
                is_remote=True,
            )
            self.audit.record(
                "pipeline",
                actor_id=actor,
                action="pipeline_claim",
                outcome="allowed",
                http_status=200,
                detail={"topic_id": res["topic_id"], "lease_gen": res["lease_gen"]},
                extra_secrets=extra_sec,
            )
            return res
        except content_pipeline.PipelineError as exc:
            self.audit.record(
                "pipeline",
                actor_id=actor,
                action="pipeline_claim",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            self._raise_hub_from_pipeline(exc)

    def op_pipeline_submit_plan(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str = "") -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            ok, reason = content_pipeline.check_pipeline_member_eligibility(auth)
            if not ok:
                raise content_pipeline.PipelineError(403, "PIPELINE_FORBIDDEN", reason, rpc_code=-32003)
            topic_id = content_pipeline.validate_topic_id(args.get("topic_id"))
            topic_info = self.pipeline.get_topic(topic_id, auth=auth)["topic"]

            notify_plan: Optional[Dict[str, Any]] = None
            if args.get("notify_chat_id") is not None:
                notify_plan = self._authorize_pipeline_notify_chat(
                    auth,
                    args.get("notify_chat_id"),
                    topic_obj=topic_info,
                    notify_bot=str(args.get("notify_bot") or ""),
                )

            commit_res = self.pipeline.submit_plan(
                topic_id,
                actor_id=actor,
                lease_id=args.get("lease_id"),
                web_plan_md=args.get("web_plan_md"),
                yt_storyboard_json=args.get("yt_storyboard_json"),
                auth=auth,
            )
        except content_pipeline.PipelineError as exc:
            self.audit.record(
                "pipeline",
                actor_id=actor,
                action="pipeline_submit_plan",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            self._raise_hub_from_pipeline(exc)
        except HubError as exc:
            self.audit.record(
                "pipeline",
                actor_id=actor,
                action="pipeline_submit_plan",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            raise

        if notify_plan is not None:
            msg = f"[content-pipeline] Topic {topic_id} plan committed (stage=planned) by @{actor}."
            notify_state = self._dispatch_pipeline_notify(
                actor=actor,
                chat_id=notify_plan["chat_id"],
                target_bot=notify_plan["target_bot"],
                use_group_say=notify_plan["use_group_say"],
                topic_id=topic_id,
                message=msg,
            )
        else:
            notify_state = {"requested": False, "ok": True, "status": "skipped", "retryable": False}

        sync_state = self._schedule_gdrive_sync(topic_id, reason="submit_plan", notify_status=notify_state)

        self.audit.record(
            "pipeline",
            actor_id=actor,
            action="pipeline_submit_plan",
            outcome="allowed",
            http_status=200,
            detail={
                "topic_id": topic_id,
                "stage": commit_res["stage"],
                "sync_status": sync_state.get("status"),
                "notify_status": notify_state.get("status"),
            },
            extra_secrets=extra_sec,
        )
        return {
            "ok": True,
            "plan_committed": True,
            "topic_id": commit_res["topic_id"],
            "stage": commit_res["stage"],
            "lease_gen": commit_res["lease_gen"],
            "plan_files": commit_res["plan_files"],
            "sync": sync_state,
            "notify": notify_state,
        }

    def op_pipeline_retry(
        self,
        auth: Dict[str, Any],
        topic_id: str,
        body: Dict[str, Any],
        *,
        raw_token: str = "",
    ) -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            topic_obj = self.pipeline.get_topic(topic_id, auth=auth)["topic"]
        except content_pipeline.PipelineError as exc:
            self._raise_hub_from_pipeline(exc)

        retry_sync = bool(body.get("sync", True))
        retry_notify = bool(body.get("notify", False))
        out: Dict[str, Any] = {"ok": True, "topic_id": topic_obj["topic_id"]}

        if retry_notify:
            chat_id = body.get("notify_chat_id")
            if chat_id is None:
                prev_notify = (topic_obj.get("side_effects") or {}).get("notify") or {}
                chat_id = prev_notify.get("chat_id")
            if chat_id is None:
                raise HubError(400, "INVALID_CHAT_ID", "notify_chat_id is required to retry notification")
            notify_plan = self._authorize_pipeline_notify_chat(
                auth,
                chat_id,
                topic_obj=topic_obj,
                notify_bot=str(body.get("notify_bot") or ""),
            )
            msg = f"[content-pipeline] Topic {topic_obj['topic_id']} plan committed (stage={topic_obj.get('stage')}) by @{actor}."
            notify_state = self._dispatch_pipeline_notify(
                actor=actor,
                chat_id=notify_plan["chat_id"],
                target_bot=notify_plan["target_bot"],
                use_group_say=notify_plan["use_group_say"],
                topic_id=topic_obj["topic_id"],
                message=msg,
            )
            self.pipeline.update_side_effects(topic_obj["topic_id"], notify_status=notify_state)
            out["notify"] = notify_state
            if not notify_state.get("ok"):
                out["ok"] = False

        if retry_sync:
            sync_state = self._schedule_gdrive_sync(topic_obj["topic_id"], reason="manual_retry")
            out["sync"] = sync_state

        self.audit.record(
            "pipeline",
            actor_id=actor,
            action="pipeline_retry",
            outcome="allowed",
            http_status=200,
            detail={"topic_id": topic_obj["topic_id"], "sync": retry_sync, "notify": retry_notify},
            extra_secrets=extra_sec,
        )
        return out

    def op_pipeline_artifact(self, auth: Dict[str, Any], args: Dict[str, Any], *, raw_token: str = "") -> Dict[str, Any]:
        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []
        try:
            res = self.pipeline.artifact(
                action=str(args.get("action") or ""),
                topic_id=args.get("topic_id"),
                rel_path=args.get("rel_path", ""),
                content=args.get("content"),
                limit=args.get("limit", content_pipeline.DEFAULT_LIST_LIMIT),
                actor_id=actor,
                auth=auth,
            )
            return res
        except content_pipeline.PipelineError as exc:
            self.audit.record(
                "pipeline",
                actor_id=actor,
                action=f"pipeline_artifact.{args.get('action')}",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            self._raise_hub_from_pipeline(exc)

    def op_mcp(
        self,
        auth: Dict[str, Any],
        payload: Dict[str, Any],
        *,
        raw_token: str,
        session_id: str = "",
    ) -> Tuple[int, Dict[str, Any]]:
        code, resp = self._execute_mcp(auth, payload, raw_token=raw_token, session_id=session_id)
        if code in (200, 202):
            self.record_presence(auth, "mcp")
        return code, resp

    def _execute_mcp(
        self,
        auth: Dict[str, Any],
        payload: Dict[str, Any],
        *,
        raw_token: str,
        session_id: str = "",
    ) -> Tuple[int, Dict[str, Any]]:
        if not isinstance(payload, dict):
            return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC request"}}
        req_id = payload.get("id")
        method = str(payload.get("method") or "").strip()
        params = payload.get("params") if isinstance(payload.get("params"), dict) else {}

        if method == "server/discover":
            caps: Dict[str, Any] = {"tools": {"listChanged": True}}
            if _caller_has_mcp_events_capability(auth):
                caps["events"] = {}
                caps["extensions"] = {"io.modelcontextprotocol/events": {}}
            server_info = {"name": "agy-federation-hub", "version": "1.0.0"}
            return 200, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "resultType": "complete",
                    "supportedVersions": ["2026-07-28", "2025-03-26", "2024-11-05"],
                    "capabilities": caps,
                    "serverInfo": server_info,
                    "_meta": {"io.modelcontextprotocol/serverInfo": dict(server_info)},
                },
            }

        if method == "initialize":
            proto = str(params.get("protocolVersion") or "2024-11-05")
            caps = {"tools": {"listChanged": True}}
            if _caller_has_mcp_events_capability(auth):
                caps["events"] = {}
                caps["extensions"] = {"io.modelcontextprotocol/events": {}}
            return 200, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": proto,
                    "capabilities": caps,
                    "serverInfo": {"name": "agy-federation-hub", "version": "1.0.0"},
                },
            }

        if method in ("notifications/initialized", "notifications/cancelled"):
            return 202, {"ok": True}

        if method == "ping":
            return 200, {"jsonrpc": "2.0", "id": req_id, "result": {}}

        if method in ("events/list", "events/subscribe", "events/unsubscribe"):
            agent_rec = auth.get("agent") if isinstance(auth.get("agent"), dict) else {}
            if agent_rec.get("auth_method") == "oauth2":
                oauth_scopes = set(agent_rec.get("oauth_scopes") or ())
                if "mcp:events" not in oauth_scopes:
                    return 403, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32003,
                            "message": "INSUFFICIENT_SCOPE: mcp:events scope is required",
                            "data": {"code": "INSUFFICIENT_SCOPE"},
                        },
                    }
            try:
                if method == "events/list":
                    ev_res = self.mcp_events.list_events(auth)
                elif method == "events/subscribe":
                    ev_res = self.mcp_events.subscribe(auth, params)
                else:
                    ev_res = self.mcp_events.unsubscribe(auth, params)
                return 200, {"jsonrpc": "2.0", "id": req_id, "result": ev_res}
            except federation_mcp_events.McpEventsError as exc:
                safe_msg = federation_registry.redact_secrets(
                    exc.message,
                    extra_secrets=([raw_token] if raw_token else ()),
                )
                return exc.http_status, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": exc.rpc_code,
                        "message": safe_msg,
                        "data": {"code": exc.error_code},
                    },
                }

        if method in ("tools/list", "tools/call"):
            agent_rec = auth.get("agent") if isinstance(auth.get("agent"), dict) else {}
            if agent_rec.get("auth_method") == "oauth2":
                oauth_scopes = set(agent_rec.get("oauth_scopes") or ())
                if "mcp:tools" not in oauth_scopes:
                    return 403, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32003,
                            "message": "INSUFFICIENT_SCOPE: mcp:tools scope is required",
                            "data": {"code": "INSUFFICIENT_SCOPE"},
                        },
                    }

        if method == "tools/list":
            permitted = [name for name in _permitted_mcp_tools(auth) if name in _ALL_MCP_TOOL_SCHEMAS]
            if self.discovery_mode == "lazy":
                if not permitted:
                    schemas: List[Dict[str, Any]] = []
                else:
                    try:
                        norm_session = mcp_tool_discovery.validate_session_id(session_id)
                        actor_id = str(auth.get("actor_id") or "").strip()
                        scope_key = mcp_tool_discovery.build_scope_key(actor_id, norm_session)
                        revealed_set = set(self.discovery_store.load_revealed(scope_key, permitted))
                    except ValueError as exc:
                        return 400, {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32602,
                                "message": f"INVALID_SESSION_ID: {exc}",
                                "data": {"code": "INVALID_SESSION_ID"},
                            },
                        }
                    schemas = [
                        _ALL_MCP_TOOL_SCHEMAS[name]
                        for name in permitted
                        if name in _CORE_FEDERATION_TOOL_SET
                    ]
                    schemas.append(mcp_tool_discovery.SEARCH_TOOLS_DEFINITION)
                    for name in permitted:
                        if name in revealed_set and name not in _CORE_FEDERATION_TOOL_SET:
                            schemas.append(_ALL_MCP_TOOL_SCHEMAS[name])
            else:
                schemas = [_ALL_MCP_TOOL_SCHEMAS[name] for name in permitted]
            list_res: Dict[str, Any] = {"tools": schemas}
            if _is_mcp_2026_07_28_request(params):
                list_res["resultType"] = "complete"
            return 200, {"jsonrpc": "2.0", "id": req_id, "result": list_res}

        if method == "tools/call":
            tname = str(params.get("name") or "").strip()
            permitted_list = [name for name in _permitted_mcp_tools(auth) if name in _ALL_MCP_TOOL_SCHEMAS]
            allowed = set(permitted_list)
            if tname == mcp_tool_discovery.SEARCH_TOOL_NAME and self.discovery_mode == "lazy":
                if not permitted_list:
                    return 403, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32003,
                            "message": "FORBIDDEN: no tools permitted for this agent",
                            "data": {"code": "TOOL_FORBIDDEN"},
                        },
                    }
                try:
                    norm_session = mcp_tool_discovery.validate_session_id(session_id)
                    actor_id = str(auth.get("actor_id") or "").strip()
                    scope_key = mcp_tool_discovery.build_scope_key(actor_id, norm_session)
                except ValueError as exc:
                    return 400, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": f"INVALID_SESSION_ID: {exc}",
                            "data": {"code": "INVALID_SESSION_ID"},
                        },
                    }
                raw_targs = params["arguments"] if "arguments" in params else {}
                try:
                    query, top_k = mcp_tool_discovery.validate_search_args(raw_targs)
                except ValueError as exc:
                    return 400, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32602,
                            "message": f"INVALID_PARAMS: {exc}",
                            "data": {"code": "INVALID_PARAMS"},
                        },
                    }
                permitted_schemas = [_ALL_MCP_TOOL_SCHEMAS[n] for n in permitted_list]
                bm25 = mcp_tool_discovery.BM25ToolIndex(
                    permitted_schemas,
                    aliases=_FEDERATION_TOOL_SEARCH_ALIASES,
                )
                search_res = bm25.search(query, top_k=top_k)
                matched_names = [m["name"] for m in search_res["matches"]]
                try:
                    all_revealed, newly_revealed = self.discovery_store.reveal_tools(
                        scope_key,
                        matched_names,
                        permitted_list,
                    )
                except (PermissionError, OSError, ValueError) as exc:
                    safe_msg = federation_registry.redact_secrets(
                        str(exc),
                        extra_secrets=([raw_token] if raw_token else ()),
                    )
                    return 500, {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": -32000,
                            "message": f"DISCOVERY_STATE_UNSAFE: {safe_msg}",
                            "data": {"code": "DISCOVERY_STATE_UNSAFE"},
                        },
                    }
                newly_non_core = [n for n in newly_revealed if n not in _CORE_FEDERATION_TOOL_SET]
                revealed_set = set(all_revealed)
                res_payload: Dict[str, Any] = {
                    "ok": True,
                    "query": query,
                    "top_k": top_k,
                    "matches": [
                        {
                            **m,
                            "revealed": m["name"] in revealed_set or m["name"] in _CORE_FEDERATION_TOOL_SET,
                            "newly_revealed": m["name"] in newly_non_core,
                        }
                        for m in search_res["matches"]
                    ],
                    "newly_revealed": newly_non_core,
                    "revealed_count": len(revealed_set - _CORE_FEDERATION_TOOL_SET),
                    "total_matches": search_res["total_matches"],
                    "corpus_size": search_res["corpus_size"],
                    "list_changed": bool(newly_non_core),
                }
                call_res: Dict[str, Any] = {
                    "content": [{"type": "text", "text": json.dumps(res_payload, ensure_ascii=False)}],
                    "isError": False,
                    "structuredContent": res_payload,
                }
                if _is_mcp_2026_07_28_request(params):
                    call_res["resultType"] = "complete"
                return 200, {"jsonrpc": "2.0", "id": req_id, "result": call_res}
            targs = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}
            if tname not in _ALL_MCP_TOOL_SCHEMAS:
                return 404, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {tname}"},
                }
            if tname not in allowed:
                self.audit.record(
                    "mcp_tools_call",
                    actor_id=str(auth.get("actor_id") or ""),
                    action=tname,
                    outcome="denied",
                    http_status=403,
                    reason="TOOL_FORBIDDEN",
                    extra_secrets=([raw_token] if raw_token else ()),
                )
                return 403, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32003,
                        "message": f"FORBIDDEN: tool {tname!r} is not permitted for agent {auth.get('actor_id')!r}",
                        "data": {"code": "TOOL_FORBIDDEN"},
                    },
                }

            try:
                if tname == "team_roster":
                    res = self.op_roster(auth, include_offline=bool(targs.get("include_offline", True)))
                elif tname == "team_list":
                    res = self.op_teams(auth)
                elif tname == "group_say":
                    res = self.op_group_say(auth, targs, raw_token=raw_token)
                elif tname == "team_dispatch":
                    res = self.op_dispatch(auth, targs, raw_token=raw_token)
                elif tname == "team_job":
                    act = str(targs.get("action") or "").strip().lower()
                    if act == "list":
                        res = self.op_jobs_list(auth, limit=int(targs.get("limit") or 20))
                    elif act == "status":
                        res = self.op_job_status(auth, str(targs.get("job_id") or ""), raw_token=raw_token)
                    elif act == "detail":
                        raw_field = targs["field"] if "field" in targs else "result"
                        raw_offset = targs["offset"] if "offset" in targs else 0
                        raw_limit = targs["limit"] if "limit" in targs else bot_bus.JOB_DETAIL_DEFAULT_LIMIT
                        res = self.op_job_detail(
                            auth,
                            targs.get("job_id"),
                            field=raw_field,
                            offset=raw_offset,
                            limit=raw_limit,
                            raw_token=raw_token,
                        )
                    elif act == "cancel":
                        res = self.op_job_cancel(
                            auth,
                            str(targs.get("job_id") or ""),
                            str(targs.get("reason") or "cancelled_by_coordinator"),
                            raw_token=raw_token,
                        )
                    else:
                        raise HubError(400, "INVALID_ACTION", f"Unsupported team_job action: {act!r}", rpc_code=-32602)
                elif tname == "team_broadcast":
                    res = self.op_broadcast(auth, targs, raw_token=raw_token)
                elif tname == "host_exec":
                    res = self.host_bridge.host_exec(auth, targs, raw_token=raw_token)
                elif tname == "host_files":
                    res = self.host_bridge.host_files(auth, targs, raw_token=raw_token)
                elif tname == "host_services":
                    res = self.host_bridge.host_services(auth, targs, raw_token=raw_token)
                elif tname == "host_invoke_agent":
                    res = self.host_bridge.host_invoke_agent(auth, targs, raw_token=raw_token)
                elif tname == "pipeline_list":
                    res = self.op_pipeline_list(auth, targs, raw_token=raw_token)
                elif tname == "pipeline_get":
                    res = self.op_pipeline_get(auth, targs, raw_token=raw_token)
                elif tname == "pipeline_claim":
                    res = self.op_pipeline_claim(auth, targs, raw_token=raw_token)
                elif tname == "pipeline_submit_plan":
                    res = self.op_pipeline_submit_plan(auth, targs, raw_token=raw_token)
                elif tname == "pipeline_artifact":
                    res = self.op_pipeline_artifact(auth, targs, raw_token=raw_token)
                elif tname == "worker_inbox":
                    actor_id = str(auth.get("actor_id") or "")
                    req_aid = targs.get("agent_id")
                    if req_aid is not None and str(req_aid).strip() and str(req_aid).strip().lower() != actor_id:
                        raise HubError(
                            403,
                            "CROSS_AGENT_FORBIDDEN",
                            f"CROSS_AGENT_FORBIDDEN: agent {actor_id!r} cannot read inbox of {req_aid!r}",
                            rpc_code=-32003,
                        )
                    res = self.op_pull_inbox(auth, actor_id, raw_token=raw_token)
                    if targs.get("include_events") is False:
                        res = {**res, "events": []}
                elif tname == "worker_claim":
                    res = self.op_pull_claim(auth, targs.get("job_id"), raw_token=raw_token)
                elif tname == "worker_progress":
                    jid_arg = str(targs.get("job_id") or "")
                    prog_body = {k: v for k, v in targs.items() if k != "job_id"}
                    res = self.op_pull_progress(auth, jid_arg, prog_body, raw_token=raw_token)
                elif tname == "worker_result":
                    jid_arg = str(targs.get("job_id") or "")
                    res = self.op_pull_result(auth, jid_arg, targs, raw_token=raw_token)
                else:
                    raise HubError(404, "UNKNOWN_TOOL", f"Unknown tool: {tname}", rpc_code=-32602)
            except HubError as exc:
                safe_msg = federation_registry.redact_secrets(
                    exc.message,
                    extra_secrets=([raw_token] if raw_token else ()),
                )
                err_data = {"code": exc.error_code}
                for _dk, _dv in (exc.data or {}).items():
                    if _dk not in ("ok", "error_code", "message", "code"):
                        err_data[_dk] = _dv
                return exc.http_status, {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": exc.rpc_code,
                        "message": safe_msg,
                        "data": err_data,
                    },
                }

            call_res: Dict[str, Any] = {
                "content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False)}],
                "isError": False,
                "structuredContent": res,
            }
            if _is_mcp_2026_07_28_request(params):
                call_res["resultType"] = "complete"
            return 200, {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": call_res,
            }

        return 404, {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


class _FederationHubHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: FederationHubServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default stderr request logging so tokens/query strings can never leak to stderr.
        return

    def _send_json(
        self,
        status: int,
        payload: Dict[str, Any],
        *,
        extra_headers: Optional[Dict[str, str]] = None,
        close_conn: bool = False,
        extra_secrets: Sequence[str] = (),
        redact_body: bool = True,
        diag_error_code: str = "",
    ) -> None:
        st_int = int(status)
        err_code = str(diag_error_code or "")
        if not err_code and st_int >= 400 and isinstance(payload, dict):
            raw_err = payload.get("error")
            if isinstance(raw_err, str):
                err_code = raw_err[:64]
            elif isinstance(raw_err, dict):
                err_data = raw_err.get("data")
                if isinstance(err_data, dict) and isinstance(err_data.get("code"), str):
                    err_code = err_data["code"][:64]
                elif raw_err.get("code") is not None:
                    err_code = str(raw_err.get("code"))[:64]
        self._last_diag = (st_int, err_code)
        raw_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        if redact_body:
            raw_text = federation_registry.redact_secrets(raw_text, extra_secrets=extra_secrets)
        body = raw_text.encode("utf-8")
        self.send_response(st_int)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(str(k), str(v))
        if close_conn:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()

    @staticmethod
    def _extract_csp_form_action_origin(redirect_uri: str) -> str:
        """Return a sanitized CSP form-action origin for `redirect_uri`, or '' fail-closed."""
        if not isinstance(redirect_uri, str) or not redirect_uri:
            return ""
        if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in redirect_uri):
            return ""
        if any(ch in redirect_uri for ch in (";", "'", '"')):
            return ""
        try:
            parsed = urlsplit(redirect_uri)
            _ = parsed.port
        except ValueError:
            return ""
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return ""
        scheme = (parsed.scheme or "").lower()
        hostname = parsed.hostname or ""
        netloc = parsed.netloc or ""
        if not hostname or not netloc:
            return ""
        if scheme == "https":
            return f"https://{netloc.lower()}"
        if scheme == "http" and is_loopback_host(hostname):
            return f"http://{netloc.lower()}"
        return ""

    def _send_html(
        self,
        status: int,
        html_body: str,
        *,
        form_action_origins: Sequence[str] = (),
        extra_headers: Optional[Dict[str, str]] = None,
        close_conn: bool = False,
    ) -> None:
        st_int = int(status)
        self._last_diag = (st_int, "")
        body = str(html_body or "").encode("utf-8")
        form_sources: List[str] = ["'self'"]
        seen_origins = {"'self'"}
        for raw_origin in form_action_origins:
            clean_origin = self._extract_csp_form_action_origin(raw_origin)
            if clean_origin and clean_origin not in seen_origins:
                seen_origins.add(clean_origin)
                form_sources.append(clean_origin)
        csp_value = f"default-src 'none'; style-src 'unsafe-inline'; form-action {' '.join(form_sources)}"
        self.send_response(st_int)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", csp_value)
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "same-origin")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(str(k), str(v))
        if close_conn:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self.wfile.flush()

    def _send_no_content(
        self,
        status: int = 204,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
        close_conn: bool = False,
    ) -> None:
        st_int = int(status)
        self._last_diag = (st_int, "")
        self.send_response(st_int)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(str(k), str(v))
        if close_conn:
            self.send_header("Connection", "close")
            self.close_connection = True
        self.end_headers()
        self.wfile.flush()

    def _resolve_public_base(self) -> str:
        try:
            return federation_oauth.resolve_public_base_url(
                self.headers,
                env=self.server._eff_env(),
                fallback_host=self.server.bind_host,
                fallback_port=self.server.bound_port,
            )
        except federation_oauth.OAuthError as exc:
            raise HubError(exc.http_status, exc.error.upper(), exc.description) from exc

    def _send_oauth_error(
        self,
        exc: federation_oauth.OAuthError,
        *,
        extra_secrets: Sequence[str] = (),
        close_conn: bool = False,
    ) -> None:
        hdrs = {"Pragma": "no-cache", **exc.headers}
        self._send_json(
            exc.http_status,
            {
                "error": exc.error,
                "error_description": federation_registry.redact_secrets(
                    exc.description,
                    extra_secrets=extra_secrets,
                ),
            },
            extra_headers=hdrs,
            close_conn=close_conn,
            extra_secrets=extra_secrets,
            diag_error_code=exc.error,
        )

    def _parse_oauth_params(self, raw_body: bytes) -> Dict[str, Any]:
        raw_ct = (self.headers.get("Content-Type") or "").strip()
        media_type = raw_ct.split(";", 1)[0].strip().lower()
        if media_type == "application/x-www-form-urlencoded":
            if not raw_body:
                return {}
            try:
                decoded = raw_body.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise federation_oauth.OAuthError(400, "invalid_request", "Invalid UTF-8 form body") from exc
            out: Dict[str, Any] = {}
            for k, v in parse_qsl(decoded, keep_blank_values=True):
                out[k] = v
            return out
        try:
            return self._parse_json_body(raw_body)
        except HubError as exc:
            raise federation_oauth.OAuthError(exc.http_status, "invalid_request", exc.message) from exc

    def _check_query_tokens(self, query_str: str) -> None:
        if not query_str:
            return
        pairs = parse_qsl(query_str, keep_blank_values=True)
        for k, v in pairs:
            k_norm = k.strip().lower().replace("-", "_")
            has_secret_val = False
            if v:
                if federation_registry.TOKEN_PREFIX in v:
                    has_secret_val = True
                else:
                    for _rule, pat in federation_registry._PLAINTEXT_SECRET_VALUE_RES:
                        if pat.search(v):
                            has_secret_val = True
                            break
            if k_norm in _FORBIDDEN_QUERY_CRED_KEYS or has_secret_val:
                self.server.audit.record(
                    "auth_rejected",
                    action=self.command,
                    outcome="denied",
                    http_status=400,
                    reason="QUERY_TOKEN_FORBIDDEN",
                    detail={"query_key": k_norm},
                    extra_secrets=([v] if v else ()),
                )
                raise HubError(
                    400,
                    "QUERY_TOKEN_FORBIDDEN",
                    "Credentials must be passed in Authorization header, never in URL query string",
                )

    def _check_host_and_origin(self, *, allow_same_origin_oauth: bool = False) -> None:
        raw_host = self.headers.get("Host") or ""
        parsed_host = _extract_host_without_port(raw_host)
        if not parsed_host or parsed_host not in self.server.allowed_hosts:
            self.server.audit.record(
                "csrf_host_rejected",
                action=self.command,
                outcome="denied",
                http_status=403,
                reason="INVALID_HOST_HEADER",
                detail={"host": raw_host[:120]},
            )
            raise HubError(403, "INVALID_HOST_HEADER", "Host header rejected (DNS rebinding guard)")

        raw_origin = (self.headers.get("Origin") or "").strip()
        if raw_origin:
            norm_origin = raw_origin.rstrip("/").lower()
            parsed_o = urlsplit(raw_origin)
            o_ok = False
            if norm_origin in self.server.allowed_origins:
                o_ok = True
            elif parsed_o.scheme.lower() in ("http", "https") and is_loopback_host(parsed_o.hostname):
                o_ok = True
            elif allow_same_origin_oauth:
                try:
                    pub_base = self._resolve_public_base().rstrip("/").lower()
                    if norm_origin == pub_base:
                        o_ok = True
                except HubError:
                    pass
            if not o_ok:
                self.server.audit.record(
                    "csrf_origin_rejected",
                    action=self.command,
                    outcome="denied",
                    http_status=403,
                    reason="ORIGIN_FORBIDDEN",
                    detail={"origin": raw_origin[:120]},
                )
                raise HubError(403, "ORIGIN_FORBIDDEN", "Cross-origin request rejected")

    def _has_body_framing(self) -> bool:
        te_vals = [v.strip() for v in (self.headers.get_all("Transfer-Encoding") or []) if v.strip()]
        if te_vals:
            return True
        cl_vals = self.headers.get_all("Content-Length") or []
        if not cl_vals:
            return False
        if len(cl_vals) > 1:
            return True
        try:
            cl = int(cl_vals[0].strip())
        except ValueError:
            return True
        return cl != 0

    def _read_request_body(
        self,
        *,
        max_bytes_override: Optional[int] = None,
        oversize_status: int = 413,
        allowed_media_types: Sequence[str] = ("application/json",),
    ) -> bytes:
        method = self.command.upper()
        if method in ("POST", "PUT", "PATCH"):
            raw_ct = (self.headers.get("Content-Type") or "").strip()
            media_type = raw_ct.split(";", 1)[0].strip().lower()
            if media_type not in allowed_media_types:
                raise HubError(
                    415,
                    "UNSUPPORTED_MEDIA_TYPE",
                    f"Content-Type must be one of: {', '.join(allowed_media_types)}",
                )

        max_bytes = (
            min(self.server.max_body_bytes, int(max_bytes_override))
            if max_bytes_override is not None
            else self.server.max_body_bytes
        )
        oversize_code = "BODY_TOO_LARGE" if oversize_status == 400 else "PAYLOAD_TOO_LARGE"
        te_vals = [v.strip().lower() for v in (self.headers.get_all("Transfer-Encoding") or []) if v.strip()]
        te = ", ".join(te_vals)
        if te_vals and "chunked" not in te:
            raise HubError(
                400,
                "UNSUPPORTED_TRANSFER_ENCODING",
                "Only Transfer-Encoding: chunked is supported",
                headers={"Connection": "close"},
            )
        if "chunked" in te:
            chunks: List[bytes] = []
            total = 0
            while True:
                size_line = self.rfile.readline(128)
                if not size_line or not size_line.endswith(b"\n"):
                    raise HubError(
                        400,
                        "INVALID_CHUNKED_BODY",
                        "Malformed or truncated chunk size line",
                        headers={"Connection": "close"},
                    )
                size_token = size_line.strip().split(b";", 1)[0].strip()
                if not _CHUNK_SIZE_RE.fullmatch(size_token):
                    raise HubError(
                        400,
                        "INVALID_CHUNKED_BODY",
                        "Invalid hex chunk size",
                        headers={"Connection": "close"},
                    )
                chunk_size = int(size_token, 16)
                if chunk_size < 0:
                    raise HubError(
                        400,
                        "INVALID_CHUNKED_BODY",
                        "Negative chunk size rejected",
                        headers={"Connection": "close"},
                    )
                if chunk_size == 0:
                    for _ in range(64):
                        trailer = self.rfile.readline(4096)
                        if not trailer or trailer in (b"\r\n", b"\n"):
                            break
                    break
                if total + chunk_size > max_bytes:
                    raise HubError(
                        oversize_status,
                        oversize_code,
                        f"Request body exceeds maximum size of {max_bytes} bytes",
                        headers={"Connection": "close"},
                    )
                total += chunk_size
                data = self.rfile.read(chunk_size)
                if len(data) != chunk_size:
                    raise HubError(
                        400,
                        "INVALID_CHUNKED_BODY",
                        "Truncated chunk payload",
                        headers={"Connection": "close"},
                    )
                crlf = self.rfile.read(2)
                if crlf != b"\r\n":
                    raise HubError(
                        400,
                        "INVALID_CHUNKED_BODY",
                        "Missing CRLF terminator after chunk payload",
                        headers={"Connection": "close"},
                    )
                chunks.append(data)
            return b"".join(chunks)

        raw_cl = self.headers.get("Content-Length")
        if raw_cl is None:
            return b""
        try:
            cl = int(raw_cl.strip())
        except ValueError as exc:
            raise HubError(400, "INVALID_CONTENT_LENGTH", "Invalid Content-Length header") from exc
        if cl < 0:
            raise HubError(400, "INVALID_CONTENT_LENGTH", "Negative Content-Length header")
        if cl > max_bytes:
            raise HubError(
                oversize_status,
                oversize_code,
                f"Request body exceeds maximum size of {max_bytes} bytes",
                headers={"Connection": "close"},
            )
        if cl == 0:
            return b""
        body = self.rfile.read(cl)
        if len(body) > max_bytes:
            raise HubError(
                oversize_status,
                oversize_code,
                f"Request body exceeds maximum size of {max_bytes} bytes",
                headers={"Connection": "close"},
            )
        return body

    def _unauth_headers(self, path_only: str) -> Optional[Dict[str, str]]:
        if path_only == "/hub/mcp":
            try:
                pub_base = self._resolve_public_base()
                return {"WWW-Authenticate": federation_oauth.build_www_authenticate_header(pub_base)}
            except Exception:
                return None
        return None

    def _verify_bearer_credentials(self, path_only: str) -> Tuple[Dict[str, Any], str]:
        unauth_hdrs = self._unauth_headers(path_only)
        auth_hdr = (self.headers.get("Authorization") or "").strip()
        if not auth_hdr:
            self.server.audit.record(
                "auth_failed",
                action=f"{self.command} {path_only}",
                outcome="denied",
                http_status=401,
                reason="MISSING_AUTHORIZATION",
            )
            raise HubError(401, "UNAUTHORIZED", "Missing Authorization Bearer token", headers=unauth_hdrs)

        parts = auth_hdr.split(None, 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            self.server.audit.record(
                "auth_failed",
                action=f"{self.command} {path_only}",
                outcome="denied",
                http_status=401,
                reason="INVALID_AUTH_SCHEME",
                extra_secrets=[auth_hdr],
            )
            raise HubError(401, "UNAUTHORIZED", "Authorization header must use Bearer scheme", headers=unauth_hdrs)

        raw_token = parts[1].strip()
        is_peek_route = (
            self.command == "GET" and _PEEK_ROUTE_RE.fullmatch(path_only) is not None
        )
        allowed_scopes = (
            (federation_registry.TOKEN_SCOPE_FULL, federation_registry.TOKEN_SCOPE_PEEK)
            if is_peek_route
            else (federation_registry.TOKEN_SCOPE_FULL,)
        )
        # Zero-cache real-time disk verification on EVERY request (including keep-alive)
        verified_agent = federation_registry.verify_agent_token(
            raw_token,
            bus_dir=self.server.bus_dir,
            allowed_scopes=allowed_scopes,
        )
        if verified_agent is None:
            self.server.audit.record(
                "auth_failed",
                action=f"{self.command} {path_only}",
                outcome="denied",
                http_status=401,
                reason="INVALID_OR_REVOKED_TOKEN",
                extra_secrets=[raw_token],
            )
            raise HubError(401, "UNAUTHORIZED", "Invalid, expired, or revoked federation token", headers=unauth_hdrs)

        aid = str(verified_agent["agent_id"])
        auth = federation_registry.resolve_actor_authority(
            aid,
            bus_dir=self.server.bus_dir,
            auth_token=raw_token,
            allowed_scopes=allowed_scopes,
            env={},
        )
        if not auth.get("authorized") or not auth.get("token_verified"):
            self.server.audit.record(
                "auth_failed",
                actor_id=aid,
                action=f"{self.command} {path_only}",
                outcome="denied",
                http_status=401,
                reason=str(auth.get("reason") or "UNAUTHORIZED"),
                extra_secrets=[raw_token],
            )
            raise HubError(401, "UNAUTHORIZED", "Agent is disabled, revoked, or unauthorized", headers=unauth_hdrs)
        return auth, raw_token

    def _authenticate(
        self,
        path_only: str,
        raw_body: bytes,
        *,
        pre_auth: Optional[Tuple[Dict[str, Any], str]] = None,
    ) -> Tuple[Dict[str, Any], str]:
        if pre_auth is not None:
            auth, raw_token = pre_auth
        else:
            auth, raw_token = self._verify_bearer_credentials(path_only)
        aid = str(auth["actor_id"])

        # Per-agent sliding-window rate limit BEFORE recording into shared Nonce cache
        # so a flooding agent cannot evict legitimate agents' replay nonces.
        allowed, retry_after = self.server.rate_limiter.allow(aid)
        if not allowed:
            self.server.audit.record(
                "rate_limited",
                actor_id=aid,
                action=f"{self.command} {path_only}",
                outcome="denied",
                http_status=429,
                reason="RATE_LIMIT_EXCEEDED",
                detail={"retry_after": retry_after},
                extra_secrets=[raw_token],
            )
            raise HubError(
                429,
                "RATE_LIMIT_EXCEEDED",
                "Rate limit exceeded",
                headers={"Retry-After": str(retry_after)},
            )

        # Anti-replay header verification
        ts_hdr = self.headers.get("X-Agy-Timestamp")
        nonce_hdr = self.headers.get("X-Agy-Nonce")
        sig_hdr = self.headers.get("X-Agy-Signature")
        any_replay = any(h is not None for h in (ts_hdr, nonce_hdr, sig_hdr))
        if self.server.require_replay_headers or any_replay:
            if not ts_hdr or not nonce_hdr or not sig_hdr:
                self.server.audit.record(
                    "replay_rejected",
                    actor_id=aid,
                    action=f"{self.command} {path_only}",
                    outcome="denied",
                    http_status=401,
                    reason="REPLAY_HEADERS_INCOMPLETE",
                    extra_secrets=[raw_token],
                )
                raise HubError(401, "REPLAY_HEADERS_INCOMPLETE", "All X-Agy-Timestamp/Nonce/Signature headers are required")
            ts_str = ts_hdr.strip()
            nonce_str = nonce_hdr.strip()
            sig_str = sig_hdr.strip()
            try:
                ts_val = float(ts_str)
                if not math.isfinite(ts_val):
                    raise ValueError("non-finite timestamp")
            except ValueError as exc:
                self.server.audit.record(
                    "replay_rejected",
                    actor_id=aid,
                    action=f"{self.command} {path_only}",
                    outcome="denied",
                    http_status=401,
                    reason="REPLAY_TIMESTAMP_INVALID",
                    extra_secrets=[raw_token],
                )
                raise HubError(401, "REPLAY_TIMESTAMP_INVALID", "Invalid X-Agy-Timestamp header") from exc
            if abs(time.time() - ts_val) > self.server.replay_window_sec:
                self.server.audit.record(
                    "replay_rejected",
                    actor_id=aid,
                    action=f"{self.command} {path_only}",
                    outcome="denied",
                    http_status=401,
                    reason="REPLAY_TIMESTAMP_EXPIRED",
                    extra_secrets=[raw_token],
                )
                raise HubError(401, "REPLAY_TIMESTAMP_EXPIRED", "Request timestamp outside allowed replay window")
            if not (1 <= len(nonce_str) <= 128) or any(ch.isspace() or ord(ch) < 32 for ch in nonce_str):
                self.server.audit.record(
                    "replay_rejected",
                    actor_id=aid,
                    action=f"{self.command} {path_only}",
                    outcome="denied",
                    http_status=401,
                    reason="REPLAY_NONCE_INVALID",
                    extra_secrets=[raw_token],
                )
                raise HubError(401, "REPLAY_NONCE_INVALID", "Invalid X-Agy-Nonce header")

            expected_sig = compute_replay_signature(
                raw_token,
                ts_str,
                nonce_str,
                self.command,
                path_only,
                raw_body,
            )
            if not hmac.compare_digest(sig_str.lower(), expected_sig.lower()):
                self.server.audit.record(
                    "replay_rejected",
                    actor_id=aid,
                    action=f"{self.command} {path_only}",
                    outcome="denied",
                    http_status=401,
                    reason="REPLAY_SIGNATURE_INVALID",
                    extra_secrets=[raw_token],
                )
                raise HubError(401, "REPLAY_SIGNATURE_INVALID", "Invalid X-Agy-Signature")
            if not self.server.nonce_cache.check_and_record(aid, nonce_str):
                self.server.audit.record(
                    "replay_rejected",
                    actor_id=aid,
                    action=f"{self.command} {path_only}",
                    outcome="denied",
                    http_status=401,
                    reason="REPLAY_NONCE_REUSED",
                    extra_secrets=[raw_token],
                )
                raise HubError(401, "REPLAY_NONCE_REUSED", "Duplicate X-Agy-Nonce replay detected")

        return auth, raw_token

    @staticmethod
    def _reject_nonfinite_json_constant(token: str) -> Any:
        raise ValueError(f"Non-finite JSON constant rejected: {token!r}")

    def _parse_json_body(self, raw_body: bytes, *, strict_json: bool = False) -> Dict[str, Any]:
        if not raw_body:
            return {}
        try:
            if strict_json:
                parsed = json.loads(
                    raw_body.decode("utf-8"),
                    parse_constant=self._reject_nonfinite_json_constant,
                )
            else:
                parsed = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            raise HubError(400, "INVALID_JSON", f"Invalid JSON body: {exc}") from exc
        if not isinstance(parsed, dict):
            raise HubError(400, "INVALID_JSON", "JSON request body must be an object")
        return parsed

    def _revalidate_pipeline_stream_auth(
        self,
        raw_token: str,
        *,
        topic_id: str,
        action: str,
        check_topic_visibility: bool = True,
    ) -> Dict[str, Any]:
        """Real-time token, revocation, capability, and topic-visibility check during streaming."""
        verified_agent = federation_registry.verify_agent_token(
            raw_token,
            bus_dir=self.server.bus_dir,
            allowed_scopes=(federation_registry.TOKEN_SCOPE_FULL,),
        )
        if verified_agent is None:
            self.server.audit.record(
                "pipeline_asset",
                action=action,
                outcome="denied",
                http_status=401,
                reason="INVALID_OR_REVOKED_TOKEN",
                extra_secrets=([raw_token] if raw_token else ()),
            )
            raise content_pipeline.PipelineError(401, "UNAUTHORIZED", "Invalid, expired, or revoked federation token")

        aid = str(verified_agent["agent_id"])
        auth = federation_registry.resolve_actor_authority(
            aid,
            bus_dir=self.server.bus_dir,
            auth_token=raw_token,
            allowed_scopes=(federation_registry.TOKEN_SCOPE_FULL,),
            env={},
        )
        if not auth.get("authorized") or not auth.get("token_verified"):
            self.server.audit.record(
                "pipeline_asset",
                actor_id=aid,
                action=action,
                outcome="denied",
                http_status=401,
                reason=str(auth.get("reason") or "UNAUTHORIZED"),
                extra_secrets=([raw_token] if raw_token else ()),
            )
            raise content_pipeline.PipelineError(401, "UNAUTHORIZED", "Agent is disabled, revoked, or unauthorized")

        ok, reason = content_pipeline.check_pipeline_member_eligibility(auth)
        if not ok:
            self.server.audit.record(
                "pipeline_asset",
                actor_id=aid,
                action=action,
                outcome="denied",
                http_status=403,
                reason="PIPELINE_FORBIDDEN",
                extra_secrets=([raw_token] if raw_token else ()),
            )
            raise content_pipeline.PipelineError(403, "PIPELINE_FORBIDDEN", reason)

        if check_topic_visibility:
            try:
                self.server.pipeline._load_topic_unlocked(topic_id, auth=auth)
            except content_pipeline.PipelineError as exc:
                self.server.audit.record(
                    "pipeline_asset",
                    actor_id=aid,
                    action=action,
                    outcome="denied" if exc.http_status in (401, 403) else "error",
                    http_status=exc.http_status,
                    reason=exc.error_code,
                    extra_secrets=([raw_token] if raw_token else ()),
                )
                raise
        return auth

    def _handle_pipeline_asset(self, split: Any) -> str:
        """Handle streaming `PUT` / `GET` for `/api/v1/pipeline/assets/{topic_id}/{rel_path}`."""
        raw_token = ""
        is_put = self.command == "PUT"
        err_hdrs = {"Connection": "close"} if is_put else None
        if self.command not in ("GET", "PUT"):
            raise HubError(405, "METHOD_NOT_ALLOWED", "Only GET and PUT are allowed", headers={"Allow": "GET, PUT", "Connection": "close"})

        raw_rest = split.path[len(PIPELINE_ASSETS_PREFIX) :]
        if not raw_rest or _ENCODED_TRAVERSAL_RE.search(raw_rest) or "\\" in raw_rest or "\x00" in raw_rest or "/" not in raw_rest:
            raise HubError(400, "INVALID_PATH", "Invalid or unsafe pipeline asset path", headers=err_hdrs)
        topic_seg, rel_seg = raw_rest.split("/", 1)
        topic_id = unquote(topic_seg)
        rel_path = unquote(rel_seg)

        auth, raw_token = self._authenticate(split.path, b"")
        ok, reason = content_pipeline.check_pipeline_member_eligibility(auth)
        if not ok:
            self.server.audit.record(
                "pipeline_asset",
                actor_id=str(auth.get("actor_id") or ""),
                action=f"{self.command} {split.path}",
                outcome="denied",
                http_status=403,
                reason="PIPELINE_FORBIDDEN",
                extra_secrets=([raw_token] if raw_token else ()),
            )
            raise HubError(403, "PIPELINE_FORBIDDEN", reason, headers=err_hdrs)

        actor = str(auth.get("actor_id") or "")
        extra_sec = [raw_token] if raw_token else []

        if is_put:
            te_headers = self.headers.get_all("Transfer-Encoding") or []
            cl_headers = self.headers.get_all("Content-Length") or []
            if te_headers and cl_headers:
                raise HubError(
                    400,
                    "CONFLICTING_FRAMING",
                    "Conflicting Transfer-Encoding and Content-Length headers rejected",
                    headers={"Connection": "close"},
                )
            if te_headers:
                raise HubError(
                    400,
                    "UNSUPPORTED_TRANSFER_ENCODING",
                    "Transfer-Encoding is not supported for streaming upload; provide Content-Length",
                    headers={"Connection": "close"},
                )
            if not cl_headers:
                raise HubError(
                    411,
                    "LENGTH_REQUIRED",
                    "Content-Length header is required",
                    headers={"Connection": "close"},
                )
            if len(cl_headers) > 1:
                raise HubError(
                    400,
                    "DUPLICATE_CONTENT_LENGTH",
                    "Multiple Content-Length headers rejected",
                    headers={"Connection": "close"},
                )
            raw_cl = cl_headers[0].strip()
            if not _DECIMAL_CL_RE.fullmatch(raw_cl):
                raise HubError(
                    400,
                    "INVALID_CONTENT_LENGTH",
                    "Malformed Content-Length header",
                    headers={"Connection": "close"},
                )
            content_length = int(raw_cl)
            if content_length > self.server.pipeline.max_stream_asset_bytes:
                raise HubError(
                    413,
                    "PAYLOAD_TOO_LARGE",
                    f"Content-Length exceeds maximum ({self.server.pipeline.max_stream_asset_bytes} bytes)",
                    headers={"Connection": "close"},
                )

            try:
                prep = self.server.pipeline.prepare_stream_upload(
                    topic_id,
                    rel_path,
                    auth=auth,
                    content_length=content_length,
                )
            except content_pipeline.PipelineError as exc:
                self.server.audit.record(
                    "pipeline_asset",
                    actor_id=actor,
                    action="PUT",
                    outcome="denied" if exc.http_status in (401, 403) else "error",
                    http_status=exc.http_status,
                    reason=exc.error_code,
                    extra_secrets=extra_sec,
                )
                raise HubError(
                    exc.http_status,
                    exc.error_code,
                    self.server._scrub_pipeline_error(exc.message),
                    headers={"Connection": "close"},
                ) from exc

            parent_fd = int(prep["parent_fd"])
            tmp_fd = int(prep["tmp_fd"])
            tmp_name = str(prep["tmp_name"])
            old_timeout = None
            try:
                try:
                    old_timeout = self.connection.gettimeout()
                    self.connection.settimeout(self.server.stream_idle_timeout_sec)
                except OSError:
                    old_timeout = None

                hasher = hashlib.sha256()
                total = 0
                remaining = content_length
                while remaining > 0:
                    to_read = min(DEFAULT_STREAM_CHUNK_BYTES, remaining)
                    try:
                        chunk = self.rfile.read(to_read)
                    except (socket.timeout, TimeoutError) as exc:
                        raise HubError(
                            408,
                            "UPLOAD_TIMEOUT",
                            "Streaming upload timed out",
                            headers={"Connection": "close"},
                        ) from exc
                    except OSError as exc:
                        raise HubError(
                            400,
                            "INCOMPLETE_UPLOAD",
                            "Connection interrupted during streaming upload",
                            headers={"Connection": "close"},
                        ) from exc
                    if not chunk:
                        raise HubError(
                            400,
                            "INCOMPLETE_UPLOAD",
                            "Client disconnected before Content-Length completed",
                            headers={"Connection": "close"},
                        )
                    total += len(chunk)
                    if total > self.server.pipeline.max_stream_asset_bytes:
                        raise HubError(
                            413,
                            "PAYLOAD_TOO_LARGE",
                            f"Streamed upload exceeds maximum ({self.server.pipeline.max_stream_asset_bytes} bytes)",
                            headers={"Connection": "close"},
                        )
                    self._revalidate_pipeline_stream_auth(
                        raw_token,
                        topic_id=prep["topic_id"],
                        action="PUT",
                        check_topic_visibility=True,
                    )
                    view = memoryview(chunk)
                    written = 0
                    while written < len(chunk):
                        n = os.write(tmp_fd, view[written:])
                        if n <= 0:
                            raise HubError(500, "WRITE_ERROR", "Short write during upload", headers={"Connection": "close"})
                        written += n
                    hasher.update(chunk)
                    remaining -= len(chunk)

                os.fsync(tmp_fd)
                os.close(tmp_fd)
                tmp_fd = -1

                commit_res = self.server.pipeline.commit_stream_upload(
                    topic_id=prep["topic_id"],
                    rel_path=prep["rel_path"],
                    parts=prep["parts"],
                    leaf=prep["leaf"],
                    parent_fd=parent_fd,
                    tmp_name=tmp_name,
                    size=total,
                    sha256_hex=hasher.hexdigest(),
                    actor_id=actor,
                    auth=auth,
                    auth_revalidator=lambda: self._revalidate_pipeline_stream_auth(
                        raw_token,
                        topic_id=prep["topic_id"],
                        action="PUT",
                        check_topic_visibility=False,
                    ),
                    commit_guard=lambda: federation_registry.registry_commit_guard(self.server.bus_dir),
                )
                os.close(parent_fd)
                parent_fd = -1
            except HubError:
                self.server.pipeline.abort_stream_upload(parent_fd, tmp_name, tmp_fd)
                raise
            except content_pipeline.PipelineError as exc:
                self.server.pipeline.abort_stream_upload(parent_fd, tmp_name, tmp_fd)
                raise HubError(
                    exc.http_status,
                    exc.error_code,
                    self.server._scrub_pipeline_error(exc.message),
                    headers={"Connection": "close"},
                ) from exc
            except Exception as exc:
                self.server.pipeline.abort_stream_upload(parent_fd, tmp_name, tmp_fd)
                raise HubError(
                    500,
                    "UPLOAD_FAILED",
                    self.server._scrub_pipeline_error(str(exc)),
                    headers={"Connection": "close"},
                ) from exc
            finally:
                if old_timeout is not None:
                    try:
                        self.connection.settimeout(old_timeout)
                    except OSError:
                        pass

            sync_state = self.server._schedule_gdrive_sync(commit_res["topic_id"], reason="asset_upload")
            commit_res["sync"] = sync_state
            self.server.audit.record(
                "pipeline_asset",
                actor_id=actor,
                action="PUT",
                outcome="allowed",
                http_status=200,
                detail={"topic_id": commit_res["topic_id"], "rel_path": commit_res["rel_path"], "size": commit_res["size"]},
                extra_secrets=extra_sec,
            )
            self._send_json(200, commit_res, extra_secrets=extra_sec)
            return raw_token

        # GET download
        try:
            dl = self.server.pipeline.open_stream_download(topic_id, rel_path, auth=auth)
        except content_pipeline.PipelineError as exc:
            self.server.audit.record(
                "pipeline_asset",
                actor_id=actor,
                action="GET",
                outcome="denied" if exc.http_status in (401, 403) else "error",
                http_status=exc.http_status,
                reason=exc.error_code,
                extra_secrets=extra_sec,
            )
            self.server._raise_hub_from_pipeline(exc)

        fd = int(dl["fd"])
        size = int(dl["size"])
        aborted = False
        try:
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; sandbox")
            self.send_header("Content-Disposition", f'attachment; filename="{dl["filename"]}"')
            self.end_headers()
            remaining = size
            while remaining > 0:
                try:
                    self._revalidate_pipeline_stream_auth(
                        raw_token,
                        topic_id=topic_id,
                        action="GET",
                        check_topic_visibility=True,
                    )
                except content_pipeline.PipelineError:
                    self.close_connection = True
                    aborted = True
                    break
                chunk = os.read(fd, min(DEFAULT_STREAM_CHUNK_BYTES, remaining))
                if not chunk:
                    self.close_connection = True
                    aborted = True
                    break
                try:
                    self.wfile.write(chunk)
                except OSError:
                    self.close_connection = True
                    aborted = True
                    break
                remaining -= len(chunk)
            if not aborted:
                self.wfile.flush()
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        return raw_token

    def _handle_oauth_public_route(
        self,
        split: Any,
        path_only: str,
        raw_body: bytes,
        *,
        close_conn: bool = False,
    ) -> bool:
        if self.command in ("GET", "HEAD") and path_only in (
            "/.well-known/oauth-protected-resource",
            "/.well-known/oauth-protected-resource/hub/mcp",
        ):
            pub_base = self._resolve_public_base()
            self._send_json(
                200,
                federation_oauth.build_protected_resource_metadata(pub_base),
                close_conn=close_conn,
            )
            return True

        if self.command in ("GET", "HEAD") and path_only in (
            "/.well-known/oauth-authorization-server",
            "/.well-known/oauth-authorization-server/hub/mcp",
            "/.well-known/openid-configuration",
        ):
            pub_base = self._resolve_public_base()
            self._send_json(
                200,
                federation_oauth.build_authorization_server_metadata(pub_base),
                close_conn=close_conn,
            )
            return True

        if self.command == "POST" and path_only == "/oauth/register":
            try:
                body = self._parse_json_body(raw_body)
                reg = self.server.oauth.register_client(body)
                sec_list = [str(reg.get("client_secret") or "")] if reg.get("client_secret") else []
                self.server.audit.record(
                    "oauth_register",
                    action="POST /oauth/register",
                    outcome="allowed",
                    http_status=201,
                    detail={"client_id": reg.get("client_id"), "redirect_uris": reg.get("redirect_uris")},
                    extra_secrets=sec_list,
                )
                self._send_json(201, reg, close_conn=close_conn, redact_body=False)
            except federation_oauth.OAuthError as exc:
                self.server.audit.record(
                    "oauth_register",
                    action="POST /oauth/register",
                    outcome="denied",
                    http_status=exc.http_status,
                    reason=exc.error,
                )
                self._send_oauth_error(exc, close_conn=close_conn)
            return True

        if path_only == "/oauth/authorize":
            extra_sec: List[str] = []
            try:
                if self.command in ("GET", "HEAD"):
                    q_params = dict(parse_qsl(split.query, keep_blank_values=True))
                    validated = self.server.oauth.validate_authorize_params(q_params)
                    html_doc = self.server.oauth.render_authorize_html(validated)
                    redirect_origin = self._extract_csp_form_action_origin(
                        validated.get("redirect_uri", "")
                    )
                    self._send_html(
                        200,
                        html_doc,
                        form_action_origins=((redirect_origin,) if redirect_origin else ()),
                        close_conn=close_conn,
                    )
                    return True
                if self.command == "POST":
                    params = self._parse_oauth_params(raw_body)
                    for skey in ("pairing_code", "code"):
                        if params.get(skey):
                            extra_sec.append(str(params[skey]))
                    approved = self.server.oauth.approve_authorization(params)
                    if approved.get("code"):
                        extra_sec.append(str(approved["code"]))
                    self.server.audit.record(
                        "oauth_authorize",
                        actor_id=str(approved.get("agent_id") or ""),
                        action="POST /oauth/authorize",
                        outcome="allowed",
                        http_status=302,
                        detail={"client_id": approved.get("client_id")},
                        extra_secrets=extra_sec,
                    )
                    self._last_diag = (302, "")
                    self.send_response(302)
                    self.send_header("Location", str(approved["redirect_to"]))
                    self.send_header("Content-Length", "0")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Referrer-Policy", "no-referrer")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    if close_conn:
                        self.send_header("Connection", "close")
                        self.close_connection = True
                    self.end_headers()
                    self.wfile.flush()
                    return True
            except federation_oauth.OAuthError as exc:
                self.server.audit.record(
                    "oauth_authorize",
                    action=f"{self.command} /oauth/authorize",
                    outcome="denied",
                    http_status=exc.http_status,
                    reason=exc.error,
                    extra_secrets=extra_sec,
                )
                self._send_oauth_error(exc, extra_secrets=extra_sec, close_conn=close_conn)
                return True

        if self.command == "POST" and path_only == "/oauth/token":
            extra_sec = []
            auth_hdr = self.headers.get("Authorization")
            if auth_hdr:
                extra_sec.append(auth_hdr)
                try:
                    parsed_basic = federation_oauth.parse_basic_client_auth(auth_hdr)
                    if parsed_basic and parsed_basic[1]:
                        extra_sec.append(parsed_basic[1])
                except federation_oauth.OAuthError:
                    pass
            try:
                params = self._parse_oauth_params(raw_body)
                for skey in ("code", "code_verifier", "refresh_token", "client_secret"):
                    if params.get(skey):
                        extra_sec.append(str(params[skey]))
                tok_resp = self.server.oauth.exchange_token(
                    params,
                    authorization_header=auth_hdr,
                )
                audit_sec = list(extra_sec)
                for skey in ("access_token", "refresh_token"):
                    if tok_resp.get(skey):
                        audit_sec.append(str(tok_resp[skey]))
                self.server.audit.record(
                    "oauth_token",
                    action="POST /oauth/token",
                    outcome="allowed",
                    http_status=200,
                    detail={"grant_type": str(params.get("grant_type") or "")},
                    extra_secrets=audit_sec,
                )
                self._send_json(
                    200,
                    tok_resp,
                    extra_headers={"Pragma": "no-cache"},
                    close_conn=close_conn,
                    redact_body=False,
                )
            except federation_oauth.OAuthError as exc:
                self.server.audit.record(
                    "oauth_token",
                    action="POST /oauth/token",
                    outcome="denied",
                    http_status=exc.http_status,
                    reason=exc.error,
                    extra_secrets=extra_sec,
                )
                self._send_oauth_error(exc, extra_secrets=extra_sec, close_conn=close_conn)
            return True

        return False

    @staticmethod
    def _options_allow_header(path_only: str) -> str:
        if path_only == "/hub/mcp":
            return "POST, OPTIONS"
        if path_only == "/hub/v1/health" or path_only.startswith("/.well-known/"):
            return "GET, HEAD, OPTIONS"
        if path_only in ("/oauth/register", "/oauth/token"):
            return "POST, OPTIONS"
        if path_only == "/oauth/authorize":
            return "GET, HEAD, POST, OPTIONS"
        return "GET, POST, OPTIONS"

    def _emit_diag_log(self, path_only: str) -> None:
        if not (
            path_only == "/hub/mcp"
            or path_only.startswith("/.well-known/")
            or path_only.startswith("/oauth/")
        ):
            return
        try:
            status, error_code = getattr(self, "_last_diag", (0, ""))
            raw_ct = (self.headers.get("Content-Type") or "").strip()
            ct_media = raw_ct.split(";", 1)[0].strip().lower()[:64]
            has_te = bool((self.headers.get("Transfer-Encoding") or "").strip())
            raw_auth = (self.headers.get("Authorization") or "").strip()
            if not raw_auth:
                auth_scheme = "none"
            else:
                scheme_tok = raw_auth.split(None, 1)[0].lower()
                if scheme_tok == "bearer":
                    auth_scheme = "Bearer"
                elif scheme_tok == "basic":
                    auth_scheme = "Basic"
                else:
                    auth_scheme = "other"
            has_origin = bool((self.headers.get("Origin") or "").strip())
            safe_path = federation_registry.redact_secrets(
                str(path_only or "/").replace("\r", "").replace("\n", "")[:160]
            )
            safe_method = "".join(ch for ch in str(self.command or "").upper() if ch.isalnum())[:16] or "UNKNOWN"
            safe_err = "".join(
                ch for ch in str(error_code or "") if ch.isalnum() or ch in ("_", "-")
            )[:64]
            rec = {
                "event": "hub_http_diag",
                "method": safe_method,
                "path_only": safe_path,
                "status": int(status),
                "error_code": safe_err,
                "ct_media": "".join(ch for ch in ct_media if ch.isalnum() or ch in ("/", "+", "-", "."))[:64],
                "has_te": has_te,
                "auth_scheme": auth_scheme,
                "has_origin": has_origin,
            }
            sys.stderr.write(json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n")
            sys.stderr.flush()
        except Exception:
            pass

    def _dispatch_request(self) -> None:
        raw_token = ""
        path_only = "/"
        body_drained = False
        self._last_diag = (0, "")
        try:
            split = urlsplit(self.path)
            path_only = split.path or "/"
            body_drained = not self._has_body_framing()
            self._check_query_tokens(split.query)
            self._check_host_and_origin(allow_same_origin_oauth=(path_only == "/oauth/authorize"))
            if path_only.startswith(PIPELINE_ASSETS_PREFIX):
                raw_token = self._handle_pipeline_asset(split)
                body_drained = True
                return

            if self.command == "OPTIONS":
                self._read_request_body()
                body_drained = True
                self._send_no_content(
                    204,
                    extra_headers={"Allow": self._options_allow_header(path_only)},
                    close_conn=(not body_drained),
                )
                return

            pre_auth: Optional[Tuple[Dict[str, Any], str]] = None
            if path_only == "/hub/mcp":
                pre_auth = self._verify_bearer_credentials(path_only)
                raw_token = pre_auth[1]

            is_progress_req = (
                self.command == "POST"
                and path_only.startswith("/hub/v1/jobs/")
                and path_only.endswith("/progress")
            )
            is_oauth_form_req = self.command == "POST" and path_only in ("/oauth/authorize", "/oauth/token")
            if is_progress_req:
                raw_body = self._read_request_body(
                    max_bytes_override=PROGRESS_BODY_MAX_BYTES,
                    oversize_status=400,
                )
            elif is_oauth_form_req:
                raw_body = self._read_request_body(
                    allowed_media_types=("application/json", "application/x-www-form-urlencoded"),
                )
            else:
                raw_body = self._read_request_body()
            body_drained = True

            if self.command in ("GET", "HEAD") and path_only == "/hub/v1/health":
                self._send_json(200, {"ok": True, "service": "agy-federation-hub"})
                return

            if self._handle_oauth_public_route(split, path_only, raw_body, close_conn=(not body_drained)):
                return

            auth, raw_token = self._authenticate(path_only, raw_body, pre_auth=pre_auth)

            if path_only == "/hub/mcp":
                if self.command == "POST":
                    body = self._parse_json_body(raw_body)
                    mcp_session_id = str(self.headers.get("Mcp-Session-Id") or "")
                    code, resp = self.server.op_mcp(
                        auth,
                        body,
                        raw_token=raw_token,
                        session_id=mcp_session_id,
                    )
                    self._send_json(code, resp, extra_secrets=([raw_token] if raw_token else ()))
                    return
                raise HubError(
                    405,
                    "METHOD_NOT_ALLOWED",
                    f"{self.command} is not supported on /hub/mcp; use POST",
                    headers={"Allow": "POST"},
                )

            if self.command == "GET":
                if path_only == "/hub/v1/me":
                    self._send_json(200, self.server.op_me(auth), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/teams":
                    self._send_json(200, self.server.op_teams(auth), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/roster":
                    qdict = dict(parse_qsl(split.query))
                    inc_off = str(qdict.get("include_offline", "true")).lower() not in ("0", "false", "no")
                    self._send_json(200, self.server.op_roster(auth, include_offline=inc_off), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/jobs":
                    qdict = dict(parse_qsl(split.query))
                    lim = int(qdict.get("limit") or 20) if str(qdict.get("limit") or "").isdigit() else 20
                    self._send_json(200, self.server.op_jobs_list(auth, limit=lim), extra_secrets=[raw_token])
                    return
                m_job_detail = re.fullmatch(r"/hub/v1/jobs/([^/]+)/detail", path_only)
                if m_job_detail:
                    raw_jid = m_job_detail.group(1)
                    if "%" in raw_jid or ".." in raw_jid:
                        raise HubError(400, "INVALID_JOB_ID", "Invalid job_id path segment", rpc_code=-32602)
                    qdict = dict(parse_qsl(split.query, keep_blank_values=True))
                    q_field = qdict["field"] if "field" in qdict else "result"
                    if "offset" in qdict:
                        raw_off_s = qdict["offset"]
                        q_offset: Any = int(raw_off_s) if re.fullmatch(r"-?[0-9]{1,12}", raw_off_s) else raw_off_s
                    else:
                        q_offset = 0
                    if "limit" in qdict:
                        raw_lim_s = qdict["limit"]
                        q_limit: Any = int(raw_lim_s) if re.fullmatch(r"-?[0-9]{1,12}", raw_lim_s) else raw_lim_s
                    else:
                        q_limit = bot_bus.JOB_DETAIL_DEFAULT_LIMIT
                    self._send_json(
                        200,
                        self.server.op_job_detail(
                            auth,
                            raw_jid,
                            field=q_field,
                            offset=q_offset,
                            limit=q_limit,
                            raw_token=raw_token,
                        ),
                        extra_secrets=[raw_token],
                    )
                    return
                m_job = re.fullmatch(r"/hub/v1/jobs/([^/]+)", path_only)
                if m_job:
                    raw_jid = m_job.group(1)
                    if "%" in raw_jid or ".." in raw_jid:
                        raise HubError(400, "INVALID_JOB_ID", "Invalid job_id path segment", rpc_code=-32602)
                    self._send_json(200, self.server.op_job_status(auth, raw_jid, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                if path_only.startswith("/hub/v1/jobs/"):
                    raise HubError(400, "INVALID_JOB_ID", "Invalid job_id path", rpc_code=-32602)
                m_inbox = re.fullmatch(r"/hub/v1/agents/([^/]+)/inbox", path_only)
                if m_inbox:
                    aid = unquote(m_inbox.group(1))
                    self._send_json(200, self.server.op_pull_inbox(auth, aid, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                m_peek = _PEEK_ROUTE_RE.fullmatch(path_only)
                if m_peek:
                    raw_aid_seg = m_peek.group(1)
                    self._send_json(200, self.server.op_pull_peek(auth, raw_aid_seg, raw_token=raw_token), extra_secrets=[raw_token])
                    return

            if self.command == "POST":
                body = self._parse_json_body(raw_body, strict_json=is_progress_req)
                if path_only == "/hub/v1/dispatch":
                    self._send_json(200, self.server.op_dispatch(auth, body, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/jobs/claim":
                    jid = body.get("job_id")
                    self._send_json(200, self.server.op_pull_claim(auth, jid, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                m_prog = _PROGRESS_ROUTE_RE.fullmatch(path_only)
                if m_prog:
                    raw_jid_seg = m_prog.group(1)
                    self._send_json(
                        200,
                        self.server.op_pull_progress(auth, raw_jid_seg, body, raw_token=raw_token),
                        extra_secrets=[raw_token],
                    )
                    return
                if is_progress_req:
                    raise HubError(400, "INVALID_JOB_ID", "Invalid pull job_id path", rpc_code=-32602)
                m_cancel = re.fullmatch(r"/hub/v1/jobs/([^/]+)/cancel", path_only)
                if m_cancel:
                    jid = unquote(m_cancel.group(1))
                    self._send_json(
                        200,
                        self.server.op_job_cancel(auth, jid, str(body.get("reason") or "cancelled_by_coordinator"), raw_token=raw_token),
                        extra_secrets=[raw_token],
                    )
                    return
                m_claim = re.fullmatch(r"/hub/v1/jobs/([^/]+)/claim", path_only)
                if m_claim:
                    jid = unquote(m_claim.group(1))
                    self._send_json(200, self.server.op_pull_claim(auth, jid, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                m_res = re.fullmatch(r"/hub/v1/jobs/([^/]+)/result", path_only)
                if m_res:
                    jid = unquote(m_res.group(1))
                    self._send_json(200, self.server.op_pull_result(auth, jid, body, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                m_events_ack = _EVENTS_ACK_ROUTE_RE.fullmatch(path_only)
                if m_events_ack:
                    raw_aid_seg = m_events_ack.group(1)
                    self._send_json(
                        200,
                        self.server.op_ack_leader_events(auth, raw_aid_seg, body, raw_token=raw_token),
                        extra_secrets=[raw_token],
                    )
                    return
                if path_only == "/hub/v1/host/exec":
                    self._send_json(200, self.server.host_bridge.host_exec(auth, body, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/host/files":
                    self._send_json(200, self.server.host_bridge.host_files(auth, body, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/host/services":
                    self._send_json(200, self.server.host_bridge.host_services(auth, body, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                if path_only == "/hub/v1/host/invoke_agent":
                    self._send_json(200, self.server.host_bridge.host_invoke_agent(auth, body, raw_token=raw_token), extra_secrets=[raw_token])
                    return
                m_pipe_retry = PIPELINE_RETRY_ROUTE_RE.fullmatch(path_only)
                if m_pipe_retry:
                    tid_seg = unquote(m_pipe_retry.group(1))
                    self._send_json(
                        200,
                        self.server.op_pipeline_retry(auth, tid_seg, body, raw_token=raw_token),
                        extra_secrets=[raw_token],
                    )
                    return

            raise HubError(404, "NOT_FOUND", f"Endpoint not found: {self.command} {path_only}")
        except HubError as exc:
            close_conn = (
                (not body_drained)
                or exc.http_status == 413
                or exc.headers.get("Connection", "").lower() == "close"
                or (self.command == "PUT" and path_only.startswith(PIPELINE_ASSETS_PREFIX))
            )
            extra_h = {k: v for k, v in exc.headers.items() if k.lower() != "connection"}
            safe_msg = federation_registry.redact_secrets(
                self.server._scrub_pipeline_error(exc.message),
                extra_secrets=([raw_token] if raw_token else ()),
            )
            err_body: Dict[str, Any] = {"ok": False, "error": exc.error_code, "message": safe_msg}
            for _dk, _dv in (exc.data or {}).items():
                if _dk not in ("ok", "error", "message"):
                    err_body[_dk] = _dv
            self._send_json(
                exc.http_status,
                err_body,
                extra_headers=extra_h,
                close_conn=close_conn,
                extra_secrets=([raw_token] if raw_token else ()),
                diag_error_code=exc.error_code,
            )
        except Exception as exc:
            safe_err = federation_registry.redact_secrets(
                self.server._scrub_pipeline_error(str(exc)),
                extra_secrets=([raw_token] if raw_token else ()),
            )
            self._send_json(
                500,
                {"ok": False, "error": "INTERNAL_ERROR", "message": safe_err},
                close_conn=(not body_drained) or (self.command == "PUT" and path_only.startswith(PIPELINE_ASSETS_PREFIX)),
                extra_secrets=([raw_token] if raw_token else ()),
                diag_error_code="INTERNAL_ERROR",
            )
        finally:
            self._emit_diag_log(path_only)

    def do_GET(self) -> None:
        self._dispatch_request()

    def do_HEAD(self) -> None:
        self._dispatch_request()

    def do_OPTIONS(self) -> None:
        self._dispatch_request()

    def do_POST(self) -> None:
        self._dispatch_request()

    def do_PUT(self) -> None:
        self._dispatch_request()

    def do_PATCH(self) -> None:
        self._dispatch_request()

    def do_DELETE(self) -> None:
        self._dispatch_request()


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="AGY External Agent Federation Inbound Hub & Outbound Dispatcher")
    parser.add_argument("--host", default=None, help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=None, help="Bind port (default: 18799)")
    parser.add_argument("--bus-dir", default=None, help="Override AGY_BOT_BUS_DIR")
    parser.add_argument("--no-dispatcher", action="store_true", help="Disable background ExternalWorkerDispatcher")
    parser.add_argument("--require-replay", action="store_true", help="Require anti-replay headers on every request")
    args = parser.parse_args(argv)

    server = FederationHubServer(
        host=args.host,
        port=args.port,
        bus_dir=args.bus_dir,
        require_replay_headers=bool(args.require_replay or os.environ.get("AGY_FEDERATION_HUB_REQUIRE_REPLAY") == "1"),
        start_dispatcher=not args.no_dispatcher,
    )

    def _on_signal(_signum: int, _frame: Any) -> None:
        threading.Thread(target=server.close_hub, daemon=True).start()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            signal.signal(sig, _on_signal)
        except Exception:
            pass

    server.start_background_dispatcher()
    try:
        server.serve_forever(poll_interval=0.25)
    finally:
        server.close_hub()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Exact (action, args, actor_id, team_id) action approval cards & job config-fingerprint helpers.

Pure Python standard-library module designed for both package imports (`bridge.action_approval`)
and flat runtime imports (`import action_approval` under `~/agy-tg-bridge/`).

Security guarantees (AP1-AP7):
- Exact canonical SHA-256 hashing with `allow_nan=False`, sorted dict keys, strict `bool` vs `int`
  (and `int` vs `float`) type tags, and `approval_id` stripped from a copy before hashing.
- Fail-closed atomic approval storage (`0o700` dir, `0o600` files, `dir_fd` + `O_NOFOLLOW` +
  `O_NONBLOCK` + `fstat`, anti-symlink, anti-FIFO, loose-permission rejection, corrupt-JSON
  fail-closed, bounded `MAX_PENDING_APPROVALS`).
- Exclusive `flock`-serialized atomic `approved -> consumed` transitions preventing concurrent
  TOCTOU replay, plus injectable clock (`now_fn`) for deterministic TTL expiration checks.
- Compact Telegram approval cards (`callback_data` <= 64 UTF-8 bytes) with secret redaction via
  `federation_registry.redact_secrets`.
- Deterministic `config_fingerprint` calculation and drift detection for job dispatch, retry,
  and execution without persisting plaintext tokens, secrets, or prompts.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    if __package__:
        from . import federation_registry as _fed_reg  # type: ignore
    else:
        import federation_registry as _fed_reg  # type: ignore
except ImportError:
    _fed_reg = None  # type: ignore

APPROVAL_ENV_FLAG = "AGY_REQUIRE_ACTION_APPROVAL"
STRICT_CONFIG_FP_ENV_FLAG = "AGY_STRICT_CONFIG_FINGERPRINT"

DEFAULT_TTL_SEC = 300.0
MIN_TTL_SEC = 1.0
MAX_TTL_SEC = 86400.0
MAX_PENDING_APPROVALS = 100
MAX_TERMINAL_RECORDS = 500
MAX_STORE_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB
MAX_CALLBACK_BYTES = 64

STORE_SCHEMA_VERSION = 1
STORE_FILENAME = "approvals.json"
LOCK_FILENAME = "approvals.lock"

CALLBACK_APPROVE_PREFIX = "apv:y:"
CALLBACK_DENY_PREFIX = "apv:n:"
_CALLBACK_DATA_RE = re.compile(r"\Aapv:(y|n):([A-Za-z0-9_-]{8,48})\Z")
_APPROVAL_ID_RE = re.compile(r"\A[A-Za-z0-9_-]{8,48}\Z")

TERMINAL_STATUSES = frozenset({"denied", "consumed", "expired"})
VALID_STATUSES = frozenset({"pending", "approved", "denied", "consumed", "expired"})

_TRUTHY_FLAGS = frozenset({"1", "true", "yes", "on"})
_FALSY_FLAGS = frozenset({"0", "false", "no", "off"})

HOST_SERVICES_WRITE_ACTIONS = frozenset({"restart", "start", "stop", "reload"})
HOST_FILES_WRITE_ACTIONS = frozenset({"write"})

CONFIG_FINGERPRINT_FIELDS: Tuple[str, ...] = (
    "team_id",
    "workdir",
    "project",
    "target_bot",
    "mode",
    "max_runtime_mode",
    "trust_level",
    "readonly",
    "untrusted",
    "worktree",
    "worktree_strict",
    "require_evidence",
    "retryable",
    "model",
    "effort",
)

_CONFIG_BOOL_FIELDS = frozenset(
    {"readonly", "untrusted", "worktree", "worktree_strict", "require_evidence", "retryable"}
)
_CONFIG_LOWER_STR_FIELDS = frozenset({"target_bot", "mode", "max_runtime_mode", "trust_level"})
_SAFE_PREVIEW_KEYS = frozenset(
    {"action", "job_id", "service", "force", "workdir", "path", "resolution", "team_id", "lines"}
)
_MODE_RANK: Dict[str, int] = {
    "safe": 0,
    "read-only": 0,
    "readonly": 0,
    "ask": 1,
    "manual": 1,
    "default": 2,
    "auto": 3,
    "yolo": 4,
    "bypass": 4,
}


class ApprovalError(PermissionError):
    """Structured fail-closed error raised by action approval and config-fingerprint checks."""

    def __init__(
        self,
        error_code: str,
        message: str,
        *,
        http_status: int = 403,
        payload: Optional[Dict[str, Any]] = None,
    ):
        clean_code = str(error_code or "APPROVAL_DENIED").strip() or "APPROVAL_DENIED"
        clean_msg = _redact_text(str(message or clean_code))
        super().__init__(clean_msg)
        self.error_code = clean_code
        self.message = clean_msg
        self.http_status = int(http_status)
        base_payload: Dict[str, Any] = {
            "ok": False,
            "error_code": clean_code,
            "message": clean_msg,
        }
        if isinstance(payload, dict):
            for k, v in payload.items():
                if k not in ("ok", "error_code", "message"):
                    base_payload[k] = v
        self.payload = base_payload


def _redact_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    raw = str(text or "")
    fn = getattr(_fed_reg, "redact_secrets", None) if _fed_reg is not None else None
    if callable(fn):
        try:
            return str(fn(raw, extra_secrets=extra_secrets))
        except Exception:
            pass
    # Minimal fallback if federation_registry is unavailable
    out = re.sub(r"(?i)(authorization\s*[:=]\s*)(?:bearer|basic)\s+\S+", r"\1[REDACTED]", raw)
    out = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}", r"\1 [REDACTED]", out)
    out = re.sub(
        r"(?i)\b(token|secret|password|passwd|api_key|apikey|bot_token)\s*[:=]\s*['\"]?[^\s'\",;]+",
        r"\1=[REDACTED]",
        out,
    )
    return out


def _parse_env_bool(
    env_name: str,
    *,
    env: Optional[Mapping[str, str]] = None,
    override: Optional[bool] = None,
    default: bool = False,
) -> bool:
    if override is not None:
        if type(override) is not bool:
            raise ApprovalError(
                "APPROVAL_INVALID_INPUT",
                f"{env_name} override must be a strict bool",
                http_status=400,
            )
        return override
    src = os.environ if env is None else env
    raw = src.get(env_name)
    if raw is None:
        return default
    norm = str(raw).strip().lower()
    if not norm:
        return default
    if norm in _TRUTHY_FLAGS:
        return True
    if norm in _FALSY_FLAGS:
        return False
    return default


def is_approval_required(
    *,
    env: Optional[Mapping[str, str]] = None,
    override: Optional[bool] = None,
) -> bool:
    """Return True when `AGY_REQUIRE_ACTION_APPROVAL` (or explicit bool override) is enabled."""
    return _parse_env_bool(APPROVAL_ENV_FLAG, env=env, override=override, default=False)


def is_strict_config_fingerprint(
    *,
    env: Optional[Mapping[str, str]] = None,
    override: Optional[bool] = None,
) -> bool:
    """Return True when `AGY_STRICT_CONFIG_FINGERPRINT` (or explicit bool override) is enabled."""
    return _parse_env_bool(STRICT_CONFIG_FP_ENV_FLAG, env=env, override=override, default=False)


def _normalize_actor_id(actor_id: Any) -> str:
    if not isinstance(actor_id, str):
        raise ApprovalError("APPROVAL_INVALID_INPUT", "actor_id must be a string", http_status=400)
    cleaned = actor_id.strip().lower().lstrip("@")
    if not cleaned:
        raise ApprovalError("APPROVAL_INVALID_INPUT", "actor_id must not be empty", http_status=400)
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise ApprovalError("APPROVAL_INVALID_INPUT", "unsafe actor_id rejected", http_status=400)
    return cleaned


def _normalize_team_id(team_id: Any) -> str:
    if team_id is None:
        return ""
    if not isinstance(team_id, str):
        raise ApprovalError("APPROVAL_INVALID_INPUT", "team_id must be a string", http_status=400)
    cleaned = team_id.strip()
    if ".." in cleaned or "/" in cleaned or "\\" in cleaned or "\x00" in cleaned:
        raise ApprovalError("APPROVAL_INVALID_INPUT", "unsafe team_id rejected", http_status=400)
    return cleaned


def _normalize_action(action: Any) -> str:
    if not isinstance(action, str):
        raise ApprovalError("APPROVAL_INVALID_INPUT", "action must be a string", http_status=400)
    cleaned = action.strip().lower()
    if not cleaned or len(cleaned) > 128:
        raise ApprovalError("APPROVAL_INVALID_INPUT", "invalid action name", http_status=400)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ApprovalError("APPROVAL_INVALID_INPUT", "action contains control characters", http_status=400)
    return cleaned


def validate_approval_id(approval_id: Any) -> str:
    """Validate opaque `approval_id` syntax."""
    if not isinstance(approval_id, str):
        raise ApprovalError("APPROVAL_INVALID_INPUT", "approval_id must be a string", http_status=400)
    cleaned = approval_id.strip()
    if not _APPROVAL_ID_RE.fullmatch(cleaned):
        raise ApprovalError("APPROVAL_INVALID_INPUT", "invalid approval_id format", http_status=400)
    return cleaned


def _encode_typed_value(value: Any) -> Dict[str, Any]:
    """Encode JSON-like Python values with explicit runtime type tags (bool != int, int != float).

    Rejects `NaN`, `Inf`, `-Inf`, non-string dict keys, and unsupported Python types.
    """
    if value is None:
        return {"t": "null"}
    if type(value) is bool:
        return {"t": "bool", "v": value}
    if type(value) is int:
        return {"t": "int", "v": value}
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("non-finite float (NaN/Inf) is forbidden in canonical action args")
        # Normalize -0.0 to 0.0 so IEEE signed zero cannot cause spurious divergence
        norm_f = 0.0 if value == 0.0 else value
        return {"t": "float", "v": norm_f}
    if type(value) is str:
        return {"t": "str", "v": value}
    if type(value) in (list, tuple):
        return {"t": "list", "v": [_encode_typed_value(item) for item in value]}
    if type(value) is dict:
        for k in value.keys():
            if type(k) is not str:
                raise ValueError(f"dict key must be str, got {type(k).__name__}")
        return {
            "t": "dict",
            "v": [[k, _encode_typed_value(value[k])] for k in sorted(value.keys())],
        }
    raise ValueError(f"unsupported value type in canonical action args: {type(value).__name__}")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def _strip_approval_id(args: Mapping[str, Any]) -> Dict[str, Any]:
    if not isinstance(args, Mapping):
        raise ValueError("args must be a mapping")
    cleaned: Dict[str, Any] = {}
    for k, v in args.items():
        if type(k) is not str:
            raise ValueError(f"arg key must be str, got {type(k).__name__}")
        if k == "approval_id":
            continue
        cleaned[k] = v
    return cleaned


def compute_action_hash(
    action: str,
    args: Mapping[str, Any],
    actor_id: str,
    team_id: str = "",
) -> str:
    """Compute exact SHA-256 hash binding `(action, args_without_approval_id, actor_id, team_id)`.

    Guarantees:
    - `approval_id` is stripped from a shallow copy (caller's dict is never mutated).
    - `allow_nan=False` strictly rejects `NaN`, `Inf`, and `-Inf`.
    - Explicit type tagging guarantees `True != 1`, `False != 0`, and `1 != 1.0`.
    - Sorted keys guarantee identical hashes across dict key reorderings.
    """
    norm_action = _normalize_action(action)
    norm_actor = _normalize_actor_id(actor_id)
    norm_team = _normalize_team_id(team_id)
    clean_args = _strip_approval_id(args)
    envelope = {
        "action": norm_action,
        "actor_id": norm_actor,
        "team_id": norm_team,
        "args": _encode_typed_value(clean_args),
    }
    raw = _canonical_json(envelope).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _safe_args_preview(args: Mapping[str, Any], *, redact_fn: Optional[Callable[[str], str]] = None) -> Dict[str, Any]:
    red = redact_fn if callable(redact_fn) else _redact_text
    out: Dict[str, Any] = {}
    if not isinstance(args, Mapping):
        return out
    for k in sorted(args.keys()):
        if k not in _SAFE_PREVIEW_KEYS:
            continue
        v = args[k]
        if type(v) is bool or type(v) is int:
            out[k] = v
        elif type(v) is str:
            out[k] = red(v)[:160]
    if "content" in args and isinstance(args.get("content"), str):
        out["content_bytes"] = len(args["content"].encode("utf-8"))
    return out


# ---------------------------------------------------------------- Telegram Approval Cards (AP3)
def is_approval_callback_data(data: Any) -> bool:
    """Return True for any approval callback payload (including malformed `apv:` prefixes)."""
    return isinstance(data, str) and data.startswith("apv:")


def build_approval_callback_data(approval_id: str, decision: str) -> str:
    """Build compact inline-keyboard callback_data strictly <= 64 UTF-8 bytes."""
    clean_id = validate_approval_id(approval_id)
    dec = str(decision or "").strip().lower()
    if dec == "approve":
        cb = f"{CALLBACK_APPROVE_PREFIX}{clean_id}"
    elif dec == "deny":
        cb = f"{CALLBACK_DENY_PREFIX}{clean_id}"
    else:
        raise ApprovalError("APPROVAL_INVALID_INPUT", f"invalid decision: {decision!r}", http_status=400)
    if len(cb.encode("utf-8")) > MAX_CALLBACK_BYTES:
        raise ApprovalError("APPROVAL_INVALID_INPUT", "callback_data exceeds 64 bytes", http_status=400)
    return cb


def parse_approval_callback_data(data: Any) -> Optional[Tuple[str, str]]:
    """Parse `apv:y:<id>` / `apv:n:<id>` -> `('approve'|'deny', id)`, or None if invalid."""
    if not isinstance(data, str):
        return None
    if len(data.encode("utf-8")) > MAX_CALLBACK_BYTES:
        return None
    m = _CALLBACK_DATA_RE.fullmatch(data)
    if not m:
        return None
    decision = "approve" if m.group(1) == "y" else "deny"
    return decision, m.group(2)


def _html_escape(raw: str) -> str:
    return (
        str(raw)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def build_telegram_approval_card(
    record: Mapping[str, Any],
    *,
    redact_fn: Optional[Callable[[str], str]] = None,
) -> Tuple[str, Dict[str, Any]]:
    """Render a secret-redacted Telegram HTML approval card and <=64B inline keyboard."""
    red = redact_fn if callable(redact_fn) else _redact_text
    apv_id = validate_approval_id(record.get("approval_id"))
    action = red(str(record.get("action") or ""))
    actor = red(str(record.get("actor_id") or ""))
    team = red(str(record.get("team_id") or ""))
    ahash = str(record.get("action_hash") or "")[:16]
    summary = red(str(record.get("summary") or ""))[:300]
    expires_at = record.get("expires_at")
    exp_label = str(int(expires_at)) if isinstance(expires_at, (int, float)) and math.isfinite(expires_at) else "?"

    lines = [
        "⚠️ <b>高危写操作审批请求</b>",
        f"• 动作：<code>{_html_escape(action)}</code>",
        f"• 申请人：<code>{_html_escape(actor)}</code>",
    ]
    if team:
        lines.append(f"• 团队：<code>{_html_escape(team)}</code>")
    lines.append(f"• 审批单：<code>{_html_escape(apv_id)}</code>")
    lines.append(f"• 哈希摘要：<code>{_html_escape(ahash)}</code>")
    lines.append(f"• 过期时间戳：<code>{_html_escape(exp_label)}</code>")
    if summary:
        lines.append(f"• 详情：<code>{_html_escape(summary)}</code>")

    kb = {
        "inline_keyboard": [
            [
                {"text": "✅ 批准", "callback_data": build_approval_callback_data(apv_id, "approve")},
                {"text": "❌ 拒绝", "callback_data": build_approval_callback_data(apv_id, "deny")},
            ]
        ]
    }
    return "\n".join(lines), kb


# ---------------------------------------------------------------- Hardened Atomic Storage (AP2, AP5)
class ApprovalStore:
    """Thread-safe, process-safe (`flock`), symlink/FIFO-hardened approval record store."""

    def __init__(
        self,
        store_dir: str,
        *,
        max_pending: int = MAX_PENDING_APPROVALS,
        max_terminal: int = MAX_TERMINAL_RECORDS,
        default_ttl_sec: float = DEFAULT_TTL_SEC,
        now_fn: Optional[Callable[[], float]] = None,
    ):
        raw_dir = str(store_dir or "").strip()
        if not raw_dir or "\x00" in raw_dir:
            raise ApprovalError("APPROVAL_STORAGE_UNSAFE", "invalid approval store directory", http_status=500)
        self.store_dir = os.path.abspath(os.path.expanduser(raw_dir))
        self.max_pending = max(1, int(max_pending))
        self.max_terminal = max(10, int(max_terminal))
        ttl = float(default_ttl_sec)
        if not math.isfinite(ttl) or ttl < MIN_TTL_SEC:
            ttl = DEFAULT_TTL_SEC
        self.default_ttl_sec = min(MAX_TTL_SEC, ttl)
        self._now_fn = now_fn if callable(now_fn) else time.time

    def _now(self) -> float:
        val = float(self._now_fn())
        if not math.isfinite(val):
            raise ApprovalError("APPROVAL_INVALID_INPUT", "clock returned non-finite timestamp", http_status=500)
        return val

    def _open_safe_dir(self, *, create: bool) -> Optional[int]:
        """Open `self.store_dir` strictly without following symlinks and enforcing `mode & 0o077 == 0`."""
        try:
            st = os.lstat(self.store_dir)
        except FileNotFoundError:
            if not create:
                return None
            parent = os.path.dirname(self.store_dir)
            if parent:
                os.makedirs(parent, mode=0o700, exist_ok=True)
            try:
                os.mkdir(self.store_dir, 0o700)
                os.chmod(self.store_dir, 0o700)
            except FileExistsError:
                pass
            try:
                st = os.lstat(self.store_dir)
            except OSError as exc:
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    f"approval directory unavailable: {exc}",
                    http_status=500,
                ) from exc
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval directory must not be a symlink",
                    http_status=500,
                ) from exc
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"approval directory stat failed: {exc}",
                http_status=500,
            ) from exc

        if stat.S_ISLNK(st.st_mode):
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval directory must not be a symlink",
                http_status=500,
            )
        if not stat.S_ISDIR(st.st_mode):
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval store path is not a directory",
                http_status=500,
            )
        if (st.st_mode & 0o077) != 0:
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"approval directory permissions too permissive: {oct(stat.S_IMODE(st.st_mode))}",
                http_status=500,
            )

        dir_flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            dir_fd = os.open(self.store_dir, dir_flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval directory must not be a symlink",
                    http_status=500,
                ) from exc
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"failed to open approval directory: {exc}",
                http_status=500,
            ) from exc

        try:
            fst = os.fstat(dir_fd)
            if not stat.S_ISDIR(fst.st_mode) or (fst.st_mode & 0o077) != 0:
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval directory failed fstat safety check",
                    http_status=500,
                )
        except Exception:
            os.close(dir_fd)
            raise
        return dir_fd

    def _validate_entry_regular_private(self, dir_fd: int, filename: str, *, allow_missing: bool) -> Optional[os.stat_result]:
        try:
            st = os.lstat(filename, dir_fd=dir_fd)
        except FileNotFoundError:
            if allow_missing:
                return None
            raise ApprovalError("APPROVAL_STORAGE_UNSAFE", f"missing {filename}", http_status=500)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    f"{filename} must not be a symlink",
                    http_status=500,
                ) from exc
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"lstat failed for {filename}: {exc}",
                http_status=500,
            ) from exc

        if stat.S_ISLNK(st.st_mode):
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"{filename} must not be a symlink",
                http_status=500,
            )
        if stat.S_ISFIFO(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"{filename} must be a regular file",
                http_status=500,
            )
        if (st.st_mode & 0o077) != 0:
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"{filename} permissions too permissive: {oct(stat.S_IMODE(st.st_mode))}",
                http_status=500,
            )
        return st

    @contextlib.contextmanager
    def _locked_dir(self, *, create: bool):
        dir_fd = self._open_safe_dir(create=create)
        if dir_fd is None:
            yield None
            return
        lock_fd: Optional[int] = None
        try:
            self._validate_entry_regular_private(dir_fd, LOCK_FILENAME, allow_missing=True)
            open_flags = (
                os.O_CREAT
                | os.O_RDWR
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
                | getattr(os, "O_CLOEXEC", 0)
            )
            try:
                lock_fd = os.open(LOCK_FILENAME, open_flags, 0o600, dir_fd=dir_fd)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENXIO, errno.ENOTDIR):
                    raise ApprovalError(
                        "APPROVAL_STORAGE_UNSAFE",
                        "approval lock file rejected (symlink/FIFO)",
                        http_status=500,
                    ) from exc
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    f"failed to open approval lock file: {exc}",
                    http_status=500,
                ) from exc

            fst = os.fstat(lock_fd)
            if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o077) != 0:
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval lock file failed fstat safety check",
                    http_status=500,
                )
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            try:
                yield dir_fd
            finally:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            if lock_fd is not None:
                os.close(lock_fd)
            os.close(dir_fd)

    def _read_unlocked(self, dir_fd: int) -> Dict[str, Dict[str, Any]]:
        st = self._validate_entry_regular_private(dir_fd, STORE_FILENAME, allow_missing=True)
        if st is None:
            return {}
        if st.st_size > MAX_STORE_FILE_BYTES:
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval store exceeds maximum allowed file size",
                http_status=500,
            )
        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            fd = os.open(STORE_FILENAME, open_flags, dir_fd=dir_fd)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENXIO, errno.ENOTDIR):
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval store rejected (symlink/FIFO)",
                    http_status=500,
                ) from exc
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                f"failed to open approval store: {exc}",
                http_status=500,
            ) from exc
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (fst.st_mode & 0o077) != 0:
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval store failed fstat safety check",
                    http_status=500,
                )
            if fst.st_size > MAX_STORE_FILE_BYTES:
                raise ApprovalError(
                    "APPROVAL_STORAGE_UNSAFE",
                    "approval store exceeds maximum allowed file size",
                    http_status=500,
                )
            chunks: List[bytes] = []
            total = 0
            while True:
                buf = os.read(fd, 65536)
                if not buf:
                    break
                total += len(buf)
                if total > MAX_STORE_FILE_BYTES:
                    raise ApprovalError(
                        "APPROVAL_STORAGE_UNSAFE",
                        "approval store exceeds maximum allowed file size",
                        http_status=500,
                    )
                chunks.append(buf)
        finally:
            os.close(fd)

        raw_bytes = b"".join(chunks)
        if not raw_bytes:
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval store file is empty/truncated",
                http_status=500,
            )
        try:
            data = json.loads(raw_bytes.decode("utf-8"))
        except Exception as exc:
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval store contains invalid JSON",
                http_status=500,
            ) from exc
        if not isinstance(data, dict):
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval store root must be a JSON object",
                http_status=500,
            )
        records = data.get("approvals")
        if not isinstance(records, dict):
            raise ApprovalError(
                "APPROVAL_STORAGE_UNSAFE",
                "approval store missing valid approvals map",
                http_status=500,
            )
        out: Dict[str, Dict[str, Any]] = {}
        for k, v in records.items():
            if isinstance(k, str) and isinstance(v, dict):
                out[k] = v
        return out

    def _write_unlocked(self, dir_fd: int, records: Dict[str, Dict[str, Any]]) -> None:
        # Also re-check STORE_FILENAME safety before replacing so we never overwrite a symlink target.
        self._validate_entry_regular_private(dir_fd, STORE_FILENAME, allow_missing=True)
        payload = {
            "version": STORE_SCHEMA_VERSION,
            "approvals": records,
        }
        encoded = json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False).encode("utf-8")
        if len(encoded) > MAX_STORE_FILE_BYTES:
            raise ApprovalError(
                "APPROVAL_QUEUE_FULL",
                "approval store payload exceeds maximum size",
                http_status=429,
            )
        tmp_name = f".{STORE_FILENAME}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
        tmp_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        fd = os.open(tmp_name, tmp_flags, 0o600, dir_fd=dir_fd)
        try:
            os.fchmod(fd, 0o600)
            view = memoryview(encoded)
            written = 0
            while written < len(encoded):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write to approval store temp file")
                written += n
            os.fsync(fd)
        except Exception:
            os.close(fd)
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        os.close(fd)
        try:
            os.replace(tmp_name, STORE_FILENAME, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except Exception:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
            raise
        try:
            os.fsync(dir_fd)
        except OSError:
            pass

    def _sweep_expired_and_prune(self, records: Dict[str, Dict[str, Any]], now: float) -> Tuple[bool, int]:
        """Mark expired pending/approved records and bound terminal history; return `(dirty, active_pending)`."""
        dirty = False
        active_pending = 0
        terminal_items: List[Tuple[float, str]] = []
        for aid, rec in list(records.items()):
            st = str(rec.get("status") or "").strip().lower()
            try:
                exp = float(rec.get("expires_at") or 0.0)
            except (TypeError, ValueError):
                exp = 0.0
            if st in ("pending", "approved") and now >= exp:
                rec["status"] = "expired"
                rec["expired_at"] = now
                st = "expired"
                dirty = True
            if st == "pending":
                active_pending += 1
            elif st in TERMINAL_STATUSES:
                ts = float(rec.get("consumed_at") or rec.get("decided_at") or rec.get("expired_at") or rec.get("created_at") or 0.0)
                terminal_items.append((ts, aid))
        if len(terminal_items) > self.max_terminal:
            terminal_items.sort(key=lambda item: item[0])
            drop_n = len(terminal_items) - self.max_terminal
            for _ts, aid in terminal_items[:drop_n]:
                records.pop(aid, None)
                dirty = True
        return dirty, active_pending

    def request_approval(
        self,
        action: str,
        args: Mapping[str, Any],
        actor_id: str,
        team_id: str = "",
        *,
        origin_chat_id: int = 0,
        origin_thread_id: Optional[int] = None,
        ttl_sec: Optional[float] = None,
        summary: str = "",
    ) -> Dict[str, Any]:
        """Create and persist a pending approval record bound to exact `(action, args, actor_id, team_id)`."""
        norm_action = _normalize_action(action)
        norm_actor = _normalize_actor_id(actor_id)
        norm_team = _normalize_team_id(team_id)
        if type(origin_chat_id) is not int:
            raise ApprovalError("APPROVAL_INVALID_INPUT", "origin_chat_id must be a strict int", http_status=400)
        if origin_thread_id is not None and type(origin_thread_id) is not int:
            raise ApprovalError("APPROVAL_INVALID_INPUT", "origin_thread_id must be a strict int or None", http_status=400)
        try:
            action_hash = compute_action_hash(norm_action, args, norm_actor, norm_team)
        except ValueError as exc:
            raise ApprovalError(
                "APPROVAL_INVALID_INPUT",
                f"invalid canonical action args: {exc}",
                http_status=400,
            ) from exc

        eff_ttl = self.default_ttl_sec if ttl_sec is None else float(ttl_sec)
        if not math.isfinite(eff_ttl) or eff_ttl < MIN_TTL_SEC:
            raise ApprovalError("APPROVAL_INVALID_INPUT", "ttl_sec must be finite and >= 1", http_status=400)
        eff_ttl = min(MAX_TTL_SEC, eff_ttl)

        now = self._now()
        safe_summary = _redact_text(summary)[:300] if summary else ""
        safe_preview = _safe_args_preview(args)

        with self._locked_dir(create=True) as dir_fd:
            assert dir_fd is not None
            records = self._read_unlocked(dir_fd)
            dirty, active_pending = self._sweep_expired_and_prune(records, now)
            if active_pending >= self.max_pending:
                if dirty:
                    self._write_unlocked(dir_fd, records)
                raise ApprovalError(
                    "APPROVAL_QUEUE_FULL",
                    f"too many pending approvals ({active_pending} >= {self.max_pending})",
                    http_status=429,
                    payload={"max_pending": self.max_pending, "pending_count": active_pending},
                )
            approval_id = secrets.token_hex(8)
            while approval_id in records:
                approval_id = secrets.token_hex(8)
            record: Dict[str, Any] = {
                "approval_id": approval_id,
                "action": norm_action,
                "action_hash": action_hash,
                "actor_id": norm_actor,
                "team_id": norm_team,
                "origin_chat_id": origin_chat_id,
                "origin_thread_id": origin_thread_id,
                "status": "pending",
                "created_at": now,
                "expires_at": now + eff_ttl,
                "decided_at": 0.0,
                "decided_by": "",
                "decided_chat_id": 0,
                "consumed_at": 0.0,
                "consumed_by": "",
                "summary": safe_summary,
                "safe_args_preview": safe_preview,
            }
            records[approval_id] = record
            self._write_unlocked(dir_fd, records)
            return dict(record)

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        """Read a single approval record (fail-closed on unsafe/corrupt storage)."""
        clean_id = validate_approval_id(approval_id)
        with self._locked_dir(create=False) as dir_fd:
            if dir_fd is None:
                return None
            records = self._read_unlocked(dir_fd)
            rec = records.get(clean_id)
            if rec is None:
                return None
            return dict(rec)

    def decide_approval(
        self,
        approval_id: str,
        decision: str,
        *,
        decided_by: str,
        chat_id: int,
        allow_cross_chat: bool = False,
    ) -> Dict[str, Any]:
        """Atomically approve or deny a pending approval with strict chat binding & terminal immutability."""
        clean_id = validate_approval_id(approval_id)
        dec = str(decision or "").strip().lower()
        if dec not in ("approve", "deny"):
            raise ApprovalError("APPROVAL_INVALID_INPUT", f"invalid decision: {decision!r}", http_status=400)
        norm_decider = _normalize_actor_id(decided_by)
        if type(chat_id) is not int or chat_id == 0:
            raise ApprovalError("APPROVAL_SCOPE_MISMATCH", "valid integer chat_id is required", http_status=403)
        if type(allow_cross_chat) is not bool:
            raise ApprovalError("APPROVAL_INVALID_INPUT", "allow_cross_chat must be a strict bool", http_status=400)

        now = self._now()
        with self._locked_dir(create=False) as dir_fd:
            if dir_fd is None:
                raise ApprovalError("APPROVAL_NOT_FOUND", f"approval not found: {clean_id}", http_status=404)
            records = self._read_unlocked(dir_fd)
            rec = records.get(clean_id)
            if rec is None:
                raise ApprovalError("APPROVAL_NOT_FOUND", f"approval not found: {clean_id}", http_status=404)

            origin_cid = rec.get("origin_chat_id")
            if type(origin_cid) is int and origin_cid != 0 and not allow_cross_chat:
                if chat_id != origin_cid:
                    raise ApprovalError(
                        "APPROVAL_SCOPE_MISMATCH",
                        "approval callback rejected: chat_id does not match origin_chat_id",
                        http_status=403,
                        payload={"approval_id": clean_id},
                    )

            status = str(rec.get("status") or "").strip().lower()
            if status == "consumed":
                raise ApprovalError(
                    "APPROVAL_ALREADY_CONSUMED",
                    f"approval {clean_id} was already consumed",
                    http_status=409,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status == "denied":
                raise ApprovalError(
                    "APPROVAL_DENIED",
                    f"approval {clean_id} is already denied",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status == "expired":
                raise ApprovalError(
                    "APPROVAL_EXPIRED",
                    f"approval {clean_id} has expired",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status == "approved":
                raise ApprovalError(
                    "APPROVAL_NOT_PENDING",
                    f"approval {clean_id} is already approved",
                    http_status=409,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status != "pending":
                raise ApprovalError(
                    "APPROVAL_NOT_PENDING",
                    f"approval {clean_id} is not pending",
                    http_status=409,
                    payload={"approval_id": clean_id, "status": status},
                )

            try:
                expires_at = float(rec.get("expires_at") or 0.0)
            except (TypeError, ValueError):
                expires_at = 0.0
            if now >= expires_at:
                rec["status"] = "expired"
                rec["expired_at"] = now
                self._write_unlocked(dir_fd, records)
                raise ApprovalError(
                    "APPROVAL_EXPIRED",
                    f"approval {clean_id} has expired",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": "expired"},
                )

            rec["status"] = "approved" if dec == "approve" else "denied"
            rec["decided_at"] = now
            rec["decided_by"] = norm_decider
            rec["decided_chat_id"] = chat_id
            self._write_unlocked(dir_fd, records)
            return dict(rec)

    def verify_and_consume(
        self,
        approval_id: str,
        action: str,
        args: Mapping[str, Any],
        actor_id: str,
        team_id: str = "",
    ) -> Dict[str, Any]:
        """Atomically verify exact hash/scope/TTL and transition `approved -> consumed` under `flock`."""
        clean_id = validate_approval_id(approval_id)
        norm_action = _normalize_action(action)
        norm_actor = _normalize_actor_id(actor_id)
        norm_team = _normalize_team_id(team_id)
        try:
            expected_hash = compute_action_hash(norm_action, args, norm_actor, norm_team)
        except ValueError as exc:
            raise ApprovalError(
                "APPROVAL_HASH_MISMATCH",
                f"invalid canonical action args: {exc}",
                http_status=403,
                payload={"approval_id": clean_id},
            ) from exc

        now = self._now()
        with self._locked_dir(create=False) as dir_fd:
            if dir_fd is None:
                raise ApprovalError("APPROVAL_NOT_FOUND", f"approval not found: {clean_id}", http_status=404)
            records = self._read_unlocked(dir_fd)
            rec = records.get(clean_id)
            if rec is None:
                raise ApprovalError("APPROVAL_NOT_FOUND", f"approval not found: {clean_id}", http_status=404)

            status = str(rec.get("status") or "").strip().lower()
            if status == "consumed":
                raise ApprovalError(
                    "APPROVAL_ALREADY_CONSUMED",
                    f"approval {clean_id} has already been consumed",
                    http_status=409,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status == "denied":
                raise ApprovalError(
                    "APPROVAL_DENIED",
                    f"approval {clean_id} was denied",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status == "expired":
                raise ApprovalError(
                    "APPROVAL_EXPIRED",
                    f"approval {clean_id} has expired",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": status},
                )
            if status == "pending":
                try:
                    exp_p = float(rec.get("expires_at") or 0.0)
                except (TypeError, ValueError):
                    exp_p = 0.0
                if now >= exp_p:
                    rec["status"] = "expired"
                    rec["expired_at"] = now
                    self._write_unlocked(dir_fd, records)
                    raise ApprovalError(
                        "APPROVAL_EXPIRED",
                        f"approval {clean_id} has expired",
                        http_status=403,
                        payload={"approval_id": clean_id, "status": "expired"},
                    )
                raise ApprovalError(
                    "APPROVAL_NOT_APPROVED",
                    f"approval {clean_id} is still pending approval",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": "pending"},
                )
            if status != "approved":
                raise ApprovalError(
                    "APPROVAL_NOT_APPROVED",
                    f"approval {clean_id} is not in approved state",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": status},
                )

            try:
                expires_at = float(rec.get("expires_at") or 0.0)
            except (TypeError, ValueError):
                expires_at = 0.0
            if now >= expires_at:
                rec["status"] = "expired"
                rec["expired_at"] = now
                self._write_unlocked(dir_fd, records)
                raise ApprovalError(
                    "APPROVAL_EXPIRED",
                    f"approval {clean_id} has expired",
                    http_status=403,
                    payload={"approval_id": clean_id, "status": "expired"},
                )

            # Verify scope and exact hash BEFORE consuming so tampering never destroys the approved record.
            rec_actor = str(rec.get("actor_id") or "")
            rec_team = str(rec.get("team_id") or "")
            if rec_actor != norm_actor or rec_team != norm_team:
                raise ApprovalError(
                    "APPROVAL_SCOPE_MISMATCH",
                    "approval actor_id/team_id scope mismatch",
                    http_status=403,
                    payload={"approval_id": clean_id},
                )
            rec_action = str(rec.get("action") or "")
            rec_hash = str(rec.get("action_hash") or "")
            if rec_action != norm_action or not hmac.compare_digest(rec_hash, expected_hash):
                raise ApprovalError(
                    "APPROVAL_HASH_MISMATCH",
                    "approval action_hash mismatch",
                    http_status=403,
                    payload={"approval_id": clean_id},
                )

            rec["status"] = "consumed"
            rec["consumed_at"] = now
            rec["consumed_by"] = norm_actor
            self._write_unlocked(dir_fd, records)
            return dict(rec)

    def require_or_consume(
        self,
        approval_id: Any,
        action: str,
        args: Mapping[str, Any],
        actor_id: str,
        team_id: str = "",
        *,
        origin_chat_id: int = 0,
        origin_thread_id: Optional[int] = None,
        ttl_sec: Optional[float] = None,
        summary: str = "",
    ) -> Dict[str, Any]:
        """If `approval_id` is absent, create pending request and raise `APPROVAL_REQUIRED`; else consume."""
        if approval_id is None or (isinstance(approval_id, str) and not approval_id.strip()):
            rec = self.request_approval(
                action,
                args,
                actor_id,
                team_id=team_id,
                origin_chat_id=origin_chat_id,
                origin_thread_id=origin_thread_id,
                ttl_sec=ttl_sec,
                summary=summary,
            )
            raise ApprovalError(
                "APPROVAL_REQUIRED",
                f"APPROVAL_REQUIRED: action {action!r} requires approval {rec['approval_id']}",
                http_status=403,
                payload={
                    "approval_id": rec["approval_id"],
                    "action": rec["action"],
                    "action_hash": rec["action_hash"],
                    "expires_at": rec["expires_at"],
                    "status": rec["status"],
                },
            )
        if not isinstance(approval_id, str):
            raise ApprovalError(
                "APPROVAL_INVALID_INPUT",
                "approval_id must be a string",
                http_status=400,
            )
        return self.verify_and_consume(approval_id, action, args, actor_id, team_id=team_id)


# ---------------------------------------------------------------- Config-Fingerprint Helpers (AP6, AP7)
def _norm_config_workdir(raw: Any) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    return os.path.normpath(s)


def build_config_fingerprint_meta(job_like: Mapping[str, Any]) -> Dict[str, Any]:
    """Build deterministic, secret-free `config_fingerprint` and non-sensitive field metadata."""
    meta: Dict[str, Any] = {}
    for field in CONFIG_FINGERPRINT_FIELDS:
        raw = job_like.get(field)
        if field in _CONFIG_BOOL_FIELDS:
            if raw is None:
                meta[field] = True if field == "retryable" else False
            elif type(raw) is bool:
                meta[field] = raw
            else:
                meta[field] = bool(raw)
        elif field == "workdir":
            meta[field] = _norm_config_workdir(raw)
        elif field in _CONFIG_LOWER_STR_FIELDS:
            meta[field] = str(raw or "").strip().lower()
        else:
            meta[field] = str(raw or "").strip()

    canonical = _canonical_json({"v": 1, "fields": meta}).encode("utf-8")
    fp = hashlib.sha256(canonical).hexdigest()
    return {
        "config_fingerprint": fp,
        "config_fingerprint_meta": meta,
    }


def _mode_rank(mode: str) -> Optional[int]:
    m = str(mode or "").strip().lower()
    if not m:
        return None
    return _MODE_RANK.get(m)


def _is_mode_weakened(expected: str, actual: str) -> bool:
    exp = str(expected or "").strip().lower()
    act = str(actual or "").strip().lower()
    if not exp or exp == act:
        return False
    er = _mode_rank(exp)
    ar = _mode_rank(act)
    if er is not None and ar is not None:
        return ar > er
    return True


def diff_config_fingerprint_fields(
    expected_meta: Mapping[str, Any],
    actual_meta: Mapping[str, Any],
    *,
    runtime_effective: bool = False,
) -> List[str]:
    """Return sorted field names that drifted between `expected_meta` and `actual_meta` (names only, zero secrets)."""
    changed: List[str] = []
    for field in CONFIG_FINGERPRINT_FIELDS:
        exp = expected_meta.get(field)
        act = actual_meta.get(field)
        if field in _CONFIG_BOOL_FIELDS:
            eb = bool(exp)
            ab = bool(act)
            if eb != ab:
                changed.append(field)
            continue
        es = _norm_config_workdir(exp) if field == "workdir" else str(exp or "").strip()
        acs = _norm_config_workdir(act) if field == "workdir" else str(act or "").strip()
        if field in _CONFIG_LOWER_STR_FIELDS:
            es = es.lower()
            acs = acs.lower()
        if runtime_effective:
            # Distinguish "unspecified at dispatch" ("") from explicitly bound non-empty values.
            if not es:
                continue
            if field == "workdir" and es and acs:
                es_real = os.path.realpath(os.path.expanduser(es))
                ac_real = os.path.realpath(os.path.expanduser(acs))
                if es_real != ac_real:
                    changed.append(field)
                continue
            if field in ("mode", "max_runtime_mode"):
                # Tightening (e.g. auto -> safe) is safe; only escalation/mismatch fails.
                if _is_mode_weakened(es, acs):
                    changed.append(field)
                continue
        if es != acs:
            changed.append(field)
    return sorted(set(changed))


def verify_config_fingerprint(
    job: Mapping[str, Any],
    effective_context: Optional[Mapping[str, Any]] = None,
    *,
    strict: bool = False,
) -> Dict[str, Any]:
    """Verify a job's persisted `config_fingerprint` against its fields and optional runtime context.

    - Legacy jobs without `config_fingerprint`: allowed when `strict=False`, rejected when `strict=True`.
    - Error payload exposes ONLY `changed_fields` (field names) and zero secret values.
    """
    stored_fp = job.get("config_fingerprint")
    if not isinstance(stored_fp, str) or not stored_fp.strip():
        if strict:
            raise ApprovalError(
                "CONFIG_FINGERPRINT_MISMATCH",
                "CONFIG_FINGERPRINT_MISMATCH: legacy job missing config_fingerprint under strict mode",
                http_status=409,
                payload={"changed_fields": ["config_fingerprint"]},
            )
        return {"ok": True, "legacy": True, "changed_fields": []}

    stored_fp_clean = stored_fp.strip().lower()
    stored_meta_raw = job.get("config_fingerprint_meta")
    stored_meta = stored_meta_raw if isinstance(stored_meta_raw, Mapping) else None

    current_info = build_config_fingerprint_meta(job)
    current_fp = current_info["config_fingerprint"]
    current_meta = current_info["config_fingerprint_meta"]

    changed: List[str] = []
    # 1. Verify stored metadata itself matches stored_fp (if present)
    if stored_meta is not None:
        meta_recheck = build_config_fingerprint_meta(stored_meta)
        if not hmac.compare_digest(meta_recheck["config_fingerprint"], stored_fp_clean):
            changed.append("config_fingerprint")
        else:
            changed.extend(diff_config_fingerprint_fields(meta_recheck["config_fingerprint_meta"], current_meta))
    elif not hmac.compare_digest(current_fp, stored_fp_clean):
        changed.append("config_fingerprint")

    # 2. Verify job dict matches stored_fp
    if not hmac.compare_digest(current_fp, stored_fp_clean) and not changed:
        changed.append("config_fingerprint")

    # 3. Verify optional resolved runtime context (only explicitly bound fields for string keys)
    if isinstance(effective_context, Mapping):
        base_meta = (
            build_config_fingerprint_meta(stored_meta)["config_fingerprint_meta"]
            if stored_meta is not None
            else current_meta
        )
        eff_merged = dict(current_meta)
        for k, v in effective_context.items():
            if k in CONFIG_FINGERPRINT_FIELDS:
                eff_merged[k] = v
        eff_meta = build_config_fingerprint_meta(eff_merged)["config_fingerprint_meta"]
        changed.extend(diff_config_fingerprint_fields(base_meta, eff_meta, runtime_effective=True))

    changed = sorted(set(changed))
    if changed:
        raise ApprovalError(
            "CONFIG_FINGERPRINT_MISMATCH",
            f"CONFIG_FINGERPRINT_MISMATCH: changed_fields={changed}",
            http_status=409,
            payload={"changed_fields": changed},
        )
    return {"ok": True, "legacy": False, "changed_fields": [], "config_fingerprint": stored_fp_clean}

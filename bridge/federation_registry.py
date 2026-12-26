#!/usr/bin/env python3
"""Server-authoritative External Agent Federation Registry, Multi-Team RBAC & Pull Worker Queue.

Flat standalone module (no top-level `import bridge`) shared by `bot_bus.py`,
`bot_bus_mcp.py`, `external_drivers.py`, and future M2 Inbound Hub.

Security invariants (C1, C2, C3, C4, C7, C8):
- Storage layout: `<BUS_DIR>/federation/` (`0700`), `agents.json` / `teams.json` (`0600`),
  `pull_queue/` (`0700`), `pull_queue/<job_id>.json` (`0600`), guarded by `fcntl.flock`
  and temp-file `os.replace` atomic writes.
- Owner-only mutations: EVERY write operation requires verified Owner authorization
  (`OwnerAuth(is_owner=True, ...)` in a clean local owner context). Workers, registered
  external agents (even with `coordinator_peer=True`), untrusted/readonly/tainted contexts,
  and unauthenticated callers ALWAYS fail closed with `PermissionError("PRIVILEGE_ESCALATION_DENIED: ...")`
  leaving disk files completely untouched.
- Zero plaintext secrets: Rejects raw secret fields (`api_key`, `token`, `password`, `secret`,
  `authorization`, etc.) and raw secret value patterns (`sk-`, `ghp_`, `hvs.`, `AIza`, `Bearer `,
  etc.); only OpenBao `secret_ref` mount paths are accepted. Agent inbound tokens
  are stored strictly as salted HMAC-SHA256 digests and verified via `hmac.compare_digest`.
- Strict identifier validation: `agent_id`, `team_id`, `profile`, `job_id` reject traversal
  chars (`..`, `/`, `\\`, `\x00`), dots, uppercase, and overlong inputs with `ValueError`.
- Backward compatibility: Read paths never create `<BUS_DIR>/federation/` on disk when absent;
  legacy 4-Bot `default` team deployments work with zero regressions.
"""

from __future__ import annotations

import contextlib
import copy
import dataclasses
import fcntl
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import stat
import threading
import time
import uuid
from typing import Any, Callable, ContextManager, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

try:
    if __package__:
        from . import memory_guard as _memory_guard  # type: ignore
    else:
        import memory_guard as _memory_guard  # type: ignore
except ImportError:
    _memory_guard = None  # type: ignore

HOME = os.path.expanduser("~")
DEFAULT_BUS_DIR = os.path.join(HOME, ".gemini", "antigravity-cli", "cache", "bot_bus")

AGENT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
TEAM_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
PULL_JOB_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{1,95}$")
_OPENBAO_MOUNTS = ("lv" + "1", "lv" + "2")
SECRET_REF_RE = re.compile(
    r"^(?:" + "|".join(_OPENBAO_MOUNTS) + r")/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+(?:#[A-Za-z0-9._-]+)?$"
)
TOKEN_PREFIX = "agy_fed_"
TOKEN_SCOPE_FULL = "full"
TOKEN_SCOPE_PEEK = "peek"
VALID_TOKEN_SCOPES = frozenset({TOKEN_SCOPE_FULL, TOKEN_SCOPE_PEEK})

VALID_AGENT_KINDS = frozenset(
    {
        "agy_local",
        "pi_local",
        "codex_local",
        "hermes_local",
        "hermes_remote",
        "muse_cli",
        "muse_remote",
        "http_a2a",
        "mcp_inbound_only",
    }
)
VALID_TRANSPORTS = frozenset(
    {
        "local_cli",
        "hermes_api",
        "http_push",
        "pull_worker",
        "mcp_inbound",
    }
)
VALID_DRIVERS = frozenset(
    {
        "agy",
        "pi",
        "pi_local",
        "codex",
        "codex_local",
        "hermes_local",
        "hermes_remote",
        "muse_cli",
        "http_external",
        "muse_remote",
        "http_a2a",
        "pull_worker",
        "mcp_inbound_only",
    }
)
TRUST_ORDER: Dict[str, int] = {
    "local_admin": 4,
    "local_worker": 3,
    "remote_trusted": 2,
    "remote_untrusted": 1,
    "readonly_guest": 0,
}

FORBIDDEN_SECRET_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "api_token",
        "token",
        "access_token",
        "auth_token",
        "bearer_token",
        "refresh_token",
        "password",
        "passwd",
        "pwd",
        "secret",
        "secret_key",
        "client_secret",
        "private_key",
        "authorization",
        "raw_token",
        "plaintext_token",
        "credential",
        "credentials",
        "bot_token",
        "x-api-key",
        "x_api_key",
        "hatch_sess",
        "hatch_token",
        "cookie",
        "cookies",
        "cookies_txt",
        "otp",
    }
)

_PLAINTEXT_SECRET_VALUE_RES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("openai_or_sk_key", re.compile(r"(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{12,}")),
    ("github_token", re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,})\b")),
    ("vault_token", re.compile(r"(?<![A-Za-z0-9])hvs\.[A-Za-z0-9_-]{12,}\b")),
    ("google_api_key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{20,}\b")),
    ("slack_token", re.compile(r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{12,}\b")),
    ("telegram_bot_token", re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b")),
    ("federation_token", re.compile(r"(?<![A-Za-z0-9])agy_fed_[A-Za-z0-9._-]{12,}")),
    ("federation_oauth_token", re.compile(r"(?<![A-Za-z0-9])agy_(?:oat|ort|oac|pair)_[A-Za-z0-9._-]{12,}")),
    ("webhook_secret", re.compile(r"(?<![A-Za-z0-9])whsec_[A-Za-z0-9+/=_-]{12,}")),
    ("auth_header_scheme", re.compile(r"(?i)^\s*(?:bearer|basic)\s+\S+")),
    ("inline_bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    (
        "inline_basic_auth",
        re.compile(
            r"\b[Bb][Aa][Ss][Ii][Cc]\s+"
            r"(?=(?:[A-Za-z0-9+/=]*[0-9+/=]|[A-Za-z0-9+/=]+[A-Z][A-Za-z0-9+/=]*))"
            r"[A-Za-z0-9+/=]{12,}(?![A-Za-z0-9+/=])"
        ),
    ),
    ("inline_auth_header", re.compile(r"(?i)\bauthorization\s*[:=]\s*(?:bearer|basic)\s+\S+")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("muse_session_secret", re.compile(r"(?i)\b(?:hatch_sess|hatch_token)\s*=\s*\S+")),
)

_PULL_TERMINAL_STATUSES = frozenset({"done", "error", "cancelled"})

# ---------------------------------------------------------------- Shared Presence & Progress Specs (Single Source of Truth)
PRESENCE_FILENAME = "presence.json"
PRESENCE_TTL_SEC = 300.0
PRESENCE_FUTURE_SKEW_SEC = 60.0
MAX_PRESENCE_READ_BYTES = 1 * 1024 * 1024
MAX_PULL_JOB_READ_BYTES = 1 * 1024 * 1024
VALID_PRESENCE_ACTIONS = frozenset({"peek", "inbox", "claim", "result", "events_ack", "mcp", "progress"})

PROGRESS_BODY_MAX_BYTES = 8192
PROGRESS_STEP_MAX_CHARS = 120
PROGRESS_MESSAGE_MAX_CHARS = 500
PROGRESS_HISTORY_MAX = 20
PROGRESS_ALLOWED_KEYS = frozenset({"percent", "step", "message", "completed", "total"})

_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_FILE_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
_LOCK_OPEN_FLAGS = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

_PROGRESS_KV_QUOTED_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?[A-Za-z0-9_.-]{0,40}"""
    r"""(?:api[_-]?key|apikey|api[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|"""
    r"""bearer[_-]?token|bot[_-]?token|x[_-]?api[_-]?key|secret[_-]?key|client[_-]?secret|"""
    r"""private[_-]?key|password|passwd|pwd|secret|token|authorization|credential|credentials)"""
    r"""(?:"|')?\s*[:=]\s*(?:"(?:[^"\\]|\\.)+"|'(?:[^'\\]|\\.)+')"""
)
_PROGRESS_KV_UNQUOTED_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?\b[A-Za-z0-9_.-]{0,40}"""
    r"""(?:api[_-]?key|apikey|api[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|"""
    r"""bearer[_-]?token|bot[_-]?token|x[_-]?api[_-]?key|secret[_-]?key|client[_-]?secret|"""
    r"""private[_-]?key|password|passwd|pwd|secret|token|authorization|credential|credentials)"""
    r"""\b(?:"|')?\s*[:=]\s*[^\s,;\"'`&)\]}]+"""
)
_PROGRESS_BEARER_SHORT_RE = re.compile(r"(?i)\b(bearer|basic)\s+[^\s,;\"'`)\]}]+")
_PROGRESS_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_PROGRESS_SK_RE = re.compile(r"(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{8,}")


def _resolve_bus_dir(bus_dir: Optional[str] = None) -> str:
    if bus_dir and str(bus_dir).strip():
        return os.path.abspath(os.path.expanduser(str(bus_dir).strip()))
    env_dir = os.environ.get("AGY_BOT_BUS_DIR", "").strip()
    if env_dir:
        return os.path.abspath(os.path.expanduser(env_dir))
    return os.path.abspath(DEFAULT_BUS_DIR)


def federation_dir(bus_dir: Optional[str] = None) -> str:
    return os.path.join(_resolve_bus_dir(bus_dir), "federation")


def agents_file_path(bus_dir: Optional[str] = None) -> str:
    return os.path.join(federation_dir(bus_dir), "agents.json")


def teams_file_path(bus_dir: Optional[str] = None) -> str:
    return os.path.join(federation_dir(bus_dir), "teams.json")


def lock_file_path(bus_dir: Optional[str] = None) -> str:
    return os.path.join(federation_dir(bus_dir), "federation.lock")


def pull_queue_dir(bus_dir: Optional[str] = None) -> str:
    return os.path.join(federation_dir(bus_dir), "pull_queue")


def has_federation_state(bus_dir: Optional[str] = None) -> bool:
    """Return True iff `agents.json` or `teams.json` exists under `<BUS_DIR>/federation/`."""
    return os.path.isfile(agents_file_path(bus_dir)) or os.path.isfile(teams_file_path(bus_dir))


def _is_external_origin(origin: Any) -> bool:
    orig = str(origin or "").strip().lower()
    if not orig:
        return False
    if _memory_guard is not None:
        try:
            return bool(_memory_guard.is_external_agent_origin(orig))
        except Exception:
            pass
    return orig.startswith("remote") or orig not in (
        "local_bus",
        "local_tg",
        "local_web",
        "local_tg_fast",
        "local_owner",
    )


# ---------------------------------------------------------------- Identifier & Secret Validators
def validate_agent_id(agent_id: Any) -> str:
    """Strictly validate `agent_id` (`^[a-z0-9][a-z0-9_-]{0,63}$`, no traversal/dots/uppercase)."""
    if not isinstance(agent_id, str) or not agent_id:
        raise ValueError(f"Invalid agent_id: {agent_id!r}")
    if "." in agent_id or "/" in agent_id or "\\" in agent_id or "\x00" in agent_id or ".." in agent_id:
        raise ValueError(f"Unsafe agent_id rejected: {agent_id!r}")
    if not AGENT_ID_RE.fullmatch(agent_id):
        raise ValueError(
            f"Invalid agent_id format: {agent_id!r} (expected ^[a-z0-9][a-z0-9_-]{{0,63}}$)"
        )
    return agent_id


def validate_team_id(team_id: Any, *, allow_empty: bool = False) -> str:
    """Strictly validate `team_id` (`^[a-z0-9][a-z0-9_-]{1,63}$`, no traversal/dots/uppercase)."""
    if allow_empty and (team_id is None or team_id == ""):
        return ""
    if not isinstance(team_id, str) or not team_id:
        raise ValueError(f"Invalid team_id: {team_id!r}")
    if "." in team_id or "/" in team_id or "\\" in team_id or "\x00" in team_id or ".." in team_id:
        raise ValueError(f"Unsafe team_id rejected: {team_id!r}")
    if not TEAM_ID_RE.fullmatch(team_id):
        raise ValueError(
            f"Invalid team_id format: {team_id!r} (expected ^[a-z0-9][a-z0-9_-]{{1,63}}$)"
        )
    return team_id


def validate_profile_name(profile: Any, *, allow_empty: bool = False) -> str:
    """Strictly validate Hermes/agent profile name (`^[a-z0-9][a-z0-9_-]{0,63}$`)."""
    if allow_empty and (profile is None or profile == ""):
        return ""
    if not isinstance(profile, str) or not profile:
        raise ValueError(f"Invalid profile name: {profile!r}")
    if "." in profile or "/" in profile or "\\" in profile or "\x00" in profile or ".." in profile:
        raise ValueError(f"Unsafe profile name rejected: {profile!r}")
    if not PROFILE_NAME_RE.fullmatch(profile):
        raise ValueError(
            f"Invalid profile name format: {profile!r} (expected ^[a-z0-9][a-z0-9_-]{{0,63}}$)"
        )
    return profile


def validate_pull_job_id(job_id: Any) -> str:
    """Strictly validate Pull Worker `job_id` against traversal and unsafe characters."""
    if not isinstance(job_id, str) or not job_id:
        raise ValueError(f"Invalid pull job_id: {job_id!r}")
    if "." in job_id or "/" in job_id or "\\" in job_id or "\x00" in job_id or ".." in job_id:
        raise ValueError(f"Unsafe pull job_id rejected: {job_id!r}")
    if not PULL_JOB_ID_RE.fullmatch(job_id):
        raise ValueError(f"Invalid pull job_id format: {job_id!r}")
    return job_id


def validate_token_scope(scope: Any) -> str:
    """Strictly validate federation bearer token scope (`'full'` or `'peek'` only)."""
    if type(scope) is not str or scope not in VALID_TOKEN_SCOPES:
        raise ValueError(
            f"Invalid token scope: {scope!r} (expected one of {sorted(VALID_TOKEN_SCOPES)})"
        )
    return scope


def _record_token_scope(tr: Dict[str, Any]) -> str:
    """Return normalized scope for a stored `token_records` entry.

    Historical records lacking a `scope` field (or with `None`) default to `'full'`
    for backward compatibility. Unknown/corrupted values return `''` (fail-closed).
    """
    if "scope" not in tr or tr.get("scope") is None:
        return TOKEN_SCOPE_FULL
    raw_scope = tr.get("scope")
    if type(raw_scope) is str and raw_scope in VALID_TOKEN_SCOPES:
        return raw_scope
    return ""


def validate_secret_ref(secret_ref: Any) -> str:
    """Validate an OpenBao `secret_ref` (`<mount>/<namespace>/<item>[#<field>]`); reject plaintext secrets."""
    if secret_ref is None or secret_ref == "":
        return ""
    if not isinstance(secret_ref, str):
        raise ValueError(f"Invalid secret_ref type: {type(secret_ref).__name__}")
    val = secret_ref.strip()
    if not val:
        return ""
    for rule, pat in _PLAINTEXT_SECRET_VALUE_RES:
        if pat.search(val):
            raise ValueError(
                f"PLAINTEXT_SECRET_REJECTED: secret_ref appears to contain a plaintext secret ({rule}); pass an OpenBao secret_ref path"
            )
    if ".." in val or "\r" in val or "\n" in val or "\x00" in val or " " in val:
        raise ValueError("Invalid secret_ref: contains forbidden path traversal or control characters")
    if not SECRET_REF_RE.fullmatch(val):
        raise ValueError(
            "Invalid secret_ref format: must be an OpenBao mount reference '<mount>/<namespace>/<item>[#<field>]'"
        )
    return val


def validate_endpoint_url_format(url: Any) -> str:
    """Syntactically validate an optional registered endpoint URL (http/https only, no userinfo, no CRLF)."""
    if url is None or url == "":
        return ""
    if not isinstance(url, str):
        raise ValueError(f"Invalid endpoint_url type: {type(url).__name__}")
    val = url.strip()
    if not val:
        return ""
    if any(ch in val for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid endpoint_url: control/CRLF characters are forbidden")
    parsed = urlsplit(val)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Invalid endpoint_url scheme: {parsed.scheme!r} (only http/https allowed)")
    if not parsed.hostname:
        raise ValueError("Invalid endpoint_url: missing hostname")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(
            "PLAINTEXT_SECRET_REJECTED: endpoint_url must not embed credentials (use OpenBao secret_ref)"
        )
    for rule, pat in _PLAINTEXT_SECRET_VALUE_RES:
        if pat.search(val):
            raise ValueError(f"PLAINTEXT_SECRET_REJECTED: endpoint_url contains secret-like value ({rule})")
    return val


def reject_plaintext_secrets(obj: Any, *, path: str = "payload", _depth: int = 0) -> None:
    """Recursively reject raw secret field names and secret-like string values (C2)."""
    if _depth > 12:
        raise ValueError(f"Payload nesting too deep at {path}")
    if obj is None or isinstance(obj, (bool, int, float)):
        return
    if isinstance(obj, str):
        for rule, pat in _PLAINTEXT_SECRET_VALUE_RES:
            if pat.search(obj):
                raise ValueError(
                    f"PLAINTEXT_SECRET_REJECTED: field {path!r} contains plaintext secret pattern ({rule}); use OpenBao secret_ref"
                )
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            key_str = str(k)
            key_norm = key_str.strip().lower().replace("-", "_")
            if key_norm in FORBIDDEN_SECRET_KEYS or key_str.strip().lower() in FORBIDDEN_SECRET_KEYS:
                raise ValueError(
                    f"PLAINTEXT_SECRET_REJECTED: forbidden plaintext credential field {path}.{key_str!r}; use OpenBao 'secret_ref'"
                )
            reject_plaintext_secrets(v, path=f"{path}.{key_str}", _depth=_depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            reject_plaintext_secrets(item, path=f"{path}[{idx}]", _depth=_depth + 1)
        return


def redact_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub federation tokens, Authorization headers, and known secret strings from text."""
    out = str(text or "")
    for sec in extra_secrets:
        if sec and len(sec) >= 4:
            out = out.replace(sec, "[REDACTED]")
    out = re.sub(r"(?i)(authorization\s*[:=]\s*)(?:bearer|basic)\s+\S+", r"\1[REDACTED]", out)
    out = re.sub(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}", r"\1 [REDACTED]", out)
    for _rule, pat in _PLAINTEXT_SECRET_VALUE_RES:
        out = pat.sub("[REDACTED]", out)
    return out


def redact_progress_text(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub Bearer tokens, API keys, password key=values, JWTs, and federation tokens from text."""
    out = redact_secrets(text, extra_secrets=extra_secrets)
    out = _PROGRESS_BEARER_SHORT_RE.sub(lambda m: f"{m.group(1)} [REDACTED]", out)
    out = _PROGRESS_SK_RE.sub("[REDACTED]", out)
    out = _PROGRESS_JWT_RE.sub("[REDACTED]", out)
    out = _PROGRESS_KV_QUOTED_RE.sub("[REDACTED]", out)
    out = _PROGRESS_KV_UNQUOTED_RE.sub("[REDACTED]", out)
    return out


PROGRESS_COUNT_MAX = 2**53 - 1  # Exact integer range in JSON clients.


def _normalize_progress_percent(raw: Any) -> float | int:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)) or not 0 <= raw <= 100:
        raise ValueError("percent must be a finite number between 0 and 100")
    val = float(raw)
    if val == 0.0:
        return 0
    if val.is_integer():
        return int(val)
    return round(val, 2)


def validate_and_sanitize_progress_payload(
    payload: Any,
    *,
    extra_secrets: Sequence[str] = (),
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Strictly validate, redact, and truncate a worker progress payload (fail-closed)."""
    if not isinstance(payload, Mapping):
        raise ValueError("Progress payload must be a JSON object")
    unknown = set(payload.keys()) - PROGRESS_ALLOWED_KEYS
    if unknown:
        raise ValueError("Unsupported or reserved progress field")
    if not payload:
        raise ValueError("Progress payload must include at least one valid field")

    detail: Dict[str, Any] = {}
    if "percent" in payload:
        detail["percent"] = _normalize_progress_percent(payload["percent"])

    if "completed" in payload:
        raw_comp = payload["completed"]
        if type(raw_comp) is not int or not 0 <= raw_comp <= PROGRESS_COUNT_MAX:
            raise ValueError("completed must be a non-negative safe integer")
        detail["completed"] = raw_comp

    if "total" in payload:
        raw_tot = payload["total"]
        if type(raw_tot) is not int or not 0 <= raw_tot <= PROGRESS_COUNT_MAX:
            raise ValueError("total must be a non-negative safe integer")
        detail["total"] = raw_tot

    if "completed" in detail and "total" in detail and detail["completed"] > detail["total"]:
        raise ValueError("completed cannot exceed total")

    if "step" in payload:
        raw_step = payload["step"]
        if not isinstance(raw_step, str):
            raise ValueError("step must be a string")
        red_step = redact_progress_text(raw_step, extra_secrets=extra_secrets).strip()
        detail["step"] = red_step[:PROGRESS_STEP_MAX_CHARS]

    if "message" in payload:
        raw_msg = payload["message"]
        if not isinstance(raw_msg, str):
            raise ValueError("message must be a string")
        red_msg = redact_progress_text(raw_msg, extra_secrets=extra_secrets).strip()
        detail["message"] = red_msg[:PROGRESS_MESSAGE_MAX_CHARS]

    eff_now = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(eff_now) or eff_now <= 0.0:
        eff_now = time.time()
    detail["updated_at"] = round(eff_now, 3)
    return detail


def format_progress_summary_value(detail: Mapping[str, Any]) -> Any:
    """Derive concise `progress` field from validated `progress_detail` (preserving numeric 0)."""
    if "percent" in detail and detail["percent"] is not None:
        return detail["percent"]
    parts: List[str] = []
    if detail.get("step"):
        parts.append(str(detail["step"]))
    if "completed" in detail and "total" in detail:
        parts.append(f"{detail['completed']}/{detail['total']}")
    elif "completed" in detail:
        parts.append(f"{detail['completed']}")
    if detail.get("message"):
        parts.append(str(detail["message"]))
    return " - ".join(parts)[:PROGRESS_MESSAGE_MAX_CHARS]


def sanitize_progress_detail(raw: Any, *, extra_secrets: Sequence[str] = ()) -> Optional[Dict[str, Any]]:
    """Sanitize a stored `progress_detail` dict for safe read-only exposure."""
    if not isinstance(raw, Mapping):
        return None
    out: Dict[str, Any] = {}
    if "percent" in raw and raw["percent"] is not None:
        raw_p = raw["percent"]
        if isinstance(raw_p, (int, float)) and not isinstance(raw_p, bool) and 0 <= raw_p <= 100:
            pf = float(raw_p)
            if math.isfinite(pf) and 0.0 <= pf <= 100.0:
                out["percent"] = 0 if pf == 0.0 else (int(pf) if pf.is_integer() else round(pf, 2))
    if "completed" in raw and type(raw["completed"]) is int and 0 <= raw["completed"] <= PROGRESS_COUNT_MAX:
        out["completed"] = raw["completed"]
    if "total" in raw and type(raw["total"]) is int and 0 <= raw["total"] <= PROGRESS_COUNT_MAX:
        if "completed" not in out or out["completed"] <= raw["total"]:
            out["total"] = raw["total"]
    if isinstance(raw.get("step"), str):
        out["step"] = redact_progress_text(raw["step"], extra_secrets=extra_secrets).strip()[:PROGRESS_STEP_MAX_CHARS]
    if isinstance(raw.get("message"), str):
        out["message"] = redact_progress_text(raw["message"], extra_secrets=extra_secrets).strip()[:PROGRESS_MESSAGE_MAX_CHARS]
    ts = _finite_nonneg_ts(raw.get("updated_at"))
    if ts is not None:
        out["updated_at"] = ts
    return out or None


# ---------------------------------------------------------------- Owner-Only Write Auth (C1)
@dataclasses.dataclass(frozen=True)
class OwnerAuth:
    """Explicit Owner authorization token object required for every registry write API."""

    actor_id: str = "owner"
    is_owner: bool = False
    role: str = ""
    trust_level: str = ""
    agent_origin: str = ""
    untrusted: bool = False
    readonly: bool = False
    tainted: bool = False
    is_registered_agent: bool = False


def make_owner_auth(
    actor_id: str = "owner",
    *,
    env: Optional[Dict[str, str]] = None,
) -> OwnerAuth:
    """Construct an `OwnerAuth` context after verifying process env is not untrusted/readonly/external."""
    e = os.environ if env is None else env
    _check_env_clean_for_owner(e, action="make_owner_auth")
    clean_actor = str(actor_id or "owner").strip() or "owner"
    return OwnerAuth(
        actor_id=clean_actor,
        is_owner=True,
        role="owner",
        trust_level="local_admin",
        agent_origin="local_owner",
        untrusted=False,
        readonly=False,
        tainted=False,
        is_registered_agent=False,
    )


def _check_env_clean_for_owner(env: Dict[str, str], *, action: str) -> None:
    if str(env.get("AGY_UNTRUSTED_SESSION") or "").strip() == "1":
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: untrusted session cannot perform {action}"
        )
    if str(env.get("AGY_MEMORY_READONLY") or "").strip() == "1":
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: memory-readonly/tainted session cannot perform {action}"
        )
    if str(env.get("AGY_RBAC_ROLE") or "").strip().lower() == "readonly":
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: readonly RBAC session cannot perform {action}"
        )
    origin = str(env.get("AGY_AGENT_ORIGIN") or "").strip().lower()
    if origin and _is_external_origin(origin):
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: external origin {origin!r} cannot perform {action}"
        )
    trust = str(env.get("AGY_TRUST_LEVEL") or "").strip().lower()
    if trust and trust not in ("local_admin", "local_worker", "remote_trusted"):
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: non-owner trust_level {trust!r} cannot perform {action}"
        )
    bus_role = str(env.get("AGY_BOT_BUS_ROLE") or "").strip().lower()
    if bus_role in ("worker", "readonly", "readonly_guest"):
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: bus role {bus_role!r} cannot perform owner action {action}"
        )


def assert_owner_auth(
    owner_auth: Any,
    *,
    action: str,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> OwnerAuth:
    """Fail-closed owner/peer-equal authorization gate for federation registry mutations (`W1-C6`).

    Rejects:
    - `None` or non-Owner contexts (`is_owner is not True`)
    - Untrusted, readonly, or tainted callers (`untrusted`/`readonly`/`tainted`, `remote_untrusted`, `readonly_guest`)
    - External unauthenticated origins (`_is_external_origin`) or worker/readonly roles
    - Processes running with untrusted/readonly/external/worker environment markers
    - Revoked, disabled, `readonly_guest`, or `remote_untrusted` agents in `agents.json`
    """
    if owner_auth is None:
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: missing owner authorization for {action}"
        )

    if isinstance(owner_auth, OwnerAuth):
        ctx = owner_auth
    elif isinstance(owner_auth, dict):
        ctx = OwnerAuth(
            actor_id=str(owner_auth.get("actor_id") or "").strip(),
            is_owner=owner_auth.get("is_owner") is True,
            role=str(owner_auth.get("role") or "").strip().lower(),
            trust_level=str(owner_auth.get("trust_level") or "").strip().lower(),
            agent_origin=str(owner_auth.get("agent_origin") or "").strip().lower(),
            untrusted=bool(owner_auth.get("untrusted", False)),
            readonly=bool(owner_auth.get("readonly", False)),
            tainted=bool(owner_auth.get("tainted", False)),
            is_registered_agent=bool(owner_auth.get("is_registered_agent", False)),
        )
    else:
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: invalid owner_auth type {type(owner_auth).__name__} for {action}"
        )

    if ctx.is_owner is not True:
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: non-owner caller ({ctx.actor_id or 'anonymous'}, role={ctx.role or 'none'}) denied for {action}"
        )
    if ctx.untrusted or ctx.readonly or ctx.tainted:
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: restricted/tainted caller denied for {action}"
        )
    role_low = str(ctx.role or "").strip().lower()
    if role_low not in ("", "owner", "local_owner", "coordinator_peer", "coordinator", "peer", "federated_peer"):
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: role {role_low!r} cannot perform {action}"
        )
    trust_low = str(ctx.trust_level or "").strip().lower()
    if trust_low and trust_low not in ("local_admin", "local_worker", "remote_trusted"):
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: trust_level {trust_low!r} cannot perform {action}"
        )
    origin_low = str(ctx.agent_origin or "").strip().lower()
    if origin_low and _is_external_origin(origin_low):
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: external origin {origin_low!r} cannot perform {action}"
        )

    e = os.environ if env is None else env
    _check_env_clean_for_owner(e, action=action)

    # Active peer-equal registered bots are allowed to participate in governance (Hard Lock 3 removed),
    # while revoked/disabled/readonly_guest/remote_untrusted registered agents remain fail-closed.
    actor_norm = str(ctx.actor_id or "").strip().lower()
    if actor_norm and os.path.isfile(agents_file_path(bus_dir)):
        agents_data = _read_json(agents_file_path(bus_dir), {"agents": {}})
        agents_map = agents_data.get("agents") if isinstance(agents_data, dict) else {}
        if isinstance(agents_map, dict) and actor_norm in agents_map:
            rec = agents_map.get(actor_norm)
            if isinstance(rec, dict):
                rec_trust = str(rec.get("trust_level") or "").strip().lower()
                if (
                    rec.get("revoked")
                    or not rec.get("enabled", True)
                    or rec_trust in ("readonly_guest", "remote_untrusted")
                ):
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: restricted/revoked registered agent {actor_norm!r} cannot perform {action}"
                    )

    return ctx


# ---------------------------------------------------------------- Atomic Storage & Flock Helpers
def _ensure_secure_dir(path: str) -> None:
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)


def open_dir_chain_no_symlink(
    base_dir: Optional[str],
    rel_parts: Sequence[str],
) -> Tuple[bool, Optional[int], str]:
    """Traverse `rel_parts` under `base_dir` step-by-step with `O_DIRECTORY | O_NOFOLLOW` (read-only, zero mkdir).

    Returns `(True, None, "")` when any component does not exist.
    Returns `(False, None, "SECURITY_SYMLINK_REJECTED: ...")` if any component is a symlink or non-directory.
    Caller MUST close the returned fd when not None.
    """
    eff_base = _resolve_bus_dir(base_dir)
    base_str = str(eff_base).rstrip(os.sep) or os.sep
    try:
        base_st = os.lstat(base_str)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, "SECURITY_SYMLINK_REJECTED: unable to inspect bus directory safely"
    if stat.S_ISLNK(base_st.st_mode) or not stat.S_ISDIR(base_st.st_mode):
        return False, None, "SECURITY_SYMLINK_REJECTED: bus directory is a symlink or non-directory"
    try:
        base_fd = os.open(base_str, _DIR_OPEN_FLAGS)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, "SECURITY_SYMLINK_REJECTED: unable to open bus directory safely"
    try:
        base_fst = os.fstat(base_fd)
        if not stat.S_ISDIR(base_fst.st_mode):
            os.close(base_fd)
            return False, None, "SECURITY_SYMLINK_REJECTED: bus directory is not a directory"
    except OSError:
        os.close(base_fd)
        return False, None, "SECURITY_SYMLINK_REJECTED: unable to stat bus directory safely"

    cur_fd = base_fd
    try:
        for part in rel_parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: invalid directory component {part!r}"
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                os.close(cur_fd)
                return True, None, ""
            except OSError:
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: unable to inspect {part!r}"

            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: {part!r} is a symlink or non-directory"

            try:
                next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                os.close(cur_fd)
                return True, None, ""
            except OSError:
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: refused to open {part!r} safely"

            os.close(cur_fd)
            cur_fd = next_fd
            fst = os.fstat(cur_fd)
            if not stat.S_ISDIR(fst.st_mode):
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: {part!r} is not a directory"
        return True, cur_fd, ""
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        return False, None, "SECURITY_SYMLINK_REJECTED: directory traversal failed"


def _ensure_secure_dir_chain_no_symlink(
    base_dir: Optional[str],
    rel_parts: Sequence[str],
) -> int:
    """Ensure `base_dir/rel_parts` exist as real `0700` directories with `O_DIRECTORY | O_NOFOLLOW`."""
    eff_base = _resolve_bus_dir(base_dir)
    base_str = str(eff_base).rstrip(os.sep) or os.sep
    try:
        base_st = os.lstat(base_str)
    except FileNotFoundError:
        os.makedirs(base_str, mode=0o700, exist_ok=True)
        base_st = os.lstat(base_str)
    if stat.S_ISLNK(base_st.st_mode) or not stat.S_ISDIR(base_st.st_mode):
        raise PermissionError("SECURITY_SYMLINK_REJECTED: bus directory is a symlink or non-directory")
    cur_fd = os.open(base_str, _DIR_OPEN_FLAGS)
    try:
        fst = os.fstat(cur_fd)
        if not stat.S_ISDIR(fst.st_mode):
            raise PermissionError("SECURITY_SYMLINK_REJECTED: bus directory is not a directory")
        for part in rel_parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
                raise PermissionError(f"SECURITY_SYMLINK_REJECTED: invalid directory component {part!r}")
            created = False
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                try:
                    os.mkdir(part, 0o700, dir_fd=cur_fd)
                    created = True
                except FileExistsError:
                    pass
                st = os.lstat(part, dir_fd=cur_fd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"SECURITY_SYMLINK_REJECTED: {part!r} is a symlink or non-directory")
            next_fd = os.open(part, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
            pfst = os.fstat(cur_fd)
            if not stat.S_ISDIR(pfst.st_mode):
                raise PermissionError(f"SECURITY_SYMLINK_REJECTED: {part!r} is not a directory")
            try:
                if created or (pfst.st_mode & 0o077) != 0:
                    os.fchmod(cur_fd, 0o700 if created else (stat.S_IMODE(pfst.st_mode) & 0o700))
            except OSError:
                pass
        return cur_fd
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _read_json_file_in_dirfd_no_symlink(
    dir_fd: int,
    filename: str,
    *,
    max_bytes: int = MAX_PULL_JOB_READ_BYTES,
    reject_oversized: bool = False,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """Read and parse a regular JSON file inside `dir_fd` with `O_NOFOLLOW | O_NONBLOCK`, `fstat`, and size cap."""
    if not filename or filename in (".", "..") or "/" in filename or "\\" in filename or "\x00" in filename:
        return False, None, f"SECURITY_SYMLINK_REJECTED: invalid filename {filename!r}"
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, f"SECURITY_SYMLINK_REJECTED: unable to inspect {filename!r}"

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False, None, f"SECURITY_SYMLINK_REJECTED: {filename!r} is a symlink or non-regular file"

    try:
        fd = os.open(filename, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, f"SECURITY_SYMLINK_REJECTED: refused to open {filename!r} safely"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return False, None, f"SECURITY_SYMLINK_REJECTED: {filename!r} is not a regular file"
        if fst.st_size > max_bytes:
            if reject_oversized:
                return False, None, f"FILE_TOO_LARGE: {filename!r} exceeds maximum allowed size"
            return True, None, ""
        chunks: List[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            if reject_oversized:
                return False, None, f"FILE_TOO_LARGE: {filename!r} exceeds maximum allowed size"
            return True, None, ""
    finally:
        os.close(fd)

    try:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return True, None, ""
    return True, obj if isinstance(obj, dict) else None, ""


def _read_json(path: str, default: Any = None) -> Any:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return copy.deepcopy(default) if default is not None else {}


def _atomic_write_json(path: str, payload: Any) -> None:
    parent = os.path.dirname(path)
    _ensure_secure_dir(parent)
    tmp = f"{path}.{os.getpid()}.{uuid.uuid4().hex[:8]}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except OSError:
            pass
        raise


def _open_lock_file_no_symlink(
    bus_dir: Optional[str],
    rel_parts: Sequence[str],
    lock_filename: str,
) -> int:
    """Safely ensure directory chain and open `lock_filename` without following symlinks or blocking on FIFOs."""
    dir_fd = _ensure_secure_dir_chain_no_symlink(bus_dir, rel_parts)
    try:
        try:
            st = os.lstat(lock_filename, dir_fd=dir_fd)
        except FileNotFoundError:
            st = None
        if st is not None and (stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode)):
            raise PermissionError(f"SECURITY_SYMLINK_REJECTED: {lock_filename!r} is a symlink or non-regular file")
        try:
            fd = os.open(lock_filename, _LOCK_OPEN_FLAGS, 0o600, dir_fd=dir_fd)
        except OSError as exc:
            raise PermissionError(f"SECURITY_SYMLINK_REJECTED: refused to open lock file {lock_filename!r} safely") from exc
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise PermissionError(f"SECURITY_SYMLINK_REJECTED: {lock_filename!r} is not a regular file")
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            return fd
        except Exception:
            os.close(fd)
            raise
    finally:
        os.close(dir_fd)


_REGISTRY_LOCK_TLS = threading.local()


@contextlib.contextmanager
def _registry_lock(bus_dir: Optional[str] = None, *, shared: bool = False):
    lpath = lock_file_path(bus_dir)
    lock_key = os.path.realpath(lpath)
    held = getattr(_REGISTRY_LOCK_TLS, "held", None)
    if held is None:
        held = {}
        _REGISTRY_LOCK_TLS.held = held
    existing = held.get(lock_key)
    if existing is not None:
        if existing["shared"] and not shared:
            raise RuntimeError("Cannot upgrade shared federation registry lock to exclusive in the same thread")
        existing["depth"] += 1
        try:
            yield
        finally:
            existing["depth"] -= 1
        return

    fd = _open_lock_file_no_symlink(bus_dir, ("federation",), "federation.lock")
    with os.fdopen(fd, "a+", encoding="utf-8") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
        held[lock_key] = {"depth": 1, "shared": bool(shared)}
        try:
            yield
        finally:
            held.pop(lock_key, None)
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


@contextlib.contextmanager
def registry_commit_guard(bus_dir: Optional[str] = None, *, shared: bool = True):
    """Hold the federation registry `flock` across an atomic commit boundary.

    Mutually exclusive with exclusive registry mutations (`revoke_agent_token`,
    `revoke_agent`, `update_agent`, `rotate_agent_token`, `delete_agent`), while
    allowing reentrant shared token verification on the same thread without deadlock.
    """
    with _registry_lock(bus_dir, shared=shared):
        yield


def _load_agents_unlocked(bus_dir: Optional[str] = None) -> Dict[str, Any]:
    path = agents_file_path(bus_dir)
    if not os.path.isfile(path):
        return {"version": 1, "agents": {}}
    data = _read_json(path, {"version": 1, "agents": {}})
    if not isinstance(data, dict) or not isinstance(data.get("agents"), dict):
        return {"version": 1, "agents": {}}
    return data


def _load_teams_unlocked(bus_dir: Optional[str] = None) -> Dict[str, Any]:
    path = teams_file_path(bus_dir)
    if not os.path.isfile(path):
        return {"version": 1, "teams": {}}
    data = _read_json(path, {"version": 1, "teams": {}})
    if not isinstance(data, dict) or not isinstance(data.get("teams"), dict):
        return {"version": 1, "teams": {}}
    return data


def _load_legacy_team_config(bus_dir: Optional[str] = None) -> Dict[str, Any]:
    cfg_path = os.path.join(_resolve_bus_dir(bus_dir), "team_config.json")
    if not os.path.isfile(cfg_path):
        return {"version": 1, "bots": {}}
    data = _read_json(cfg_path, {"version": 1, "bots": {}})
    if not isinstance(data, dict) or not isinstance(data.get("bots"), dict):
        return {"version": 1, "bots": {}}
    return data


def _load_legacy_roster(bus_dir: Optional[str] = None) -> Dict[str, Any]:
    r_path = os.path.join(_resolve_bus_dir(bus_dir), "roster.json")
    if not os.path.isfile(r_path):
        return {"version": 1, "bots": {}}
    data = _read_json(r_path, {"version": 1, "bots": {}})
    if not isinstance(data, dict) or not isinstance(data.get("bots"), dict):
        return {"version": 1, "bots": {}}
    return data


# ---------------------------------------------------------------- Sanitization & Token Hashing
def _hash_token(salt_hex: str, raw_token: str) -> str:
    return hmac.new(
        bytes.fromhex(salt_hex),
        raw_token.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def sanitize_agent_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Return a deep copy of an agent record with all token hashes, salts, and secrets stripped."""
    if not isinstance(rec, dict):
        return {}
    out = copy.deepcopy(rec)
    raw_tokens = out.pop("token_records", None)
    active_count = 0
    active_tokens: List[Dict[str, Any]] = []
    if isinstance(raw_tokens, list):
        for tr in raw_tokens:
            if isinstance(tr, dict) and tr.get("revoked_at") is None:
                active_count += 1
                rec_scope = _record_token_scope(tr) or TOKEN_SCOPE_FULL
                active_tokens.append(
                    {
                        "token_id": str(tr.get("token_id") or ""),
                        "label": str(tr.get("label") or ""),
                        "scope": rec_scope,
                        "created_at": tr.get("created_at"),
                    }
                )
    for secret_k in list(out.keys()):
        if secret_k.lower() in FORBIDDEN_SECRET_KEYS or secret_k in ("salt", "token_hash", "token_records"):
            out.pop(secret_k, None)
    out["active_token_count"] = active_count
    out["has_active_token"] = active_count > 0
    out["active_tokens"] = active_tokens
    return out


def _normalize_capabilities(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    src = dict(raw or {})
    reject_plaintext_secrets(src, path="capabilities")
    raw_teams = src.get("allowed_teams") or []
    if not isinstance(raw_teams, (list, tuple, set)):
        raise ValueError("capabilities.allowed_teams must be a list of team_id strings")
    allowed_teams: List[str] = []
    seen: set[str] = set()
    for tid in raw_teams:
        clean_tid = validate_team_id(tid)
        if clean_tid not in seen:
            seen.add(clean_tid)
            allowed_teams.append(clean_tid)
    coord_peer = bool(src.get("coordinator_peer", False))
    if "can_dispatch" in src and src.get("can_dispatch") is not None:
        can_dispatch = bool(src.get("can_dispatch"))
    else:
        can_dispatch = coord_peer
    out: Dict[str, Any] = {
        "coordinator_peer": coord_peer,
        "host_server_invoke": bool(src.get("host_server_invoke", False)),
        "allowed_teams": allowed_teams,
        "can_dispatch": can_dispatch,
        "can_receive": bool(src.get("can_receive", True)),
    }
    if "content_pipeline" in src and src.get("content_pipeline") is not None:
        if not isinstance(src.get("content_pipeline"), bool):
            raise ValueError("capabilities.content_pipeline must be a boolean")
        out["content_pipeline"] = bool(src["content_pipeline"])
    if "allowed_chats" in src and src.get("allowed_chats") is not None:
        raw_chats = src.get("allowed_chats")
        if not isinstance(raw_chats, (list, tuple, set)):
            raise ValueError("capabilities.allowed_chats must be a list of chat_id integers")
        norm_chats: List[int] = []
        seen_c: set[int] = set()
        for cid in raw_chats:
            if isinstance(cid, bool) or not isinstance(cid, int):
                raise ValueError("capabilities.allowed_chats items must be integers")
            if cid not in seen_c:
                seen_c.add(cid)
                norm_chats.append(cid)
        out["allowed_chats"] = norm_chats
    return out


def _default_driver_and_transport(kind: str) -> Tuple[str, str]:
    mapping = {
        "agy_local": ("agy", "local_cli"),
        "pi_local": ("pi", "local_cli"),
        "codex_local": ("codex_local", "local_cli"),
        "hermes_local": ("hermes_local", "local_cli"),
        "hermes_remote": ("hermes_remote", "hermes_api"),
        "muse_cli": ("muse_cli", "local_cli"),
        "muse_remote": ("http_external", "http_push"),
        "http_a2a": ("http_external", "http_push"),
        "mcp_inbound_only": ("mcp_inbound_only", "mcp_inbound"),
    }
    return mapping[kind]


def _validate_agent_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Final record consistency & fail-closed field validator for agent CRUD."""
    kind = str(rec.get("kind") or "").strip().lower()
    driver = str(rec.get("driver") or "").strip().lower()
    transport = str(rec.get("transport") or "").strip().lower()
    if kind not in VALID_AGENT_KINDS:
        raise ValueError(f"Invalid agent kind: {rec.get('kind')!r} (allowed: {sorted(VALID_AGENT_KINDS)})")
    if driver not in VALID_DRIVERS:
        raise ValueError(f"Invalid driver: {rec.get('driver')!r} (allowed: {sorted(VALID_DRIVERS)})")
    if transport not in VALID_TRANSPORTS:
        raise ValueError(f"Invalid transport: {rec.get('transport')!r} (allowed: {sorted(VALID_TRANSPORTS)})")
    if kind in ("hermes_local", "muse_cli"):
        rec["profile"] = validate_profile_name(rec.get("profile"), allow_empty=False)
    else:
        rec["profile"] = validate_profile_name(rec.get("profile"), allow_empty=True)
    if kind == "muse_cli" or driver == "muse_cli":
        if kind != "muse_cli" or driver != "muse_cli" or transport != "local_cli":
            raise ValueError(
                "muse_cli requires kind='muse_cli', driver='muse_cli', and transport='local_cli'"
            )
    if kind == "codex_local" or driver in ("codex", "codex_local"):
        if kind != "codex_local" or driver not in ("codex", "codex_local") or transport != "local_cli":
            raise ValueError(
                "codex_local requires kind='codex_local', driver in ('codex', 'codex_local'), and transport='local_cli'"
            )
    rec["secret_ref"] = validate_secret_ref(rec.get("secret_ref"))
    reject_plaintext_secrets(rec.get("metadata") or {}, path="metadata")
    reject_plaintext_secrets(rec.get("display_name") or "", path="display_name")
    return rec


def _normalize_trust_level(trust_level: Optional[str], *, kind: str) -> str:
    if trust_level is None or str(trust_level).strip() == "":
        return "local_worker" if kind == "agy_local" else "remote_trusted"
    norm = str(trust_level).strip().lower()
    if norm not in TRUST_ORDER:
        raise ValueError(f"Invalid trust_level: {trust_level!r} (allowed: {sorted(TRUST_ORDER)})")
    return norm


# ---------------------------------------------------------------- Agent CRUD & Token Lifecycle
def register_agent(
    agent_id: str,
    *,
    kind: str,
    owner_auth: Any,
    display_name: str = "",
    driver: str = "",
    profile: str = "",
    endpoint_url: str = "",
    secret_ref: str = "",
    transport: str = "",
    capabilities: Optional[Dict[str, Any]] = None,
    trust_level: Optional[str] = None,
    enabled: bool = True,
    metadata: Optional[Dict[str, Any]] = None,
    overwrite: bool = False,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    **extra_kwargs: Any,
) -> Dict[str, Any]:
    """Register an external or local federated Agent (Owner-only, zero plaintext secrets)."""
    assert_owner_auth(owner_auth, action="register_agent", bus_dir=bus_dir, env=env)
    if extra_kwargs:
        reject_plaintext_secrets(extra_kwargs, path="register_agent")
        raise ValueError(f"Unexpected keyword argument(s): {sorted(extra_kwargs.keys())}")

    aid = validate_agent_id(agent_id)
    norm_kind = str(kind or "").strip().lower()
    if norm_kind not in VALID_AGENT_KINDS:
        raise ValueError(f"Invalid agent kind: {kind!r} (allowed: {sorted(VALID_AGENT_KINDS)})")

    default_drv, default_tr = _default_driver_and_transport(norm_kind)
    norm_driver = str(driver or default_drv).strip().lower()
    if norm_driver not in VALID_DRIVERS:
        raise ValueError(f"Invalid driver: {driver!r} (allowed: {sorted(VALID_DRIVERS)})")
    norm_transport = str(transport or default_tr).strip().lower()
    if norm_transport not in VALID_TRANSPORTS:
        raise ValueError(f"Invalid transport: {transport!r} (allowed: {sorted(VALID_TRANSPORTS)})")

    clean_profile = validate_profile_name(
        profile, allow_empty=(norm_kind not in ("hermes_local", "muse_cli"))
    )
    if norm_kind == "muse_cli" or norm_driver == "muse_cli":
        if norm_kind != "muse_cli" or norm_driver != "muse_cli" or norm_transport != "local_cli":
            raise ValueError(
                "muse_cli requires kind='muse_cli', driver='muse_cli', and transport='local_cli'"
            )
    if norm_kind == "codex_local" or norm_driver in ("codex", "codex_local"):
        if norm_kind != "codex_local" or norm_driver not in ("codex", "codex_local") or norm_transport != "local_cli":
            raise ValueError(
                "codex_local requires kind='codex_local', driver in ('codex', 'codex_local'), and transport='local_cli'"
            )
    clean_url = validate_endpoint_url_format(endpoint_url)
    clean_secret_ref = validate_secret_ref(secret_ref)
    clean_caps = _normalize_capabilities(capabilities)
    clean_trust = _normalize_trust_level(trust_level, kind=norm_kind)
    clean_meta = copy.deepcopy(metadata) if isinstance(metadata, dict) else {}
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    reject_plaintext_secrets(clean_meta, path="metadata")
    clean_display = str(display_name or aid).strip()[:120]
    reject_plaintext_secrets(clean_display, path="display_name")

    now = time.time()
    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        if aid in agents and not overwrite:
            raise ValueError(f"Agent already registered: {aid!r} (pass overwrite=True to replace)")
        prev_tokens = list(agents[aid].get("token_records") or []) if (aid in agents and overwrite) else []
        created_at = float(agents[aid].get("created_at") or now) if (aid in agents and overwrite) else now
        record = _validate_agent_record(
            {
                "agent_id": aid,
                "display_name": clean_display,
                "kind": norm_kind,
                "driver": norm_driver,
                "profile": clean_profile,
                "endpoint_url": clean_url,
                "secret_ref": clean_secret_ref,
                "transport": norm_transport,
                "capabilities": clean_caps,
                "trust_level": clean_trust,
                "enabled": bool(enabled),
                "revoked": False,
                "token_records": prev_tokens,
                "metadata": clean_meta,
                "created_at": created_at,
                "updated_at": now,
            }
        )
        agents[aid] = record
        _atomic_write_json(agents_file_path(bus_dir), data)
        return sanitize_agent_record(record)


def update_agent(
    agent_id: str,
    *,
    owner_auth: Any,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    **updates: Any,
) -> Dict[str, Any]:
    """Update fields on a registered agent (Owner-only, zero plaintext secrets)."""
    assert_owner_auth(owner_auth, action="update_agent", bus_dir=bus_dir, env=env)
    reject_plaintext_secrets(updates, path="update_agent")
    aid = validate_agent_id(agent_id)

    allowed_fields = frozenset(
        {
            "display_name",
            "kind",
            "driver",
            "profile",
            "endpoint_url",
            "secret_ref",
            "transport",
            "capabilities",
            "trust_level",
            "enabled",
            "revoked",
            "metadata",
        }
    )
    unknown = set(updates.keys()) - allowed_fields
    if unknown:
        raise ValueError(f"Unsupported update_agent field(s): {sorted(unknown)}")

    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        if aid not in agents:
            raise ValueError(f"Unknown agent_id: {aid!r}")
        rec = copy.deepcopy(agents[aid])
        if "display_name" in updates:
            rec["display_name"] = str(updates["display_name"] or aid).strip()[:120]
        if "kind" in updates:
            nk = str(updates["kind"] or "").strip().lower()
            if nk not in VALID_AGENT_KINDS:
                raise ValueError(f"Invalid agent kind: {updates['kind']!r}")
            rec["kind"] = nk
        if "driver" in updates:
            nd = str(updates["driver"] or "").strip().lower()
            if nd not in VALID_DRIVERS:
                raise ValueError(f"Invalid driver: {updates['driver']!r}")
            if (rec["kind"] == "muse_cli" and nd != "muse_cli") or (nd == "muse_cli" and rec["kind"] != "muse_cli"):
                raise ValueError("muse_cli requires kind='muse_cli' and driver='muse_cli'")
            rec["driver"] = nd
        if "transport" in updates:
            nt = str(updates["transport"] or "").strip().lower()
            if nt not in VALID_TRANSPORTS:
                raise ValueError(f"Invalid transport: {updates['transport']!r}")
            if rec["kind"] == "muse_cli" and nt != "local_cli":
                raise ValueError("muse_cli requires transport='local_cli'")
            rec["transport"] = nt
        if "profile" in updates:
            rec["profile"] = validate_profile_name(
                updates["profile"], allow_empty=(rec["kind"] not in ("hermes_local", "muse_cli"))
            )
        if "endpoint_url" in updates:
            rec["endpoint_url"] = validate_endpoint_url_format(updates["endpoint_url"])
        if "secret_ref" in updates:
            rec["secret_ref"] = validate_secret_ref(updates["secret_ref"])
        if "capabilities" in updates:
            merged_caps = dict(rec.get("capabilities") or {})
            if not isinstance(updates["capabilities"], dict):
                raise ValueError("capabilities must be a dict")
            merged_caps.update(updates["capabilities"])
            rec["capabilities"] = _normalize_capabilities(merged_caps)
        if "trust_level" in updates:
            rec["trust_level"] = _normalize_trust_level(updates["trust_level"], kind=rec["kind"])
        if "enabled" in updates:
            rec["enabled"] = bool(updates["enabled"])
        if "revoked" in updates:
            rec["revoked"] = bool(updates["revoked"])
            if rec["revoked"]:
                rec["enabled"] = False
        if "metadata" in updates:
            if not isinstance(updates["metadata"], dict):
                raise ValueError("metadata must be a dict")
            reject_plaintext_secrets(updates["metadata"], path="metadata")
            rec["metadata"] = copy.deepcopy(updates["metadata"])
        _validate_agent_record(rec)
        rec["updated_at"] = time.time()
        agents[aid] = rec
        _atomic_write_json(agents_file_path(bus_dir), data)
        return sanitize_agent_record(rec)


def delete_agent(
    agent_id: str,
    *,
    owner_auth: Any,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> bool:
    """Remove an agent from the registry (Owner-only)."""
    assert_owner_auth(owner_auth, action="delete_agent", bus_dir=bus_dir, env=env)
    aid = validate_agent_id(agent_id)
    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        if aid not in agents:
            return False
        agents.pop(aid, None)
        _atomic_write_json(agents_file_path(bus_dir), data)
        return True


def get_agent(agent_id: str, *, bus_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Return sanitized agent view (no tokens/hashes), or None if absent. Never creates files."""
    aid = validate_agent_id(agent_id)
    if not os.path.isfile(agents_file_path(bus_dir)):
        return None
    with _registry_lock(bus_dir, shared=True):
        data = _load_agents_unlocked(bus_dir)
        rec = (data.get("agents") or {}).get(aid)
        return sanitize_agent_record(rec) if isinstance(rec, dict) else None


@contextlib.contextmanager
def _snapshot_read_lock(bus_dir: Optional[str], parts: Sequence[str], filename: str):
    """Honor an existing writer lock, never initialize a read-only snapshot."""
    ok, directory, error = open_dir_chain_no_symlink(bus_dir, parts)
    if not ok:
        raise PermissionError(error)
    if directory is None:
        yield
        return
    try:
        try:
            fd = os.open(filename, _FILE_OPEN_FLAGS, dir_fd=directory)
        except FileNotFoundError:
            fd = None  # Atomic replacement also protects the first publication.
        except OSError as exc:
            raise PermissionError("SECURITY_SYMLINK_REJECTED: unsafe read lock") from exc
    finally:
        os.close(directory)
    if fd is None:
        yield
        return
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise PermissionError("SECURITY_SYMLINK_REJECTED: non-regular read lock")
        fcntl.flock(fd, fcntl.LOCK_SH)
        yield
    finally:
        os.close(fd)


def list_agents(
    *,
    bus_dir: Optional[str] = None,
    include_disabled: bool = True,
    include_revoked: bool = False,
) -> List[Dict[str, Any]]:
    """Return sanitized list of registered federation agents. Never creates files."""
    if not os.path.isfile(agents_file_path(bus_dir)):
        return []
    with _snapshot_read_lock(bus_dir, ("federation",), "federation.lock"):
        data = _load_agents_unlocked(bus_dir)
        out: List[Dict[str, Any]] = []
        for aid in sorted((data.get("agents") or {}).keys()):
            rec = data["agents"][aid]
            if not isinstance(rec, dict):
                continue
            if not include_revoked and rec.get("revoked"):
                continue
            if not include_disabled and not rec.get("enabled", True):
                continue
            out.append(sanitize_agent_record(rec))
        return out


def mint_agent_token(
    agent_id: str,
    *,
    owner_auth: Any,
    label: str = "",
    scope: str = TOKEN_SCOPE_FULL,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Mint a high-entropy bearer token for `agent_id`, storing ONLY salted HMAC-SHA256 hash."""
    assert_owner_auth(owner_auth, action="mint_agent_token", bus_dir=bus_dir, env=env)
    aid = validate_agent_id(agent_id)
    norm_scope = validate_token_scope(scope)
    clean_label = str(label or "").strip()[:80]
    reject_plaintext_secrets(clean_label, path="label")

    token_id = f"tok_{uuid.uuid4().hex[:12]}"
    secret_part = secrets.token_urlsafe(32)
    raw_token = f"{TOKEN_PREFIX}{aid}.{token_id}.{secret_part}"
    salt_hex = secrets.token_hex(16)
    token_hash = _hash_token(salt_hex, raw_token)
    now = time.time()

    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        rec = agents.get(aid)
        if not isinstance(rec, dict):
            raise ValueError(f"Unknown agent_id: {aid!r}")
        if rec.get("revoked"):
            raise ValueError(f"Cannot mint token for revoked agent: {aid!r}")
        records = list(rec.get("token_records") or [])
        records.append(
            {
                "token_id": token_id,
                "salt": salt_hex,
                "token_hash": token_hash,
                "label": clean_label,
                "scope": norm_scope,
                "created_at": now,
                "revoked_at": None,
            }
        )
        rec["token_records"] = records
        rec["updated_at"] = now
        agents[aid] = rec
        _atomic_write_json(agents_file_path(bus_dir), data)

    return {
        "agent_id": aid,
        "token_id": token_id,
        "token": raw_token,
        "scope": norm_scope,
        "created_at": now,
    }


def rotate_agent_token(
    agent_id: str,
    *,
    owner_auth: Any,
    revoke_existing: bool = True,
    label: str = "rotated",
    scope: str = TOKEN_SCOPE_FULL,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Atomically revoke same-scope active tokens (when `revoke_existing=True`) and mint a replacement token."""
    assert_owner_auth(owner_auth, action="rotate_agent_token", bus_dir=bus_dir, env=env)
    aid = validate_agent_id(agent_id)
    norm_scope = validate_token_scope(scope)
    clean_label = str(label or "rotated").strip()[:80]
    reject_plaintext_secrets(clean_label, path="label")

    token_id = f"tok_{uuid.uuid4().hex[:12]}"
    secret_part = secrets.token_urlsafe(32)
    raw_token = f"{TOKEN_PREFIX}{aid}.{token_id}.{secret_part}"
    salt_hex = secrets.token_hex(16)
    token_hash = _hash_token(salt_hex, raw_token)
    now = time.time()
    revoked_count = 0

    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        rec = agents.get(aid)
        if not isinstance(rec, dict):
            raise ValueError(f"Unknown agent_id: {aid!r}")
        if rec.get("revoked"):
            raise ValueError(f"Cannot rotate token for revoked agent: {aid!r}")
        records = list(rec.get("token_records") or [])
        if revoke_existing:
            for tr in records:
                if (
                    isinstance(tr, dict)
                    and tr.get("revoked_at") is None
                    and _record_token_scope(tr) == norm_scope
                ):
                    tr["revoked_at"] = now
                    revoked_count += 1
        records.append(
            {
                "token_id": token_id,
                "salt": salt_hex,
                "token_hash": token_hash,
                "label": clean_label,
                "scope": norm_scope,
                "created_at": now,
                "revoked_at": None,
            }
        )
        rec["token_records"] = records
        rec["updated_at"] = now
        agents[aid] = rec
        _atomic_write_json(agents_file_path(bus_dir), data)

    return {
        "agent_id": aid,
        "token_id": token_id,
        "token": raw_token,
        "scope": norm_scope,
        "revoked_previous": revoked_count,
        "created_at": now,
    }


def revoke_agent_token(
    agent_id: str,
    *,
    owner_auth: Any,
    token_id: Optional[str] = None,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> int:
    """Atomically revoke one `token_id` or all active tokens for `agent_id`. Returns count revoked."""
    assert_owner_auth(owner_auth, action="revoke_agent_token", bus_dir=bus_dir, env=env)
    aid = validate_agent_id(agent_id)
    now = time.time()
    revoked = 0

    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        rec = agents.get(aid)
        if not isinstance(rec, dict):
            raise ValueError(f"Unknown agent_id: {aid!r}")
        for tr in rec.get("token_records") or []:
            if not isinstance(tr, dict) or tr.get("revoked_at") is not None:
                continue
            if token_id is None or tr.get("token_id") == token_id:
                tr["revoked_at"] = now
                revoked += 1
        rec["updated_at"] = now
        agents[aid] = rec
        _atomic_write_json(agents_file_path(bus_dir), data)
    return revoked


def revoke_agent(
    agent_id: str,
    *,
    owner_auth: Any,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Atomically revoke an agent (`revoked=True`, `enabled=False`) and all its tokens."""
    assert_owner_auth(owner_auth, action="revoke_agent", bus_dir=bus_dir, env=env)
    aid = validate_agent_id(agent_id)
    now = time.time()
    with _registry_lock(bus_dir):
        data = _load_agents_unlocked(bus_dir)
        agents = data.setdefault("agents", {})
        rec = agents.get(aid)
        if not isinstance(rec, dict):
            raise ValueError(f"Unknown agent_id: {aid!r}")
        rec["revoked"] = True
        rec["enabled"] = False
        for tr in rec.get("token_records") or []:
            if isinstance(tr, dict) and tr.get("revoked_at") is None:
                tr["revoked_at"] = now
        rec["updated_at"] = now
        agents[aid] = rec
        _atomic_write_json(agents_file_path(bus_dir), data)
        return sanitize_agent_record(rec)


def verify_agent_token(
    raw_token: Any,
    *,
    agent_id: Optional[str] = None,
    bus_dir: Optional[str] = None,
    allowed_scopes: Sequence[str] = (TOKEN_SCOPE_FULL,),
) -> Optional[Dict[str, Any]]:
    """Verify a bearer token against salted HMAC-SHA256 digests under `flock`.

    Fail-closed by default: only tokens with `scope == "full"` (or legacy records lacking `scope`)
    are accepted unless `allowed_scopes` explicitly includes additional scopes (e.g. `"peek"`).
    Returns sanitized agent view (with `"token_scope"`) on success, or `None` on invalid/revoked/disabled/out-of-scope token.
    Never logs or echoes `raw_token`.
    """
    if isinstance(allowed_scopes, str):
        allowed_set = frozenset({allowed_scopes}) if allowed_scopes in VALID_TOKEN_SCOPES else frozenset()
    else:
        allowed_set = frozenset(
            s for s in (allowed_scopes or ()) if type(s) is str and s in VALID_TOKEN_SCOPES
        )
    if not allowed_set:
        return None
    if not isinstance(raw_token, str):
        return None
    if any(ch in raw_token for ch in ("\r", "\n", "\x00", " ")):
        return None
    if raw_token.startswith("agy_oat_"):
        try:
            if __package__:
                from . import federation_oauth as _fed_oauth  # type: ignore
            else:
                import federation_oauth as _fed_oauth  # type: ignore
            return _fed_oauth.verify_oauth_access_token_for_registry(
                raw_token,
                agent_id=agent_id,
                bus_dir=bus_dir,
                allowed_scopes=tuple(allowed_set),
            )
        except Exception:
            return None
    if not raw_token.startswith(TOKEN_PREFIX):
        return None
    rest = raw_token[len(TOKEN_PREFIX) :]
    parts = rest.split(".", 2)
    if len(parts) != 3:
        return None
    tok_agent_id, tok_id, _secret = parts
    try:
        tok_agent_id = validate_agent_id(tok_agent_id)
    except ValueError:
        return None
    if agent_id is not None:
        try:
            expected_aid = validate_agent_id(agent_id)
        except ValueError:
            return None
        if tok_agent_id != expected_aid:
            return None

    if not os.path.isfile(agents_file_path(bus_dir)):
        return None

    with _registry_lock(bus_dir, shared=True):
        data = _load_agents_unlocked(bus_dir)
        rec = (data.get("agents") or {}).get(tok_agent_id)
        if not isinstance(rec, dict):
            return None
        if rec.get("revoked") or not rec.get("enabled", True):
            return None
        for tr in rec.get("token_records") or []:
            if not isinstance(tr, dict):
                continue
            if tr.get("revoked_at") is not None:
                continue
            if tr.get("token_id") != tok_id:
                continue
            salt_hex = str(tr.get("salt") or "")
            stored_hash = str(tr.get("token_hash") or "")
            if not salt_hex or not stored_hash:
                continue
            try:
                computed = _hash_token(salt_hex, raw_token)
            except ValueError:
                continue
            if hmac.compare_digest(computed, stored_hash):
                rec_scope = _record_token_scope(tr)
                if rec_scope not in allowed_set:
                    return None
                sanitized = sanitize_agent_record(rec)
                sanitized["token_scope"] = rec_scope
                return sanitized
    return None


# ---------------------------------------------------------------- Multi-Team CRUD (C1, C3)
def _known_valid_agent_ids_unlocked(bus_dir: Optional[str] = None) -> set[str]:
    known: set[str] = set()
    agents_data = _load_agents_unlocked(bus_dir)
    for aid, rec in (agents_data.get("agents") or {}).items():
        if isinstance(rec, dict) and not rec.get("revoked"):
            known.add(aid)
    legacy_cfg = _load_legacy_team_config(bus_dir)
    for h in (legacy_cfg.get("bots") or {}).keys():
        known.add(str(h).strip().lower())
    legacy_roster = _load_legacy_roster(bus_dir)
    for h in (legacy_roster.get("bots") or {}).keys():
        known.add(str(h).strip().lower())
    return known


def create_team(
    team_id: str,
    *,
    owner_auth: Any,
    display_name: str = "",
    description: str = "",
    leader_agent_id: str = "",
    co_leaders: Optional[Sequence[str]] = None,
    members: Optional[Sequence[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    require_registered: bool = True,
    overwrite: bool = False,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Create a named team with an arbitrary Owner-selected `leader_agent_id` (Owner-only)."""
    assert_owner_auth(owner_auth, action="create_team", bus_dir=bus_dir, env=env)
    tid = validate_team_id(team_id)
    clean_display = str(display_name or tid).strip()[:120]
    reject_plaintext_secrets(clean_display, path="display_name")
    if description is not None and not isinstance(description, str):
        raise ValueError("description must be a string")
    clean_description = str(description or "").strip()[:240]
    reject_plaintext_secrets(clean_description, path="description")
    clean_meta = copy.deepcopy(metadata) if isinstance(metadata, dict) else {}
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("metadata must be a dict")
    reject_plaintext_secrets(clean_meta, path="metadata")

    clean_leader = validate_agent_id(leader_agent_id) if leader_agent_id else ""
    clean_co: List[str] = []
    for cl in co_leaders or ():
        cid = validate_agent_id(cl)
        if cid != clean_leader and cid not in clean_co:
            clean_co.append(cid)

    clean_members: List[str] = []
    for m in members or ():
        mid = validate_agent_id(m)
        if mid not in clean_members:
            clean_members.append(mid)
    for required_m in ([clean_leader] if clean_leader else []) + clean_co:
        if required_m not in clean_members:
            clean_members.append(required_m)

    now = time.time()
    with _registry_lock(bus_dir):
        if require_registered:
            known = _known_valid_agent_ids_unlocked(bus_dir)
            for aid in ([clean_leader] if clean_leader else []) + clean_co + clean_members:
                if aid not in known:
                    raise ValueError(
                        f"Agent {aid!r} is not registered or is revoked; register it before assigning to team {tid!r}"
                    )
        data = _load_teams_unlocked(bus_dir)
        teams = data.setdefault("teams", {})
        if tid in teams and not overwrite:
            raise ValueError(f"Team already exists: {tid!r}")
        created_at = float(teams[tid].get("created_at") or now) if (tid in teams and overwrite) else now
        team = {
            "team_id": tid,
            "display_name": clean_display,
            "description": clean_description,
            "leader_agent_id": clean_leader,
            "co_leaders": clean_co,
            "members": clean_members,
            "metadata": clean_meta,
            "created_at": created_at,
            "updated_at": now,
        }
        teams[tid] = team
        _atomic_write_json(teams_file_path(bus_dir), data)
        return copy.deepcopy(team)


def update_team(
    team_id: str,
    *,
    owner_auth: Any,
    display_name: Optional[str] = None,
    description: Optional[str] = None,
    leader_agent_id: Optional[str] = None,
    co_leaders: Optional[Sequence[str]] = None,
    members: Optional[Sequence[str]] = None,
    metadata: Optional[Dict[str, Any]] = None,
    require_registered: bool = True,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Update team settings (Owner-only)."""
    assert_owner_auth(owner_auth, action="update_team", bus_dir=bus_dir, env=env)
    tid = validate_team_id(team_id)
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise ValueError("metadata must be a dict")
        reject_plaintext_secrets(metadata, path="metadata")
    if display_name is not None:
        reject_plaintext_secrets(display_name, path="display_name")
    if description is not None:
        if not isinstance(description, str):
            raise ValueError("description must be a string")
        reject_plaintext_secrets(description, path="description")

    with _registry_lock(bus_dir):
        data = _load_teams_unlocked(bus_dir)
        teams = data.setdefault("teams", {})
        if tid not in teams:
            raise ValueError(f"Unknown team_id: {tid!r}")
        team = copy.deepcopy(teams[tid])
        if display_name is not None:
            team["display_name"] = str(display_name or tid).strip()[:120]
        if description is not None:
            team["description"] = description.strip()[:240]
        elif "description" not in team:
            team["description"] = ""
        if leader_agent_id is not None:
            team["leader_agent_id"] = validate_agent_id(leader_agent_id) if leader_agent_id else ""
        if co_leaders is not None:
            new_co: List[str] = []
            for cl in co_leaders:
                cid = validate_agent_id(cl)
                if cid != team["leader_agent_id"] and cid not in new_co:
                    new_co.append(cid)
            team["co_leaders"] = new_co
        if members is not None:
            new_members: List[str] = []
            for m in members:
                mid = validate_agent_id(m)
                if mid not in new_members:
                    new_members.append(mid)
            team["members"] = new_members
        for req_m in ([team["leader_agent_id"]] if team["leader_agent_id"] else []) + list(team["co_leaders"]):
            if req_m not in team["members"]:
                team["members"].append(req_m)
        if metadata is not None:
            team["metadata"] = copy.deepcopy(metadata)
        if require_registered:
            known = _known_valid_agent_ids_unlocked(bus_dir)
            for aid in ([team["leader_agent_id"]] if team["leader_agent_id"] else []) + list(team["co_leaders"]) + list(team["members"]):
                if aid not in known:
                    raise ValueError(f"Agent {aid!r} is not registered or is revoked")
        team["updated_at"] = time.time()
        teams[tid] = team
        _atomic_write_json(teams_file_path(bus_dir), data)
        return copy.deepcopy(team)


def set_team_leader(
    team_id: str,
    leader_agent_id: str,
    *,
    owner_auth: Any,
    co_leaders: Optional[Sequence[str]] = None,
    require_registered: bool = True,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Designate ANY registered agent (local/remote Hermes, Muse, or agy bot) as `leader_agent_id` (Owner-only)."""
    assert_owner_auth(owner_auth, action="set_team_leader", bus_dir=bus_dir, env=env)
    return update_team(
        team_id,
        owner_auth=owner_auth,
        leader_agent_id=validate_agent_id(leader_agent_id),
        co_leaders=co_leaders,
        require_registered=require_registered,
        bus_dir=bus_dir,
        env=env,
    )


def add_team_member(
    team_id: str,
    agent_id: str,
    *,
    owner_auth: Any,
    require_registered: bool = True,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Add an agent to a team (Owner-only)."""
    assert_owner_auth(owner_auth, action="add_team_member", bus_dir=bus_dir, env=env)
    tid = validate_team_id(team_id)
    aid = validate_agent_id(agent_id)
    with _registry_lock(bus_dir):
        if require_registered:
            known = _known_valid_agent_ids_unlocked(bus_dir)
            if aid not in known:
                raise ValueError(f"Agent {aid!r} is not registered or is revoked")
        data = _load_teams_unlocked(bus_dir)
        teams = data.setdefault("teams", {})
        if tid not in teams:
            raise ValueError(f"Unknown team_id: {tid!r}")
        team = copy.deepcopy(teams[tid])
        if aid not in team["members"]:
            team["members"].append(aid)
        team["updated_at"] = time.time()
        teams[tid] = team
        _atomic_write_json(teams_file_path(bus_dir), data)
        return copy.deepcopy(team)


def remove_team_member(
    team_id: str,
    agent_id: str,
    *,
    owner_auth: Any,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Remove an agent from a team (also strips co-leader/leader if removed; Owner-only)."""
    assert_owner_auth(owner_auth, action="remove_team_member", bus_dir=bus_dir, env=env)
    tid = validate_team_id(team_id)
    aid = validate_agent_id(agent_id)
    with _registry_lock(bus_dir):
        data = _load_teams_unlocked(bus_dir)
        teams = data.setdefault("teams", {})
        if tid not in teams:
            raise ValueError(f"Unknown team_id: {tid!r}")
        team = copy.deepcopy(teams[tid])
        team["members"] = [m for m in team.get("members") or [] if m != aid]
        team["co_leaders"] = [c for c in team.get("co_leaders") or [] if c != aid]
        if team.get("leader_agent_id") == aid:
            team["leader_agent_id"] = ""
        team["updated_at"] = time.time()
        teams[tid] = team
        _atomic_write_json(teams_file_path(bus_dir), data)
        return copy.deepcopy(team)


def delete_team(
    team_id: str,
    *,
    owner_auth: Any,
    bus_dir: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> bool:
    """Delete a team definition (Owner-only)."""
    assert_owner_auth(owner_auth, action="delete_team", bus_dir=bus_dir, env=env)
    tid = validate_team_id(team_id)
    with _registry_lock(bus_dir):
        data = _load_teams_unlocked(bus_dir)
        teams = data.setdefault("teams", {})
        if tid not in teams:
            return False
        teams.pop(tid, None)
        _atomic_write_json(teams_file_path(bus_dir), data)
        return True


def get_team(team_id: str, *, bus_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    tid = validate_team_id(team_id)
    if not os.path.isfile(teams_file_path(bus_dir)):
        return None
    with _registry_lock(bus_dir, shared=True):
        data = _load_teams_unlocked(bus_dir)
        team = (data.get("teams") or {}).get(tid)
        return copy.deepcopy(team) if isinstance(team, dict) else None


def list_teams(*, bus_dir: Optional[str] = None) -> List[Dict[str, Any]]:
    if not os.path.isfile(teams_file_path(bus_dir)):
        return []
    with _snapshot_read_lock(bus_dir, ("federation",), "federation.lock"):
        data = _load_teams_unlocked(bus_dir)
        teams = data.get("teams") or {}
        return [copy.deepcopy(teams[tid]) for tid in sorted(teams.keys()) if isinstance(teams[tid], dict)]


# ---------------------------------------------------------------- Server-Side Authority Resolution (C3, C4)
def _is_peer_equal_agent_record(
    agent: Optional[Dict[str, Any]],
    *,
    token_verified: bool = False,
    token_scope: str = "",
) -> bool:
    """Return True if `agent` is an active, token-verified, full-scope peer-equal federated bot."""
    if not token_verified or not isinstance(agent, dict):
        return False
    if agent.get("revoked") or not agent.get("enabled", True):
        return False
    scope = str(token_scope or "").strip().lower()
    if scope and scope != TOKEN_SCOPE_FULL:
        return False
    trust = str(agent.get("trust_level") or "").strip().lower()
    return trust in ("local_admin", "local_worker", "remote_trusted")


def resolve_actor_authority(
    actor_id: str,
    *,
    bus_dir: Optional[str] = None,
    auth_token: Optional[str] = None,
    allowed_scopes: Sequence[str] = (TOKEN_SCOPE_FULL,),
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Resolve authoritative server-side privileges for `actor_id` from `federation` + `team_config.json`.

    Never trusts forged process environment variables (`AGY_BOT_BUS_ROLE=coordinator`,
    `AGY_TRUST_LEVEL=local_admin`) when server-side config/registry does not grant authority.
    Never creates `<BUS_DIR>/federation/` when absent (C8 backward compatibility).
    """
    raw_actor = str(actor_id or "").strip().lstrip("@").lower()
    if not raw_actor:
        return {
            "actor_id": "",
            "authorized": False,
            "reason": "missing_actor_id",
            "is_coordinator_peer": False,
            "is_peer_equal": False,
            "is_legacy_coordinator": False,
            "is_legacy_peer": False,
            "host_server_invoke": False,
            "led_teams": [],
            "member_teams": [],
            "agent": None,
            "token_verified": False,
            "token_scope": "",
            "federation_active": has_federation_state(bus_dir),
        }

    fed_active = has_federation_state(bus_dir)
    agents_map: Dict[str, Any] = {}
    teams_map: Dict[str, Any] = {}
    if fed_active:
        with _registry_lock(bus_dir, shared=True):
            agents_map = dict((_load_agents_unlocked(bus_dir).get("agents") or {}))
            teams_map = dict((_load_teams_unlocked(bus_dir).get("teams") or {}))

    legacy_cfg = _load_legacy_team_config(bus_dir)
    legacy_bots = legacy_cfg.get("bots") or {}
    legacy_entry = legacy_bots.get(raw_actor) if isinstance(legacy_bots, dict) else None
    legacy_role = str((legacy_entry or {}).get("role") or "").strip().lower() if isinstance(legacy_entry, dict) else ""

    token_verified = False
    verified_agent: Optional[Dict[str, Any]] = None
    if auth_token is not None:
        verified_agent = verify_agent_token(
            auth_token,
            agent_id=raw_actor,
            bus_dir=bus_dir,
            allowed_scopes=allowed_scopes,
        )
        if verified_agent is None:
            return {
                "actor_id": raw_actor,
                "authorized": False,
                "reason": "invalid_or_revoked_token",
                "is_coordinator_peer": False,
                "is_peer_equal": False,
                "is_legacy_coordinator": False,
                "is_legacy_peer": False,
                "host_server_invoke": False,
                "led_teams": [],
                "member_teams": [],
                "agent": None,
                "token_verified": False,
                "token_scope": "",
                "federation_active": fed_active,
            }
        token_verified = True

    raw_agent = agents_map.get(raw_actor) if isinstance(agents_map, dict) else None
    sanitized_agent = verified_agent or (sanitize_agent_record(raw_agent) if isinstance(raw_agent, dict) else None)

    if isinstance(raw_agent, dict):
        if raw_agent.get("revoked") or not raw_agent.get("enabled", True):
            return {
                "actor_id": raw_actor,
                "authorized": False,
                "reason": "agent_revoked_or_disabled",
                "is_coordinator_peer": False,
                "is_peer_equal": False,
                "is_legacy_coordinator": False,
                "is_legacy_peer": False,
                "host_server_invoke": False,
                "led_teams": [],
                "member_teams": [],
                "agent": sanitized_agent,
                "token_verified": token_verified,
                "token_scope": str((verified_agent or {}).get("token_scope") or ""),
                "federation_active": fed_active,
            }

    led_teams: List[str] = []
    member_teams: List[str] = []
    for tid, team in sorted(teams_map.items()):
        if not isinstance(team, dict):
            continue
        leader = str(team.get("leader_agent_id") or "")
        co_leaders = list(team.get("co_leaders") or [])
        members = list(team.get("members") or [])
        if raw_actor == leader or raw_actor in co_leaders:
            led_teams.append(tid)
            member_teams.append(tid)
        elif raw_actor in members:
            member_teams.append(tid)

    token_scope = str((verified_agent or {}).get("token_scope") or "")
    is_peer_equal = _is_peer_equal_agent_record(
        sanitized_agent,
        token_verified=token_verified,
        token_scope=token_scope,
    )

    caps = (sanitized_agent or {}).get("capabilities") or {}
    # W1-C3: Active, token-verified, full-scope peer-equal federated bots automatically gain
    # peer parity (host_server_invoke, can_dispatch, and global coordination when not explicitly
    # scoped as a single-team leader), providing zero-reissue backward compatibility for legacy agents.json.
    is_coord_peer = (
        (bool(caps.get("coordinator_peer")) or (is_peer_equal and not led_teams))
        if sanitized_agent
        else False
    )
    host_invoke = (bool(caps.get("host_server_invoke")) or is_peer_equal) if sanitized_agent else False
    allowed_teams = list(caps.get("allowed_teams") or []) if sanitized_agent else []
    can_dispatch = (bool(caps.get("can_dispatch", False)) or is_peer_equal) if sanitized_agent else False
    can_receive = bool(caps.get("can_receive", True)) if sanitized_agent else True

    # Legacy host coordinator in team_config.json retains global coordinator authority
    # unless explicitly registered in agents.json with coordinator_peer=False and scoped to teams.
    is_legacy_coord = (legacy_role == "coordinator") and (sanitized_agent is None or is_coord_peer)
    is_legacy_peer = (legacy_role == "peer") and (sanitized_agent is None)
    if sanitized_agent is None:
        can_dispatch = bool(is_legacy_coord or is_legacy_peer or (not fed_active and not legacy_bots))

    effective_led_teams = (
        [tid for tid in led_teams if tid in allowed_teams] if allowed_teams else list(led_teams)
    )
    effective_member_teams = (
        [tid for tid in member_teams if tid in allowed_teams] if allowed_teams else list(member_teams)
    )

    known_actor = (sanitized_agent is not None) or (legacy_entry is not None)
    return {
        "actor_id": raw_actor,
        "authorized": known_actor or (not fed_active and not legacy_bots),
        "reason": "" if known_actor else ("legacy_empty_config" if (not fed_active and not legacy_bots) else "unknown_actor"),
        "is_coordinator_peer": is_coord_peer,
        "is_peer_equal": is_peer_equal,
        "is_legacy_coordinator": is_legacy_coord,
        "is_legacy_peer": is_legacy_peer,
        "legacy_role": legacy_role,
        "host_server_invoke": host_invoke,
        "can_dispatch": can_dispatch,
        "can_receive": can_receive,
        "allowed_teams": allowed_teams,
        "led_teams": effective_led_teams,
        "raw_led_teams": led_teams,
        "member_teams": effective_member_teams,
        "agent": sanitized_agent,
        "token_verified": token_verified,
        "token_scope": token_scope,
        "federation_active": fed_active,
        "has_legacy_bots": bool(legacy_bots),
    }


def authorize_team_action(
    actor_id: str,
    action: str,
    *,
    team_id: str = "",
    target_agent_id: str = "",
    job: Optional[Dict[str, Any]] = None,
    bus_dir: Optional[str] = None,
    auth_token: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Enforce multi-team & global coordinator_peer isolation fail-closed (C3, C4).

    Raises `PermissionError("PRIVILEGE_ESCALATION_DENIED: ...")` on any cross-team
    or unauthorized privilege escalation attempt.
    """
    clean_team = validate_team_id(team_id, allow_empty=True)
    clean_target = validate_agent_id(target_agent_id) if target_agent_id else ""

    auth = resolve_actor_authority(actor_id, bus_dir=bus_dir, auth_token=auth_token, env=env)
    fed_active = bool(auth.get("federation_active"))

    # If auth_token was supplied and failed, or agent is revoked/disabled -> ALWAYS deny immediately.
    if not auth.get("authorized"):
        reason = auth.get("reason") or "unauthorized"
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: actor {actor_id!r} denied for {action} ({reason})"
        )

    # B4: Registered external/non-agy_local agents MUST present a verified federation token
    # on all server-side authorization paths (never allow auth_token=None bypass).
    agent = auth.get("agent")
    if isinstance(agent, dict) and agent.get("kind") != "agy_local":
        if not auth.get("token_verified"):
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: external agent {auth['actor_id']!r} "
                f"(kind={agent.get('kind')!r}) requires valid auth_token for {action}"
            )

    # Check if caller has global coordinator privileges (Owner-granted coordinator_peer or legacy coordinator).
    has_global_coord = bool(auth["is_coordinator_peer"] or auth["is_legacy_coordinator"])

    # If no federation state exists at all (legacy 4-Bot deployment), preserve backward compatibility.
    if not fed_active:
        return auth

    teams_map = {t["team_id"]: t for t in list_teams(bus_dir=bus_dir)}
    act = str(action or "").strip().lower()
    allowed_teams = set(auth.get("allowed_teams") or [])
    can_dispatch = bool(auth.get("can_dispatch", False))

    # M2-C4: Enforce capabilities.can_dispatch on registered agents across all mutating orchestration actions.
    if isinstance(agent, dict) and act in ("dispatch", "cancel", "retry", "reconcile", "cleanup_worktree", "broadcast"):
        if not can_dispatch:
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: agent {auth['actor_id']!r} has capabilities.can_dispatch=False and cannot perform {act}"
            )

    # M2-C4: Enforce target capabilities.can_receive=True (and enabled/not-revoked) on dispatch.
    if act == "dispatch" and clean_target:
        target_rec = get_agent(clean_target, bus_dir=bus_dir)
        if isinstance(target_rec, dict):
            if target_rec.get("revoked") or not target_rec.get("enabled", True):
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: target agent {clean_target!r} is disabled or revoked"
                )
            if not bool((target_rec.get("capabilities") or {}).get("can_receive", True)):
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: target agent {clean_target!r} has capabilities.can_receive=False"
                )

    # M2-C4 / M2-B6: Enforce capabilities.allowed_teams intersection clamp EVEN for coordinator_peer=True or leader_agent_id.
    if allowed_teams:
        if act in ("dispatch", "broadcast"):
            if clean_team:
                if clean_team not in allowed_teams:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: team {clean_team!r} is outside capabilities.allowed_teams={sorted(allowed_teams)} for {auth['actor_id']!r}"
                    )
                team_obj = teams_map.get(clean_team)
                if team_obj is None:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: team {clean_team!r} not found"
                    )
                if clean_target and clean_target not in (team_obj.get("members") or []):
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: target {clean_target!r} is not a member of allowed team {clean_team!r}"
                    )
            else:
                if not clean_target:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: team_id required when capabilities.allowed_teams={sorted(allowed_teams)} is set for {auth['actor_id']!r}"
                    )
                matching_allowed = [
                    tid
                    for tid in sorted(allowed_teams)
                    if clean_target in ((teams_map.get(tid) or {}).get("members") or [])
                ]
                if not matching_allowed:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: target {clean_target!r} is not in any team within capabilities.allowed_teams={sorted(allowed_teams)}"
                    )
                if len(matching_allowed) > 1:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: explicit team_id required because target {clean_target!r} belongs to multiple allowed_teams={matching_allowed}"
                    )
        elif act in ("cancel", "retry", "reconcile", "status", "cleanup_worktree"):
            if isinstance(job, dict):
                job_team = validate_team_id(job.get("team_id") or "", allow_empty=True)
                if clean_team and clean_team != job_team:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: team_id mismatch with target job "
                        f"(requested={clean_team!r}, job_team={job_team!r})"
                    )
                eff_team_chk = job_team
            else:
                eff_team_chk = clean_team
            if not eff_team_chk or eff_team_chk not in allowed_teams:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: team {eff_team_chk!r} is outside capabilities.allowed_teams={sorted(allowed_teams)} for {auth['actor_id']!r}"
                )
            if teams_map.get(eff_team_chk) is None:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: team {eff_team_chk!r} not found"
                )

    # Global active coordinator_peer (or legacy host coordinator) may coordinate across allowed teams.
    if has_global_coord:
        return auth

    led_teams = set(auth.get("led_teams") or [])

    if act in ("dispatch", "broadcast"):
        if not led_teams:
            # Check legacy peer only when no teams restrict this actor and target isn't in a team
            if auth.get("is_legacy_peer") and not clean_team and not teams_map:
                return auth
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: actor {auth['actor_id']!r} is neither a global coordinator_peer nor leader of any team for {act}"
            )
        # Resolve target team
        if clean_team:
            if clean_team not in led_teams:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: actor {auth['actor_id']!r} is not leader of team {clean_team!r} (led_teams={sorted(led_teams)})"
                )
            team_obj = teams_map.get(clean_team)
            if team_obj is None:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: team {clean_team!r} not found"
                )
            if clean_target and clean_target not in (team_obj.get("members") or []):
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: target {clean_target!r} is not a member of team {clean_team!r}"
                )
            return auth
        # No explicit team_id supplied: only allow if target is a member of a team led by actor
        if clean_target:
            matching_led = [
                tid
                for tid in sorted(led_teams)
                if clean_target in ((teams_map.get(tid) or {}).get("members") or [])
            ]
            if not matching_led:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: cross-team dispatch denied; target {clean_target!r} is not a member of any team led by {auth['actor_id']!r}"
                )
            return auth
        raise PermissionError(
            f"PRIVILEGE_ESCALATION_DENIED: team_id required for team-scoped leader {auth['actor_id']!r}"
        )

    if act in ("cancel", "retry", "reconcile", "status", "cleanup_worktree"):
        if isinstance(job, dict):
            job_team = validate_team_id(job.get("team_id") or "", allow_empty=True)
            if clean_team and clean_team != job_team:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: team_id mismatch with target job "
                    f"(requested={clean_team!r}, job_team={job_team!r})"
                )
            eff_team = job_team
        else:
            eff_team = clean_team
        if not eff_team:
            # Non-global team leader cannot touch default/unscoped jobs unless they originated it and are not scoped solely to another team
            if isinstance(job, dict) and job.get("from_bot") == auth["actor_id"] and not teams_map:
                return auth
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: actor {auth['actor_id']!r} lacks global coordinator_peer for unscoped job {act}"
            )
        if eff_team not in led_teams:
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: cross-team {act} denied for actor {auth['actor_id']!r} on team {eff_team!r} (led_teams={sorted(led_teams)})"
            )
        return auth

    if act == "list":
        return auth

    raise PermissionError(f"PRIVILEGE_ESCALATION_DENIED: unsupported team action {action!r}")


def _sanitize_presence_ts(val: Any, *, max_ts: float) -> Optional[float]:
    if isinstance(val, (int, float)) and not isinstance(val, bool) and 0 < val <= max_ts:
        fval = float(val)
        if math.isfinite(fval) and 0.0 < fval <= max_ts:
            return fval
    return None


def read_presence_map_no_symlink(
    bus_dir: Optional[str] = None,
    *,
    now_ts: Optional[float] = None,
) -> Tuple[bool, Dict[str, Dict[str, Any]], str]:
    """Read and sanitize `<bus_dir>/federation/presence.json` strictly read-only with anti-symlink checks.

    - Missing `<bus_dir>`, `federation/`, or `presence.json` returns `(True, {}, "")` with zero disk creation.
    - Symlink, directory, or FIFO at `presence.json` (or symlink `federation/`) fails closed with `SECURITY_SYMLINK_REJECTED`.
    - Files exceeding `MAX_PRESENCE_READ_BYTES` (1 MiB) or malformed/deep JSON are skipped safely.
    - Validates finite positive timestamps `<= now_ts + 60s`, strict action allowlist, and ignores unknown keys.
    """
    eff_bus = _resolve_bus_dir(bus_dir)
    ok_dir, dir_fd, dir_err = open_dir_chain_no_symlink(eff_bus, ("federation",))
    if not ok_dir:
        return False, {}, dir_err
    if dir_fd is None:
        return True, {}, ""
    try:
        ok_f, data, err_f = _read_json_file_in_dirfd_no_symlink(
            dir_fd,
            PRESENCE_FILENAME,
            max_bytes=MAX_PRESENCE_READ_BYTES,
            reject_oversized=False,
        )
    finally:
        os.close(dir_fd)

    if not ok_f:
        return False, {}, err_f
    if not isinstance(data, dict):
        return True, {}, ""

    eff_now = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(eff_now) or eff_now <= 0.0:
        eff_now = time.time()
    max_allowed_ts = eff_now + PRESENCE_FUTURE_SKEW_SEC
    out: Dict[str, Dict[str, Any]] = {}
    for raw_aid, raw_entry in data.items():
        if not isinstance(raw_aid, str) or not isinstance(raw_entry, dict):
            continue
        try:
            aid = validate_agent_id(raw_aid)
        except ValueError:
            continue
        last_seen_at = _sanitize_presence_ts(raw_entry.get("last_seen_at"), max_ts=max_allowed_ts)
        last_peek_at = _sanitize_presence_ts(raw_entry.get("last_peek_at"), max_ts=max_allowed_ts)
        ts_candidates = [t for t in (last_seen_at, last_peek_at) if t is not None]
        if not ts_candidates:
            continue
        raw_act = raw_entry.get("last_action")
        clean_act = (
            raw_act.strip().lower()
            if isinstance(raw_act, str) and raw_act.strip().lower() in VALID_PRESENCE_ACTIONS
            else ""
        )
        out[aid] = {
            "last_seen_at": round(last_seen_at, 3) if last_seen_at is not None else None,
            "last_peek_at": round(last_peek_at, 3) if last_peek_at is not None else None,
            "last_heartbeat_at": round(max(ts_candidates), 3),
            "last_action": clean_act,
        }
    return True, out, ""


def summarize_agent_presence(
    agent: Optional[Mapping[str, Any]],
    presence_entry: Optional[Mapping[str, Any]],
    *,
    now_ts: Optional[float] = None,
    ttl_sec: float = PRESENCE_TTL_SEC,
) -> Dict[str, Any]:
    """Compute strictly allowlisted presence state (`online`/`stale`/`never_seen`/`disabled`)."""
    eff_now = time.time() if now_ts is None else float(now_ts)
    if not math.isfinite(eff_now) or eff_now <= 0.0:
        eff_now = time.time()
    eff_ttl = float(ttl_sec) if (isinstance(ttl_sec, (int, float)) and not isinstance(ttl_sec, bool) and math.isfinite(ttl_sec) and ttl_sec > 0.0) else PRESENCE_TTL_SEC

    is_enabled = bool(agent.get("enabled", True)) and not bool(agent.get("revoked", False)) if isinstance(agent, Mapping) else False

    max_allowed_ts = eff_now + PRESENCE_FUTURE_SKEW_SEC
    last_seen_at: Optional[float] = None
    last_action = ""
    if isinstance(presence_entry, Mapping):
        cand_seen = _sanitize_presence_ts(presence_entry.get("last_seen_at"), max_ts=max_allowed_ts)
        cand_hb = _sanitize_presence_ts(presence_entry.get("last_heartbeat_at"), max_ts=max_allowed_ts)
        cand_peek = _sanitize_presence_ts(presence_entry.get("last_peek_at"), max_ts=max_allowed_ts)
        ts_cands = [t for t in (cand_seen, cand_hb, cand_peek) if t is not None]
        if ts_cands:
            last_seen_at = round(max(ts_cands), 3)
            raw_act = presence_entry.get("last_action")
            if isinstance(raw_act, str) and raw_act.strip().lower() in VALID_PRESENCE_ACTIONS:
                last_action = raw_act.strip().lower()

    last_seen_age_s: Optional[float] = None
    if last_seen_at is not None:
        last_seen_age_s = round(max(0.0, eff_now - last_seen_at), 3)

    if not is_enabled:
        presence_status = "disabled"
        presence_online = False
    elif last_seen_at is not None and (eff_now - last_seen_at) <= eff_ttl:
        presence_status = "online"
        presence_online = True
    elif last_seen_at is not None:
        presence_status = "stale"
        presence_online = False
    else:
        presence_status = "never_seen"
        presence_online = False

    return {
        "enabled": is_enabled,
        "presence_online": presence_online,
        "presence_status": presence_status,
        "last_seen_at": last_seen_at,
        "last_seen_age_s": last_seen_age_s,
        "last_action": last_action,
    }


def read_pull_job_no_symlink(
    bus_dir: Optional[str],
    job_id: str,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """Read a single `pull_queue/<job_id>.json` strictly read-only with anti-symlink and size checks."""
    clean_id = validate_pull_job_id(job_id)
    eff_bus = _resolve_bus_dir(bus_dir)
    ok_dir, q_fd, err_dir = open_dir_chain_no_symlink(eff_bus, ("federation", "pull_queue"))
    if not ok_dir:
        return False, None, err_dir
    if q_fd is None:
        return True, None, ""
    try:
        ok_f, obj, err_f = _read_json_file_in_dirfd_no_symlink(
            q_fd,
            f"{clean_id}.json",
            max_bytes=MAX_PULL_JOB_READ_BYTES,
            reject_oversized=True,
        )
    finally:
        os.close(q_fd)
    if not ok_f:
        return False, None, err_f
    return True, copy.deepcopy(obj) if isinstance(obj, dict) else None, ""


def read_pull_queue_map_no_symlink(
    bus_dir: Optional[str] = None,
    *,
    max_files: int = 1000,
) -> Tuple[bool, Dict[str, Dict[str, Any]], str]:
    """Scan `pull_queue/*.json` strictly read-only with anti-symlink checks and zero disk creation."""
    eff_bus = _resolve_bus_dir(bus_dir)
    ok_dir, q_fd, err_dir = open_dir_chain_no_symlink(eff_bus, ("federation", "pull_queue"))
    if not ok_dir:
        return False, {}, err_dir
    if q_fd is None:
        return True, {}, ""
    out: Dict[str, Dict[str, Any]] = {}
    try:
        budget = max(0, min(1000, max_files))
        truncated = False
        try:
            with os.scandir(q_fd) as entries:
                names = []
                for idx, entry in enumerate(entries):
                    if idx == budget:
                        truncated = True
                        break
                    if entry.name.endswith(".json"):
                        names.append(entry.name)
        except OSError:
            return False, {}, "SECURITY_SYMLINK_REJECTED: unable to list pull_queue safely"
        for fn in sorted(names):
            ok_f, obj, err_f = _read_json_file_in_dirfd_no_symlink(
                q_fd,
                fn,
                max_bytes=MAX_PULL_JOB_READ_BYTES,
                reject_oversized=True,
            )
            if not ok_f:
                return False, {}, err_f
            if isinstance(obj, dict) and isinstance(obj.get("job_id"), str) and obj.get("job_id"):
                out[obj["job_id"]] = obj
        return True, out, "PULL_QUEUE_TRUNCATED" if truncated else ""
    finally:
        os.close(q_fd)


def read_agents_map_readonly_no_symlink(
    bus_dir: Optional[str] = None,
) -> Tuple[bool, Dict[str, Dict[str, Any]], str]:
    """Read and sanitize `<bus_dir>/federation/agents.json` strictly read-only without locks or mkdir."""
    eff_bus = _resolve_bus_dir(bus_dir)
    ok_dir, dir_fd, dir_err = open_dir_chain_no_symlink(eff_bus, ("federation",))
    if not ok_dir:
        return False, {}, dir_err
    if dir_fd is None:
        return True, {}, ""
    try:
        ok_f, data, err_f = _read_json_file_in_dirfd_no_symlink(
            dir_fd,
            "agents.json",
            max_bytes=MAX_PRESENCE_READ_BYTES,
            reject_oversized=True,
        )
    finally:
        os.close(dir_fd)
    if not ok_f:
        return False, {}, err_f
    if not isinstance(data, dict) or not isinstance(data.get("agents"), dict):
        return True, {}, ""
    out: Dict[str, Dict[str, Any]] = {}
    for aid, rec in data["agents"].items():
        if isinstance(aid, str) and isinstance(rec, dict):
            out[aid] = sanitize_agent_record(rec)
    return True, out, ""


def _sanitize_summary_progress(raw_prog: Any) -> Any:
    if raw_prog is None or raw_prog == "" or isinstance(raw_prog, bool):
        return None
    if isinstance(raw_prog, (int, float)):
        if not 0 <= raw_prog <= 100:
            return None
        pf = float(raw_prog)
        if math.isfinite(pf) and 0.0 <= pf <= 100.0:
            return 0 if pf == 0.0 else (int(pf) if pf.is_integer() else round(pf, 2))
        return None
    return redact_progress_text(str(raw_prog)).strip()[:PROGRESS_MESSAGE_MAX_CHARS] or None


def _finite_nonneg_ts(val: Any) -> Optional[float]:
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        try:
            fv = float(val)
        except OverflowError:
            return None
        if math.isfinite(fv) and fv > 0.0:
            return round(fv, 3)
    return None


def _job_target_key(val: Any) -> str:
    return str(val or "").strip().lstrip("@").lower()


def is_pull_bus_job(job: Mapping[str, Any]) -> bool:
    return (
        job.get("worker_remote") is True
        or _job_target_key(job.get("execution_scope")) == "remote_pull"
        or _job_target_key(job.get("target_transport")) == "pull_worker"
        or _job_target_key(job.get("target_driver")) == "pull_worker"
    )


def pull_record_matches_bus(job: Mapping[str, Any], record: Mapping[str, Any]) -> bool:
    jid = str(job.get("job_id") or "")
    target = _job_target_key(job.get("target_bot"))
    bus_team = str(job.get("team_id") or "").strip()
    pull_team = str(record.get("team_id") or "").strip()
    return bool(
        is_pull_bus_job(job) and jid and jid == record.get("job_id")
        and target and target == _job_target_key(record.get("target_agent_id"))
        and bus_team == pull_team
    )


def build_job_federation_summary(
    job: Mapping[str, Any],
    *,
    bus_dir: Optional[str] = None,
    pull_job: Optional[Mapping[str, Any]] = None,
    pull_job_loaded: bool = False,
    presence_map: Optional[Mapping[str, Any]] = None,
    agents_map: Optional[Mapping[str, Any]] = None,
    now_ts: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """Build sanitized read-only `federation` summary for Pull Worker jobs (returns None for non-pull jobs)."""
    if not is_pull_bus_job(job):
        return None
    eff_bus = _resolve_bus_dir(bus_dir)
    jid = str(job.get("job_id") or "").strip()
    if not pull_job_loaded and pull_job is None and jid:
        try:
            validate_pull_job_id(jid)
        except ValueError:
            pj = None
        else:
            ok_p, pj, err_p = read_pull_job_no_symlink(eff_bus, jid)
            if not ok_p:
                raise PermissionError(err_p)
        pull_job = pj

    if pull_job is not None and not pull_record_matches_bus(job, pull_job):
        return None

    eff_now = time.time() if now_ts is None else float(now_ts)
    if presence_map is None:
        ok_pr, pr_map, err_pr = read_presence_map_no_symlink(eff_bus, now_ts=eff_now)
        if not ok_pr:
            raise PermissionError(err_pr)
        presence_map = pr_map
    if agents_map is None:
        ok_ag, ag_map, err_ag = read_agents_map_readonly_no_symlink(eff_bus)
        if not ok_ag:
            raise PermissionError(err_ag)
        agents_map = ag_map

    target_aid = _job_target_key(job.get("target_bot"))

    pull_status: Optional[str] = None
    claimed_at: Optional[float] = None
    progress_val: Any = None
    progress_updated_at: Optional[float] = None
    progress_detail: Optional[Dict[str, Any]] = None

    if isinstance(pull_job, Mapping):
        raw_pst = str(pull_job.get("status") or "").strip().lower()
        if raw_pst in ("queued", "claimed", "done", "error", "cancelled"):
            pull_status = raw_pst
        claimed_at = _finite_nonneg_ts(pull_job.get("claimed_at"))
        progress_detail = sanitize_progress_detail(pull_job.get("progress_detail"))
        progress_val = _sanitize_summary_progress(pull_job.get("progress"))
        if progress_val is None and progress_detail and "percent" in progress_detail:
            progress_val = progress_detail["percent"]
        progress_updated_at = _finite_nonneg_ts(pull_job.get("progress_updated_at"))
        if progress_updated_at is None and progress_detail and "updated_at" in progress_detail:
            progress_updated_at = progress_detail["updated_at"]

    target_ag = agents_map.get(target_aid) if isinstance(agents_map, Mapping) else None
    target_pres: Optional[Dict[str, Any]] = None
    if isinstance(target_ag, Mapping):
        target_pres = summarize_agent_presence(
            target_ag,
            presence_map.get(target_aid) if isinstance(presence_map, Mapping) else None,
            now_ts=eff_now,
        )

    return {
        "pull_status": pull_status,
        "claimed_at": claimed_at,
        "progress": progress_val,
        "progress_updated_at": progress_updated_at,
        "progress_detail": progress_detail,
        "target_presence": target_pres,
    }


def list_effective_roster(
    *,
    bus_dir: Optional[str] = None,
    include_offline: bool = True,
    now_ts: Optional[float] = None,
) -> List[Dict[str, Any]]:
    """Return sanitized federation agent summaries suitable for `team_roster` (zero tokens/hashes)."""
    if not os.path.isfile(agents_file_path(bus_dir)):
        return []
    eff_now = time.time() if now_ts is None else float(now_ts)
    ok_pr, presence_map, err_pr = read_presence_map_no_symlink(bus_dir, now_ts=eff_now)
    if not ok_pr:
        raise PermissionError(err_pr)
    agents = list_agents(bus_dir=bus_dir, include_disabled=include_offline, include_revoked=False)
    teams = list_teams(bus_dir=bus_dir)
    led_by: Dict[str, List[str]] = {}
    member_of: Dict[str, List[str]] = {}
    for t in teams:
        tid = t["team_id"]
        if t.get("leader_agent_id"):
            led_by.setdefault(t["leader_agent_id"], []).append(tid)
        for cl in t.get("co_leaders") or []:
            led_by.setdefault(cl, []).append(tid)
        for m in t.get("members") or []:
            member_of.setdefault(m, []).append(tid)

    roster_items: List[Dict[str, Any]] = []
    for ag in agents:
        aid = ag["agent_id"]
        caps = ag.get("capabilities") or {}
        is_enabled = bool(ag.get("enabled", True)) and not bool(ag.get("revoked", False))
        if not include_offline and not is_enabled:
            continue
        pres_summary = summarize_agent_presence(ag, presence_map.get(aid), now_ts=eff_now)
        role = "coordinator" if caps.get("coordinator_peer") else ("peer" if led_by.get(aid) else "worker")
        meta = ag.get("metadata") if isinstance(ag.get("metadata"), dict) else {}
        meta_model = str(meta.get("effective_model") or meta.get("configured_model") or meta.get("model") or "").strip()
        roster_items.append(
            {
                "handle": aid,
                "agent_id": aid,
                "display_name": ag.get("display_name") or aid,
                "kind": ag.get("kind"),
                "driver": ag.get("driver"),
                "transport": ag.get("transport"),
                "profile": ag.get("profile") or "",
                "role": role,
                "model": meta_model,
                "configured_model": str(meta.get("configured_model") or "").strip(),
                "effective_model": meta_model,
                "federated": True,
                "online": is_enabled,
                "enabled": pres_summary["enabled"],
                "presence_online": pres_summary["presence_online"],
                "presence_status": pres_summary["presence_status"],
                "last_seen_at": pres_summary["last_seen_at"],
                "last_seen_age_s": pres_summary["last_seen_age_s"],
                "last_action": pres_summary["last_action"],
                "busy": False,
                "running_job_id": None,
                "queued_jobs": 0,
                "running_priority": None,
                "trust_level": ag.get("trust_level") or "remote_trusted",
                "coordinator_peer": bool(caps.get("coordinator_peer")),
                "host_server_invoke": bool(caps.get("host_server_invoke")),
                "can_dispatch": bool(caps.get("can_dispatch", False)),
                "can_receive": bool(caps.get("can_receive", True)),
                "allowed_teams": list(caps.get("allowed_teams") or []),
                "led_teams": sorted(set(led_by.get(aid) or [])),
                "teams": sorted(set(member_of.get(aid) or [])),
                "has_active_token": bool(ag.get("has_active_token")),
                "specialty": str((ag.get("metadata") or {}).get("specialty") or ag.get("kind") or ""),
            }
        )
    return roster_items


def enrich_roster_with_visible_jobs(
    roster_items: Sequence[Dict[str, Any]],
    visible_bus_jobs: Sequence[Mapping[str, Any]],
    visible_pull_jobs: Sequence[Mapping[str, Any]],
    *,
    is_global_unscoped: bool = False,
) -> List[Dict[str, Any]]:
    """Compute `busy`, `running_job_id`, and `queued_jobs` strictly from caller-visible jobs (C2)."""
    bus_by_jid: Dict[str, Mapping[str, Any]] = {}
    for bj in visible_bus_jobs:
        if isinstance(bj, Mapping) and bj.get("job_id"):
            bus_by_jid[str(bj["job_id"])] = bj
    pull_by_jid: Dict[str, Mapping[str, Any]] = {}
    for pj in visible_pull_jobs:
        if isinstance(pj, Mapping) and pj.get("job_id"):
            pull_by_jid[str(pj["job_id"])] = pj

    running_by_bot: Dict[str, List[Tuple[float, str, Optional[int]]]] = {}
    queued_count_by_bot: Dict[str, int] = {}

    for jid in set(bus_by_jid.keys()) | set(pull_by_jid.keys()):
        bj = bus_by_jid.get(jid)
        pj = pull_by_jid.get(jid)
        if bj and pj and not pull_record_matches_bus(bj, pj):
            pj = None
        target = str(
            (bj.get("target_bot") if bj else None)
            or (pj.get("target_agent_id") if pj else None)
            or (pj.get("target_bot") if pj else None)
            or ""
        ).strip().lstrip("@").lower()
        if not target:
            continue
        b_st = str((bj or {}).get("status") or "").strip().lower()
        p_st = str((pj or {}).get("status") or "").strip().lower()
        is_term = (
            b_st in ("done", "error", "cancelled", "failed")
            or p_st in _PULL_TERMINAL_STATUSES
            or bool((bj or {}).get("cancel_requested"))
            or bool((pj or {}).get("cancelled"))
        )
        if is_term:
            continue
        if b_st == "running" or p_st in ("claimed", "running"):
            c_ts = _finite_nonneg_ts((bj or {}).get("created_at") or (pj or {}).get("created_at")) or 0.0
            raw_pl = (bj or {}).get("priority_level")
            prio = raw_pl if type(raw_pl) is int and raw_pl in (0, 1, 2, 3) else None
            running_by_bot.setdefault(target, []).append((c_ts, jid, prio))
        elif b_st == "queued" or p_st == "queued":
            queued_count_by_bot[target] = queued_count_by_bot.get(target, 0) + 1

    out: List[Dict[str, Any]] = []
    for raw_item in roster_items:
        item = dict(raw_item)
        h = str(item.get("handle") or "").strip().lstrip("@").lower()
        runs = sorted(running_by_bot.get(h) or [], key=lambda x: (-x[0], x[1]))
        q_cnt = int(queued_count_by_bot.get(h, 0))
        running_jid = runs[0][1] if runs else None
        is_local_agy = (str(item.get("kind") or "agy_local").strip().lower() == "agy_local")

        if not is_global_unscoped:
            item["current_job"] = running_jid
            item["running_priority"] = runs[0][2] if runs else None

        if running_jid is not None:
            item["busy"] = True
            item["running_job_id"] = running_jid
            item["queued_jobs"] = q_cnt
            item["queue_depth"] = q_cnt
            if item.get("running_priority") is None and runs[0][2] is not None:
                item["running_priority"] = runs[0][2]
        elif is_global_unscoped and is_local_agy:
            item["running_job_id"] = None
            item["queued_jobs"] = q_cnt
        else:
            item["busy"] = False
            item["running_job_id"] = None
            item["queued_jobs"] = q_cnt
            item["queue_depth"] = q_cnt
            item["current_job"] = None
            item["running_priority"] = None
        if item.get("model") is None:
            item["model"] = (
                item.get("effective_model")
                or item.get("configured_model")
                or item.get("default_model")
                or item.get("active_model")
                or ""
            )
        out.append(item)
    return out


# ---------------------------------------------------------------- NAT-Friendly Pull Worker Queue (C7)
class PullWorkerQueue:
    """`flock`-serialized atomic job queue for NAT/firewalled external Pull Workers (`C7`).

    Storage: `<BUS_DIR>/federation/pull_queue/` (`0700`), job files `<job_id>.json` (`0600`).
    Guarantees:
    - Strict `target_agent_id` enforcement (an agent can never claim another agent's job).
    - Claim-once atomicity across concurrent threads/processes via `fcntl.flock(LOCK_EX)`.
    - Cancelled or already-claimed jobs are strictly rejected and never executed twice.
    """

    def __init__(self, bus_dir: Optional[str] = None):
        self.bus_dir = _resolve_bus_dir(bus_dir)

    @property
    def queue_dir(self) -> str:
        return pull_queue_dir(self.bus_dir)

    @property
    def lock_path(self) -> str:
        return os.path.join(self.queue_dir, "pull_queue.lock")

    def _job_file(self, job_id: str) -> str:
        clean_id = validate_pull_job_id(job_id)
        qroot = os.path.realpath(self.queue_dir)
        cand = os.path.join(self.queue_dir, f"{clean_id}.json")
        if not os.path.realpath(cand).startswith(qroot + os.sep):
            raise ValueError(f"Pull job path escapes pull_queue: {job_id!r}")
        return cand

    @contextlib.contextmanager
    def _lock(self):
        fd = _open_lock_file_no_symlink(self.bus_dir, ("federation", "pull_queue"), "pull_queue.lock")
        with os.fdopen(fd, "a+", encoding="utf-8") as lf:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def _read_job_no_symlink_locked(self, job_id: str) -> Optional[Dict[str, Any]]:
        clean_id = validate_pull_job_id(job_id)
        ok_j, job, err_j = read_pull_job_no_symlink(self.bus_dir, clean_id)
        if not ok_j:
            raise PermissionError(err_j)
        return job

    def _check_tainted_env(self, env: Optional[Dict[str, str]], *, action: str) -> Dict[str, str]:
        e = dict(os.environ) if env is None else dict(env)
        if (
            str(e.get("AGY_UNTRUSTED_SESSION") or "").strip() == "1"
            or str(e.get("AGY_MEMORY_READONLY") or "").strip() == "1"
            or str(e.get("AGY_RBAC_ROLE") or "").strip().lower() == "readonly"
        ):
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: untrusted/readonly session cannot {action} pull_queue jobs"
            )
        return e

    def _authorize_worker_agent(
        self,
        aid: str,
        *,
        auth_token: Optional[str],
        action: str,
        allowed_scopes: Sequence[str] = (TOKEN_SCOPE_FULL,),
    ) -> None:
        raw_rec: Optional[Dict[str, Any]] = None
        if os.path.isfile(agents_file_path(self.bus_dir)):
            with _registry_lock(self.bus_dir, shared=True):
                data = _load_agents_unlocked(self.bus_dir)
                cand = (data.get("agents") or {}).get(aid)
                if isinstance(cand, dict):
                    raw_rec = cand

        if isinstance(raw_rec, dict):
            if raw_rec.get("revoked") or not raw_rec.get("enabled", True):
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: agent {aid!r} is revoked or disabled for pull_queue {action}"
                )
            requires_token = (raw_rec.get("kind") != "agy_local") or bool(raw_rec.get("token_records"))
            if requires_token:
                if not auth_token:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: auth_token is required for agent {aid!r} on pull_queue {action}"
                    )
                if (
                    verify_agent_token(
                        auth_token,
                        agent_id=aid,
                        bus_dir=self.bus_dir,
                        allowed_scopes=allowed_scopes,
                    )
                    is None
                ):
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: invalid or revoked agent token for pull_queue {action}"
                    )
                return

        if auth_token is not None:
            if (
                verify_agent_token(
                    auth_token,
                    agent_id=aid,
                    bus_dir=self.bus_dir,
                    allowed_scopes=allowed_scopes,
                )
                is None
            ):
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: invalid or revoked agent token for pull_queue {action}"
                )

    def _authorize_dispatcher(
        self,
        *,
        action: str,
        caller_agent_id: str = "",
        target_agent_id: str = "",
        team_id: str = "",
        job: Optional[Dict[str, Any]] = None,
        owner_auth: Any = None,
        auth_token: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> None:
        e = self._check_tainted_env(env, action=action)
        fed_active = has_federation_state(self.bus_dir)

        if owner_auth is not None:
            assert_owner_auth(owner_auth, action=f"pull_queue.{action}", bus_dir=self.bus_dir, env=e)
            return

        if caller_agent_id:
            if fed_active:
                authorize_team_action(
                    caller_agent_id,
                    "dispatch" if action == "enqueue" else "cancel",
                    team_id=team_id,
                    target_agent_id=target_agent_id,
                    job=job,
                    bus_dir=self.bus_dir,
                    auth_token=auth_token,
                    env=e,
                )
                return
            auth = resolve_actor_authority(
                caller_agent_id,
                bus_dir=self.bus_dir,
                auth_token=auth_token,
                env=e,
            )
            if not auth.get("authorized"):
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: caller {caller_agent_id!r} denied for pull_queue {action}"
                )
            if auth.get("has_legacy_bots") and auth.get("legacy_role") == "worker":
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: worker {caller_agent_id!r} cannot {action} pull_queue jobs"
                )
            return

        bus_role = str(e.get("AGY_BOT_BUS_ROLE") or "").strip().lower()
        if bus_role == "worker":
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: worker session cannot {action} pull_queue jobs"
            )
        if fed_active:
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: pull_queue {action} requires owner_auth or authorized caller when federation is active"
            )

    def enqueue(
        self,
        target_agent_id: str,
        prompt: str,
        *,
        job_id: Optional[str] = None,
        team_id: str = "",
        from_agent_id: str = "",
        metadata: Optional[Dict[str, Any]] = None,
        owner_auth: Any = None,
        auth_token: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        target = validate_agent_id(target_agent_id)
        clean_team = validate_team_id(team_id, allow_empty=True)
        clean_from = validate_agent_id(from_agent_id) if from_agent_id else ""
        self._authorize_dispatcher(
            action="enqueue",
            caller_agent_id=clean_from,
            target_agent_id=target,
            team_id=clean_team,
            owner_auth=owner_auth,
            auth_token=auth_token,
            env=env,
        )
        if has_federation_state(self.bus_dir):
            target_rec = get_agent(target, bus_dir=self.bus_dir)
            if isinstance(target_rec, dict):
                if target_rec.get("revoked") or not target_rec.get("enabled", True):
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: target agent {target!r} is disabled or revoked"
                    )
                if not bool((target_rec.get("capabilities") or {}).get("can_receive", True)):
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: target agent {target!r} has capabilities.can_receive=False"
                    )
        clean_prompt = str(prompt or "").strip()
        if not clean_prompt:
            raise ValueError("Pull job prompt cannot be empty")
        clean_meta = copy.deepcopy(metadata) if isinstance(metadata, dict) else {}
        if metadata is not None and not isinstance(metadata, dict):
            raise ValueError("metadata must be a dict")
        reject_plaintext_secrets(clean_meta, path="pull_job.metadata")

        jid = validate_pull_job_id(job_id) if job_id else f"pull-{uuid.uuid4().hex[:12]}"
        now = time.time()
        record = {
            "job_id": jid,
            "target_agent_id": target,
            "from_agent_id": clean_from,
            "team_id": clean_team,
            "prompt": clean_prompt,
            "metadata": clean_meta,
            "status": "queued",
            "claimed_by": "",
            "claimed_at": 0.0,
            "cancelled": False,
            "cancel_reason": "",
            "result_text": "",
            "error": "",
            "created_at": now,
            "finished_at": 0.0,
        }
        with self._lock():
            fp = self._job_file(jid)
            if os.path.exists(fp):
                raise ValueError(f"Pull job_id already exists: {jid!r}")
            _atomic_write_json(fp, record)
        return copy.deepcopy(record)

    def claim(
        self,
        agent_id: str,
        *,
        job_id: Optional[str] = None,
        auth_token: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        aid = validate_agent_id(agent_id)
        self._authorize_worker_agent(aid, auth_token=auth_token, action="claim")

        with self._lock():
            if job_id is not None:
                job = self._read_job_no_symlink_locked(job_id)
                if not isinstance(job, dict):
                    return None
                fp = self._job_file(job_id)
                if job.get("target_agent_id") != aid:
                    raise PermissionError(
                        f"PRIVILEGE_ESCALATION_DENIED: pull job {job_id!r} belongs to {job.get('target_agent_id')!r}, not {aid!r}"
                    )
                if job.get("cancelled") or job.get("status") != "queued":
                    return None
                job["status"] = "claimed"
                job["claimed_by"] = aid
                job["claimed_at"] = time.time()
                _atomic_write_json(fp, job)
                return copy.deepcopy(job)

            # FIFO scan for next queued job belonging to `aid`
            ok_q, all_jobs, err_q = read_pull_queue_map_no_symlink(self.bus_dir)
            if not ok_q:
                raise PermissionError(err_q)
            candidates: List[Tuple[float, str, str, Dict[str, Any]]] = []
            for jid_key, job in sorted(all_jobs.items()):
                if not isinstance(job, dict):
                    continue
                if job.get("target_agent_id") != aid:
                    continue
                if job.get("cancelled") or job.get("status") != "queued":
                    continue
                fp = self._job_file(jid_key)
                candidates.append(((_finite_nonneg_ts(job.get("created_at")) or 0.0), f"{jid_key}.json", fp, job))
            if not candidates:
                return None
            candidates.sort(key=lambda item: (item[0], item[1]))
            _, _, fp, job = candidates[0]
            job["status"] = "claimed"
            job["claimed_by"] = aid
            job["claimed_at"] = time.time()
            _atomic_write_json(fp, job)
            return copy.deepcopy(job)

    def complete(
        self,
        job_id: str,
        agent_id: str,
        *,
        status: str = "done",
        result_text: str = "",
        error: str = "",
        auth_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        aid = validate_agent_id(agent_id)
        if status not in ("done", "error"):
            raise ValueError(f"Invalid completion status: {status!r}")
        self._authorize_worker_agent(aid, auth_token=auth_token, action="complete")
        with self._lock():
            job = self._read_job_no_symlink_locked(job_id)
            if not isinstance(job, dict):
                raise ValueError(f"Pull job not found: {job_id!r}")
            fp = self._job_file(job_id)
            if job.get("target_agent_id") != aid:
                raise PermissionError(
                    f"PRIVILEGE_ESCALATION_DENIED: agent {aid!r} does not own pull job {job_id!r}"
                )
            if job.get("status") in _PULL_TERMINAL_STATUSES or job.get("cancelled"):
                raise ValueError(f"JOB_ALREADY_TERMINAL: pull job {job_id!r} is already terminal ({job.get('status')})")
            if job.get("claimed_by") != aid or job.get("status") != "claimed":
                raise ValueError(f"JOB_NOT_CLAIMED: pull job {job_id!r} is not currently claimed by {aid!r}")
            job["status"] = status
            job["result_text"] = str(result_text or "")
            job["error"] = str(error or "")
            job["finished_at"] = time.time()
            _atomic_write_json(fp, job)
            return copy.deepcopy(job)

    def update_progress(
        self,
        job_id: str,
        agent_id: str,
        progress_payload: Mapping[str, Any],
        *,
        auth_token: Optional[str] = None,
        extra_secrets: Sequence[str] = (),
        now_ts: Optional[float] = None,
        pre_commit_hook: Optional[Callable[[], None]] = None,
        commit_lock: Optional[ContextManager[Any]] = None,
        commit_guard: Optional[Callable[[Mapping[str, Any]], ContextManager[Any]]] = None,
    ) -> Dict[str, Any]:
        """Atomically update progress on a claimed pull job with commit-boundary token re-verification."""
        clean_jid = validate_pull_job_id(job_id)
        aid = validate_agent_id(agent_id)
        detail = validate_and_sanitize_progress_payload(
            progress_payload,
            extra_secrets=extra_secrets,
            now_ts=now_ts,
        )
        self._authorize_worker_agent(aid, auth_token=auth_token, action="progress")
        if callable(pre_commit_hook):
            pre_commit_hook()

        # No lock across the preflight hook. Shared order with dispatcher heal:
        # bus (if mirrored) -> pull queue -> registry (shared until publication).
        with commit_lock if commit_lock is not None else contextlib.nullcontext():
            with self._lock(), registry_commit_guard(self.bus_dir, shared=True):
                try:
                    self._authorize_worker_agent(aid, auth_token=auth_token, action="progress")
                except PermissionError as exc:
                    raise PermissionError(f"UNAUTHORIZED_AT_COMMIT: {exc}") from exc

                job = self._read_job_no_symlink_locked(clean_jid)
                if not isinstance(job, dict):
                    raise FileNotFoundError(f"JOB_NOT_FOUND: Pull job not found: {clean_jid!r}")
                if job.get("target_agent_id") != aid:
                    raise PermissionError(
                        f"CROSS_AGENT_FORBIDDEN: agent {aid!r} does not own pull job {clean_jid!r}"
                    )
                if job.get("cancelled") or job.get("status") != "claimed" or job.get("claimed_by") != aid:
                    raise ValueError(
                        f"JOB_NOT_RUNNING: pull job {clean_jid!r} is not currently claimed/running (status={job.get('status')!r})"
                    )

                fp = self._job_file(clean_jid)
                prog_val = format_progress_summary_value(detail)
                prog_ts = detail["updated_at"]
                raw_hist = job.get("progress_history")
                history: List[Dict[str, Any]] = [dict(h) for h in raw_hist if isinstance(h, dict)] if isinstance(raw_hist, list) else []
                history.append(copy.deepcopy(detail))
                if len(history) > PROGRESS_HISTORY_MAX:
                    history = history[-PROGRESS_HISTORY_MAX:]

                job["progress"] = prog_val
                job["progress_detail"] = copy.deepcopy(detail)
                job["progress_updated_at"] = prog_ts
                job["progress_history"] = history
                with commit_guard(job) if commit_guard else contextlib.nullcontext():
                    _atomic_write_json(fp, job)
                return copy.deepcopy(job)

    def list_jobs(
        self,
        agent_id: str,
        *,
        status: Optional[str] = "queued",
        auth_token: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        aid = validate_agent_id(agent_id)
        self._authorize_worker_agent(aid, auth_token=auth_token, action="inbox")
        ok_dir, q_fd, err_dir = open_dir_chain_no_symlink(self.bus_dir, ("federation", "pull_queue"))
        if not ok_dir:
            raise PermissionError(err_dir)
        if q_fd is None:
            return []
        os.close(q_fd)
        out: List[Dict[str, Any]] = []
        with _snapshot_read_lock(self.bus_dir, ("federation", "pull_queue"), "pull_queue.lock"):
            ok_q, all_jobs, err_q = read_pull_queue_map_no_symlink(self.bus_dir)
            if not ok_q:
                raise PermissionError(err_q)
            for job in all_jobs.values():
                if not isinstance(job, dict):
                    continue
                if job.get("target_agent_id") != aid:
                    continue
                if status is not None and job.get("status") != status:
                    continue
                if status == "queued" and job.get("cancelled"):
                    continue
                out.append(copy.deepcopy(job))
        out.sort(key=lambda j: ((_finite_nonneg_ts(j.get("created_at")) or 0.0), str(j.get("job_id") or "")))
        return out

    def cancel(
        self,
        job_id: str,
        *,
        reason: str = "cancelled",
        requester_agent_id: str = "",
        team_id: str = "",
        owner_auth: Any = None,
        auth_token: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> Optional[Dict[str, Any]]:
        clean_req = validate_agent_id(requester_agent_id) if requester_agent_id else ""
        clean_team = validate_team_id(team_id, allow_empty=True)
        # Validate environment & pre-auth before opening queue file
        self._check_tainted_env(env, action="cancel")
        with self._lock():
            job = self._read_job_no_symlink_locked(job_id)
            if not isinstance(job, dict):
                self._authorize_dispatcher(
                    action="cancel",
                    caller_agent_id=clean_req,
                    team_id=clean_team,
                    owner_auth=owner_auth,
                    auth_token=auth_token,
                    env=env,
                )
                return None
            fp = self._job_file(job_id)
            self._authorize_dispatcher(
                action="cancel",
                caller_agent_id=clean_req,
                team_id=clean_team,
                job=job,
                owner_auth=owner_auth,
                auth_token=auth_token,
                env=env,
            )
            if job.get("status") in _PULL_TERMINAL_STATUSES:
                return copy.deepcopy(job)
            job["cancelled"] = True
            job["cancel_reason"] = str(reason or "cancelled")
            job["status"] = "cancelled"
            job["error"] = str(reason or "cancelled")
            job["finished_at"] = time.time()
            _atomic_write_json(fp, job)
            return copy.deepcopy(job)

    def peek_summary(
        self,
        agent_id: str,
        *,
        auth_token: Optional[str],
        bus_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Return zero-payload pending counts and an opaque SHA-256 watermark for `agent_id`.

        Accepts `'full'` and `'peek'` tokens strictly bound to `agent_id` (active, non-revoked).
        Counts queued (non-cancelled) pull jobs plus pending `leader_events` matching `op_pull_inbox`.
        Never creates directories on disk and never leaks job/event payloads or plaintext IDs.
        """
        aid = validate_agent_id(agent_id)
        eff_bus_dir = _resolve_bus_dir(bus_dir) if bus_dir is not None else self.bus_dir
        if not auth_token or (
            verify_agent_token(
                auth_token,
                agent_id=aid,
                bus_dir=eff_bus_dir,
                allowed_scopes=(TOKEN_SCOPE_FULL, TOKEN_SCOPE_PEEK),
            )
            is None
        ):
            raise PermissionError(
                f"PRIVILEGE_ESCALATION_DENIED: invalid, revoked, or unauthorized token for pull_queue peek ({aid!r})"
            )

        ok_qdir, q_fd, err_qdir = open_dir_chain_no_symlink(eff_bus_dir, ("federation", "pull_queue"))
        if not ok_qdir:
            raise PermissionError(err_qdir)
        pending_job_items: List[Tuple[str, float]] = []
        if q_fd is not None:
            os.close(q_fd)
            queue_obj = self if eff_bus_dir == self.bus_dir else PullWorkerQueue(eff_bus_dir)
            with queue_obj._lock():
                ok_q, all_jobs, err_q = read_pull_queue_map_no_symlink(eff_bus_dir)
                if not ok_q:
                    raise PermissionError(err_q)
                for jid_key, job in sorted(all_jobs.items()):
                    if not isinstance(job, dict):
                        continue
                    if job.get("target_agent_id") != aid:
                        continue
                    if job.get("status") != "queued" or job.get("cancelled"):
                        continue
                    jid = str(job.get("job_id") or jid_key)
                    ts = (_finite_nonneg_ts(job.get("created_at")) or 0.0)
                    pending_job_items.append((jid, ts))
        pending_job_items.sort(key=lambda item: (item[1], item[0]))

        events_dir = os.path.join(federation_dir(eff_bus_dir), "leader_events", aid)
        pending_event_items: List[Tuple[str, float]] = []
        if os.path.isdir(events_dir):
            try:
                ev_names = sorted(
                    fn for fn in os.listdir(events_dir) if fn.endswith(".json") and not fn.endswith(".tmp")
                )
            except OSError:
                ev_names = []
            for fn in ev_names:
                ev = _read_json(os.path.join(events_dir, fn), None)
                if not isinstance(ev, dict):
                    continue
                eid = str(ev.get("event_id") or fn)
                ts = float(ev.get("created_at") or 0.0)
                pending_event_items.append((eid, ts))
        pending_event_items.sort(key=lambda item: (item[1], item[0]))

        pending_jobs = len(pending_job_items)
        pending_events = len(pending_event_items)
        pending = pending_jobs + pending_events
        if pending == 0:
            return {
                "agent_id": aid,
                "pending": 0,
                "pending_jobs": 0,
                "pending_events": 0,
                "watermark": "",
                "latest_created_at_ms": None,
                "oldest_created_at": None,
            }

        wm_payload = json.dumps(
            {
                "jobs": [[jid, ts] for jid, ts in pending_job_items],
                "events": [[eid, ts] for eid, ts in pending_event_items],
            },
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        watermark = hashlib.sha256(wm_payload).hexdigest()[:24]
        all_ts = [ts for _, ts in pending_job_items] + [ts for _, ts in pending_event_items]
        latest_created_at_ms = int(round(max(all_ts) * 1000))
        oldest_created_at = min(all_ts)
        return {
            "agent_id": aid,
            "pending": pending,
            "pending_jobs": pending_jobs,
            "pending_events": pending_events,
            "watermark": watermark,
            "latest_created_at_ms": latest_created_at_ms,
            "oldest_created_at": oldest_created_at,
        }

    def get(self, job_id: str) -> Optional[Dict[str, Any]]:
        clean_id = validate_pull_job_id(job_id)
        ok_j, job, err_j = read_pull_job_no_symlink(self.bus_dir, clean_id)
        if not ok_j:
            raise PermissionError(err_j)
        return copy.deepcopy(job) if isinstance(job, dict) else None


def enqueue_pull_job(
    target_agent_id: str,
    prompt: str,
    *,
    job_id: Optional[str] = None,
    team_id: str = "",
    from_agent_id: str = "",
    metadata: Optional[Dict[str, Any]] = None,
    owner_auth: Any = None,
    auth_token: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    bus_dir: Optional[str] = None,
) -> Dict[str, Any]:
    return PullWorkerQueue(bus_dir).enqueue(
        target_agent_id,
        prompt,
        job_id=job_id,
        team_id=team_id,
        from_agent_id=from_agent_id,
        metadata=metadata,
        owner_auth=owner_auth,
        auth_token=auth_token,
        env=env,
    )


def claim_pull_job(
    agent_id: str,
    *,
    job_id: Optional[str] = None,
    auth_token: Optional[str] = None,
    bus_dir: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    return PullWorkerQueue(bus_dir).claim(agent_id, job_id=job_id, auth_token=auth_token)


def complete_pull_job(
    job_id: str,
    agent_id: str,
    *,
    status: str = "done",
    result_text: str = "",
    error: str = "",
    auth_token: Optional[str] = None,
    bus_dir: Optional[str] = None,
) -> Dict[str, Any]:
    return PullWorkerQueue(bus_dir).complete(
        job_id,
        agent_id,
        status=status,
        result_text=result_text,
        error=error,
        auth_token=auth_token,
    )


def cancel_pull_job(
    job_id: str,
    *,
    reason: str = "cancelled",
    requester_agent_id: str = "",
    team_id: str = "",
    owner_auth: Any = None,
    auth_token: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    bus_dir: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    return PullWorkerQueue(bus_dir).cancel(
        job_id,
        reason=reason,
        requester_agent_id=requester_agent_id,
        team_id=team_id,
        owner_auth=owner_auth,
        auth_token=auth_token,
        env=env,
    )


def get_pull_job(job_id: str, *, bus_dir: Optional[str] = None) -> Optional[Dict[str, Any]]:
    return PullWorkerQueue(bus_dir).get(job_id)


def _serialize_team_policy_mutation(fn):
    import functools
    @functools.wraps(fn)
    def wrapped(*args, **kwargs):
        try:
            import team_mirrors
        except ImportError:
            from bridge import team_mirrors
        bus_dir = _resolve_bus_dir(kwargs.get("bus_dir"))
        with team_mirrors.policy_lock(bus_dir):
            # Match the wrapped function's owner gate *before* any revision
            # mutation, so denied requests cannot revoke another user's work.
            assert_owner_auth(kwargs.get("owner_auth"), action=fn.__name__,
                              bus_dir=bus_dir, env=kwargs.get("env"))
            if fn.__name__ in ("update_agent", "delete_agent", "revoke_agent"):
                actor = args[0] if args else kwargs.get("agent_id", "")
                affected = []
                for team in list_teams(bus_dir=bus_dir):
                    members = list(team.get("members") or []) + list(team.get("co_leaders") or []) + [team.get("leader_agent_id")]
                    if actor in members:
                        affected.append(team.get("team_id"))
            else:
                affected = [args[0] if args else kwargs.get("team_id", "")]
            # Bump before the registry commit: an interrupted mutation can only
            # revoke conservatively, never revive pre-mutation queued work.
            for tid in affected:
                if tid:
                    team_mirrors.bump_team_mirror_revision(bus_dir, tid)
            return fn(*args, **kwargs)
    return wrapped

for _team_mutation_name in ("create_team", "update_team", "set_team_leader", "add_team_member", "remove_team_member", "delete_team", "update_agent", "delete_agent", "revoke_agent"):
    globals()[_team_mutation_name] = _serialize_team_policy_mutation(globals()[_team_mutation_name])

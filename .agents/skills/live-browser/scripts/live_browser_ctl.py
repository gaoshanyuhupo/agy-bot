#!/usr/bin/env python3
"""CLI & Python SDK for AGY Live Browser Hub + SyncLiveBridge for open_google_browser()."""

from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time
from typing import Any, Mapping
import urllib.parse

import requests

# Fixed release/repository layouts only, never caller-controlled import roots.
_script_path = Path(__file__).resolve()
_upload_package_roots = [_script_path.parent.parent / "pkg"]
if len(_script_path.parents) > 4:
    _upload_package_roots.append(_script_path.parents[4])
for _package_root in _upload_package_roots:
    if (_package_root / "browser_hub" / "__init__.py").is_file():
        if str(_package_root) not in sys.path:
            sys.path.insert(0, str(_package_root))
        break


def _import_server_module() -> Any:
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import live_browser_server

    return live_browser_server


def _import_cdp_bridge_module() -> Any:
    scripts_dir = str(Path(__file__).resolve().parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    import cdp_live_bridge

    return cdp_live_bridge

CONFIG_DIR = Path(os.environ.get("AGY_LIVE_BROWSER_CONFIG_DIR", str(Path.home() / ".config/agy-live-browser")))
CONFIG_FILE = CONFIG_DIR / "config.json"
LOCAL_TOKEN_FILE = CONFIG_DIR / "local.token"
DEFAULT_BASE_URL = "http://127.0.0.1:18795"
_TAB_CMD_ID_RE = re.compile(r"^[A-Za-z0-9_:-]{1,48}$")
MAX_NAV_TOAST_LEN = 160
_MAX_PENDING_TOASTS = 4
_CTL_MAX_TOAST_INPUT_CHARS = 2048
_CTL_ANSI_CSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_CTL_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]+")
_CTL_SAFE_HOST_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*|\[[0-9A-Fa-f:.]{2,45}\])$"
)
_CTL_URL_CREDS_RE = re.compile(r"(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,31}://)([^\s/@]+)@")
_CTL_URL_QUERY_RE = re.compile(r"(?<![A-Za-z0-9+.-])([a-zA-Z][a-zA-Z0-9+.-]{0,31}://[^\s?#]+)[?#][^\s]*")
_CTL_BARE_CREDS_RE = re.compile(r"(?<![^\s(\['\"<>=,;])[^\s:@/]{1,64}:[^\s/]{1,128}@(?=[A-Za-z0-9\[])")
_CTL_BARE_URL_QUERY_RE = re.compile(
    r"(?<![^\s(\['\"<>=,;@])([A-Za-z0-9_~:%-]*[./][A-Za-z0-9._~:/%-]*)[?#][^\s)\]'\"<>]+"
)
_CTL_UNIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_:])/(?:home|root|etc|var|tmp|usr|opt|srv|proc|sys|mnt|Users)/[^\s,;)'\"`]+"
)
_CTL_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])[A-Za-z]:\\[^\s,;)'\"`]+")
_CTL_SECRET_REDACT_RE = re.compile(
    r"(?:"
    r"bot\d+:[A-Za-z0-9_-]{8,}"
    r"|(?i:x-live-token\s*[:=]\s*)[A-Za-z0-9._-]{6,}"
    r"|(?i:bearer\s+)[A-Za-z0-9._-]{10,}"
    r"|(?<![A-Za-z0-9_])hvs\.[A-Za-z0-9._-]{8,}"
    r"|(?<![A-Za-z0-9_])gh[pousr]_[A-Za-z0-9_]{10,}"
    r"|(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{10,}"
    r"|(?<![A-Za-z0-9_])sk-[A-Za-z0-9._-]{12,}"
    r"|(?<![A-Za-z0-9_])AIza[A-Za-z0-9_-]{16,}"
    r"|(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}"
    r"|(?<![A-Za-z0-9_])xox[baprs]-[A-Za-z0-9-]{10,}"
    r")"
)


def sanitize_toast_text(raw: Any, *, max_len: int = MAX_NAV_TOAST_LEN) -> str:
    """Linear-time toast sanitizer (strips ANSI, control chars, creds/queries, host paths, tokens; bounds <= 160 chars)."""
    try:
        srv = _import_server_module()
        if hasattr(srv, "sanitize_toast_text"):
            return str(srv.sanitize_toast_text(raw, max_len=max_len))
    except Exception:
        pass
    limit = max(1, min(int(max_len), MAX_NAV_TOAST_LEN))
    if isinstance(raw, str):
        text = raw[:_CTL_MAX_TOAST_INPUT_CHARS]
    else:
        text = str(raw or "")[:_CTL_MAX_TOAST_INPUT_CHARS]
    text = _CTL_ANSI_CSI_RE.sub("", text)
    text = _CTL_CTRL_CHAR_RE.sub(" ", text)
    text = _CTL_URL_CREDS_RE.sub(r"\1", text)
    text = _CTL_URL_QUERY_RE.sub(r"\1", text)
    text = _CTL_BARE_CREDS_RE.sub("[REDACTED]@", text)
    text = _CTL_BARE_URL_QUERY_RE.sub(r"\1", text)
    text = _CTL_UNIX_PATH_RE.sub("[path]", text)
    text = _CTL_WIN_PATH_RE.sub("[path]", text)
    text = _CTL_SECRET_REDACT_RE.sub("[REDACTED]", text)
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return ""
    if len(text) > limit:
        text = text[: max(1, limit - 1)].rstrip() + "…"
    return text


def sanitize_navigation_error_toast(
    exc_or_msg: Any = None,
    *,
    url: str | None = None,
    blocked_google: bool = False,
) -> str:
    """Map navigation exceptions or policy blocks to a controlled, sanitized Chinese toast (<=160 chars)."""
    try:
        srv = _import_server_module()
        if hasattr(srv, "sanitize_navigation_error_toast"):
            return str(
                srv.sanitize_navigation_error_toast(
                    exc_or_msg,
                    url=url,
                    blocked_google=blocked_google,
                )
            )
    except Exception:
        pass
    host = ""
    raw_url = str(url or "").strip()
    if raw_url:
        try:
            parts = urllib.parse.urlsplit(raw_url)
            if (parts.scheme or "").lower() in ("http", "https"):
                cand = (parts.hostname or "").strip().lower()
                if ":" in cand and not (cand.startswith("[") and cand.endswith("]")):
                    cand = f"[{cand}]"
                if cand and len(cand) <= 60 and _CTL_SAFE_HOST_RE.fullmatch(cand):
                    host = cand
        except Exception:
            host = ""
    host_suffix = f"（{host}）" if host else ""
    if blocked_google:
        return sanitize_toast_text(
            f"⚠️ 安全策略拦截：当前 Profile 未获 Google/Gmail/YouTube 域访问授权{host_suffix}",
            max_len=MAX_NAV_TOAST_LEN,
        )
    upper = str(exc_or_msg or "").upper()
    if "ERR_NAME_NOT_RESOLVED" in upper or "NS_ERROR_UNKNOWN_HOST" in upper:
        msg = f"⚠️ 无法解析域名{host_suffix}，请检查网址拼写或网络连接"
    elif "ERR_PROXY_CONNECTION_FAILED" in upper or "ERR_TUNNEL_CONNECTION_FAILED" in upper:
        msg = f"⚠️ 代理节点连接失败{host_suffix}，请检查当前出口节点状态"
    elif "ERR_CONNECTION_REFUSED" in upper or "NS_ERROR_CONNECTION_REFUSED" in upper:
        msg = f"⚠️ 目标站点拒绝连接{host_suffix}，请稍后重试"
    elif "TIMED_OUT" in upper or "TIMEOUT" in upper or "TIMED OUT" in upper:
        msg = f"⚠️ 页面加载超时{host_suffix}，请检查网络或代理出口后重试"
    elif "ERR_INTERNET_DISCONNECTED" in upper or "NS_ERROR_OFFLINE" in upper:
        msg = "⚠️ 网络连接中断，无法打开目标网页"
    elif "ERR_CERT_" in upper or "ERR_SSL_" in upper or "SEC_ERROR_" in upper:
        msg = f"⚠️ 目标站点证书校验失败{host_suffix}，已终止访问"
    elif "ERR_TOO_MANY_REDIRECTS" in upper:
        msg = f"⚠️ 网页重定向次数过多{host_suffix}，无法完成跳转"
    elif "INVALID URL" in upper or "CANNOT NAVIGATE" in upper:
        msg = "⚠️ 网址格式无效，请检查后重新输入"
    else:
        msg = f"⚠️ 打开网页失败{host_suffix}，请检查网址或网络连接后重试"
    return sanitize_toast_text(msg, max_len=MAX_NAV_TOAST_LEN)


def _sanitize_tab_cmd_id(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip()
    if not val or not _TAB_CMD_ID_RE.match(val):
        return None
    return val


def _parse_strict_int_no_ws(raw: Any) -> int | None:
    """Parse a strict ASCII integer rejecting bools, floats, leading zeros, and any whitespace."""
    if raw is None or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        if not raw or any(ch.isspace() for ch in raw):
            return None
        digits = raw[1:] if raw.startswith("-") else raw
        if not digits or not digits.isascii() or not digits.isdigit():
            return None
        if len(digits) > 1 and digits.startswith("0"):
            return None
        try:
            return int(raw)
        except (TypeError, ValueError):
            return None
    return None


def _parse_strict_positive_int(raw: Any) -> int | None:
    """Return a strict positive integer (> 0, not bool, no whitespace) or None."""
    val = _parse_strict_int_no_ws(raw)
    return val if (val is not None and val > 0) else None


def _validate_positive_timeout(raw: Any, default: float = 600.0) -> float:
    """Validate timeout is a positive finite number (rejects bool, <=0, NaN, inf)."""
    val = default if raw is None else raw
    if isinstance(val, bool):
        raise ValueError("timeout must be a positive finite number, not bool")
    try:
        num = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid timeout: {raw!r}") from exc
    if not math.isfinite(num) or num <= 0:
        raise ValueError(f"timeout must be a positive finite number, got {raw!r}")
    return num


def resolve_tg_identity(
    *,
    explicit_user_id: Any = None,
    explicit_chat_id: Any = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve Telegram caller identity for internal Live Browser requests.

    Priority: explicit args > AGY_LIVE_USER_ID > AGY_BOT_CHAT_ID.
    - Pure local CLI (no explicit args and neither env var set/non-empty) returns {}.
    - Only a strict positive integer private DM ID binds `user_id` + `chat_id` + `source="tg_cmd"`.
    - Negative group IDs (`-100...`), `"0"`, `"abc"`, whitespace, or invalid env strings NEVER
      infer a positive `user_id`; they carry `source="tg_cmd"` + raw/negative `chat_id` (or
      invalid `user_id`) so the server fails closed with HTTP 403 and never sends cards to groups.
    """
    if explicit_user_id is not None:
        uid = _parse_strict_positive_int(explicit_user_id)
        if uid is None:
            raise ValueError("user_id must be a strict positive integer")
        if explicit_chat_id is not None:
            if isinstance(explicit_chat_id, bool):
                raise ValueError("chat_id must not be a boolean")
            cid_int = _parse_strict_int_no_ws(explicit_chat_id)
            if cid_int is None:
                raise ValueError("chat_id must be a strict integer")
            return {"source": "tg_cmd", "user_id": uid, "chat_id": cid_int}
        return {"source": "tg_cmd", "user_id": uid, "chat_id": uid}

    if explicit_chat_id is not None:
        if isinstance(explicit_chat_id, bool):
            raise ValueError("chat_id must not be a boolean")
        cid_int = _parse_strict_int_no_ws(explicit_chat_id)
        if cid_int is not None and cid_int > 0:
            return {"source": "tg_cmd", "user_id": cid_int, "chat_id": cid_int}
        return {
            "source": "tg_cmd",
            "chat_id": cid_int if cid_int is not None else str(explicit_chat_id),
        }

    e = os.environ if env is None else env
    raw_env_uid = e.get("AGY_LIVE_USER_ID")
    raw_env_cid = e.get("AGY_BOT_CHAT_ID")
    has_env_uid = raw_env_uid is not None and raw_env_uid != ""
    has_env_cid = raw_env_cid is not None and raw_env_cid != ""
    if not has_env_uid and not has_env_cid:
        return {}

    if has_env_uid:
        uid = _parse_strict_positive_int(raw_env_uid)
        if uid is None:
            bad_uid = _parse_strict_int_no_ws(raw_env_uid)
            out: dict[str, Any] = {
                "source": "tg_cmd",
                "user_id": bad_uid if bad_uid is not None else str(raw_env_uid),
            }
            if has_env_cid:
                cid_parsed = _parse_strict_int_no_ws(raw_env_cid)
                out["chat_id"] = cid_parsed if cid_parsed is not None else str(raw_env_cid)
            return out
        if has_env_cid:
            cid_parsed = _parse_strict_int_no_ws(raw_env_cid)
            if cid_parsed is None or cid_parsed <= 0:
                return {
                    "source": "tg_cmd",
                    "user_id": uid,
                    "chat_id": cid_parsed if cid_parsed is not None else str(raw_env_cid),
                }
            return {"source": "tg_cmd", "user_id": uid, "chat_id": cid_parsed}
        return {"source": "tg_cmd", "user_id": uid, "chat_id": uid}

    cid_int = _parse_strict_int_no_ws(raw_env_cid)
    if cid_int is not None and cid_int > 0:
        return {"source": "tg_cmd", "user_id": cid_int, "chat_id": cid_int}
    return {
        "source": "tg_cmd",
        "chat_id": cid_int if cid_int is not None else str(raw_env_cid),
    }


_IGNORED_BOT_ENV_KEYS = frozenset(
    {"bak", "tmp", "example", "sample", "orig", "old", "swp", "dist", "disabled"}
)
_BOT_ENV_KEY_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")
_ALLOWED_OWNER_KINDS = frozenset({"agy_bot", "external_harness", "human"})
_OWNER_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,31}\Z", re.ASCII)
_ALLOWED_NOTIFY_CHANNELS = frozenset({"telegram", "webui", "none"})
_EXTERNAL_HARNESS_FORBIDDEN_FIELDS = frozenset(
    {
        "bot",
        "bot_id",
        "owner_bot",
        "owner_bot_id",
        "user_id",
        "chat_id",
        "chat_scope",
        "source",
        "from_card",
        "message_id",
    }
)
_AMBIENT_TG_IDENTITY_ENV_KEYS = (
    "AGY_LIVE_USER_ID",
    "AGY_BOT_CHAT_ID",
    "AGY_BOT_HANDLE",
    "AGY_BOT_CHAT_SCOPE",
    "AGY_CHAT_SCOPE",
)


def validate_owner_kind(raw: Any) -> str | None:
    """Strictly validate optional `owner_kind` (`agy_bot` | `external_harness` | `human`).

    Rejects uppercase, leading/trailing whitespace, control characters, empty strings,
    non-strings, and unknown values.
    """
    if raw is None:
        return None
    if not isinstance(raw, str) or raw not in _ALLOWED_OWNER_KINDS:
        raise ValueError(
            f"Invalid owner_kind {raw!r}; allowed: {', '.join(sorted(_ALLOWED_OWNER_KINDS))}"
        )
    return raw


def validate_owner_id(raw: Any) -> str | None:
    """Strictly validate optional `owner_id` matching `^[a-z0-9][a-z0-9._-]{0,31}$`."""
    if raw is None:
        return None
    if not isinstance(raw, str) or not _OWNER_ID_RE.fullmatch(raw):
        raise ValueError(f"Invalid owner_id {raw!r}; must match ^[a-z0-9][a-z0-9._-]{{0,31}}$")
    return raw


def validate_notify_channel(raw: Any) -> str | None:
    """Strictly validate optional `notify_channel` (`telegram` | `webui` | `none`).

    Rejects uppercase, leading/trailing whitespace, control characters, empty strings,
    non-strings, and unknown values.
    """
    if raw is None:
        return None
    if not isinstance(raw, str) or raw not in _ALLOWED_NOTIFY_CHANNELS:
        raise ValueError(
            f"Invalid notify_channel {raw!r}; allowed: {', '.join(sorted(_ALLOWED_NOTIFY_CHANNELS))}"
        )
    return raw


def resolve_notify_settings(
    notify_channel: Any = None,
    *,
    no_notify: bool = False,
    notify: bool | None = None,
) -> tuple[str | None, bool | None]:
    """Validate `notify_channel` and resolve `(takeover_notify_channel, effective_notify)`.

    - `notify_channel="none"` -> suppresses TG Live Card (`effective_notify=False`), forwards `"none"`.
    - `notify_channel="webui"` -> suppresses TG Live Card (`effective_notify=False`), forwards `"webui"`.
    - `notify_channel="telegram"` with `no_notify=True` or `notify=False` -> fail-closed `ValueError`.
    - `notify_channel in ("webui", "none")` with explicit `notify=True` -> fail-closed `ValueError`.
    - `notify_channel=None` -> preserves legacy `--no-notify` / `notify` semantics.
    """
    clean_channel = validate_notify_channel(notify_channel)
    if not isinstance(no_notify, bool):
        raise ValueError("no_notify must be a boolean")
    if notify is not None and not isinstance(notify, bool):
        raise ValueError("notify must be a boolean or None")
    explicit_notify: bool | None = False if no_notify else notify

    if clean_channel is None:
        return None, explicit_notify
    if clean_channel == "telegram":
        if explicit_notify is False:
            raise ValueError(
                "Conflicting notification flags: --notify-channel telegram cannot be combined with --no-notify / notify=False"
            )
        return "telegram", True
    if explicit_notify is True:
        raise ValueError(
            f"Conflicting notification flags: --notify-channel {clean_channel} cannot be combined with notify=True"
        )
    return clean_channel, False


def _find_ambient_tg_env_keys(env: Mapping[str, str] | None = None) -> list[str]:
    """Return sorted non-empty Telegram/Bot identity env var names (never values) present in `env`."""
    e = os.environ if env is None else env
    hits: list[str] = []
    for key, val in e.items():
        if not isinstance(key, str):
            continue
        if (key.startswith("AGY_TG_") or key in _AMBIENT_TG_IDENTITY_ENV_KEYS) and str(val or "").strip():
            hits.append(key)
    return sorted(hits)


def assert_pure_external_harness_payload(payload: Mapping[str, Any]) -> None:
    """Fail closed if an `external_harness` request payload or query dict carries any TG/Bot spoof field."""
    bad_keys = sorted(str(k) for k in payload.keys() if str(k) in _EXTERNAL_HARNESS_FORBIDDEN_FIELDS)
    if bad_keys:
        raise ValueError(
            f"T2 Anti-Spoofing: external_harness request forbids Telegram/Bot identity field(s): {', '.join(bad_keys)}"
        )


def validate_owner_identity_preflight(
    *,
    owner_kind: str | None = None,
    explicit_bot: Any = None,
    explicit_user_id: Any = None,
    explicit_chat_id: Any = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Validate owner kind against explicit CLI flags and ambient Telegram/Bot env vars (fail-closed).

    Returns resolved `bot` target (`str | None`):
    - `external_harness`: rejects ANY explicit `--bot`/`--user-id`/`chat_id` or non-empty
      `AGY_TG_*` / ambient TG identity env var (never strips and continues); returns `None`.
    - `human`: in a clean standalone environment with no `--bot`/`--user-id`/`chat_id` and no
      ambient TG env vars, returns `None` (avoids fabricating default bot fields); when explicit
      bot/TG identity or ambient TG env vars are present, enforces standard bot/TG validation.
    - `agy_bot` or `None`: enforces existing `resolve_bot_target()` and `resolve_tg_identity()`.
    """
    clean_kind = validate_owner_kind(owner_kind)
    if clean_kind == "external_harness":
        if explicit_bot is not None:
            raise ValueError("T2 Anti-Spoofing: --owner-kind external_harness forbids --bot")
        if explicit_user_id is not None or explicit_chat_id is not None:
            raise ValueError("T2 Anti-Spoofing: --owner-kind external_harness forbids --user-id / chat_id")
        tg_env_hits = _find_ambient_tg_env_keys(env=env)
        if tg_env_hits:
            raise ValueError(
                "T2 Anti-Spoofing: --owner-kind external_harness rejected in Telegram/Bot environment "
                f"({', '.join(tg_env_hits)})"
            )
        return None

    if clean_kind == "human":
        has_ambient_tg = bool(_find_ambient_tg_env_keys(env=env))
        if (
            explicit_bot is None
            and explicit_user_id is None
            and explicit_chat_id is None
            and not has_ambient_tg
        ):
            return None
        resolved_bot = resolve_bot_target(explicit_bot, env=env)
        if explicit_user_id is not None or explicit_chat_id is not None:
            resolve_tg_identity(
                explicit_user_id=explicit_user_id,
                explicit_chat_id=explicit_chat_id,
                env=env,
            )
        return resolved_bot

    resolved_bot = resolve_bot_target(explicit_bot, env=env)
    if explicit_user_id is not None or explicit_chat_id is not None:
        resolve_tg_identity(
            explicit_user_id=explicit_user_id,
            explicit_chat_id=explicit_chat_id,
            env=env,
        )
    return resolved_bot


def _parse_env_file_bot_key(raw_env_file: Any) -> str | None:
    """Extract canonical bridge bot key from `AGY_TG_ENV_FILE` (`.env` -> `main`, `.env.<k>` -> `<k>`)."""
    if raw_env_file is None:
        return None
    raw = str(raw_env_file)
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        return None
    val = raw.strip()
    if not val or val.endswith("/") or val.endswith("\\"):
        return None
    p = Path(val)
    if ".." in p.parts or any(seg == ".." for seg in re.split(r"[/\\]", val)):
        return None
    name = p.name
    if name == ".env":
        return "main"
    if name.startswith(".env.") and len(name) > 5:
        key = name[5:]
        if (
            "." not in key
            and key.lower() not in _IGNORED_BOT_ENV_KEYS
            and _BOT_ENV_KEY_RE.fullmatch(key)
        ):
            return key
    return None


def _detect_ambient_bot_identity(env: Mapping[str, str] | None = None) -> tuple[str | None, str | None]:
    """Return `(bot_key, bot_id)` of the spawning Telegram bridge process without exposing tokens."""
    e = os.environ if env is None else env
    bot_key = _parse_env_file_bot_key(e.get("AGY_TG_ENV_FILE"))
    bot_id: str | None = None
    tok = str(e.get("AGY_TG_BOT_TOKEN") or "").strip()
    if ":" in tok:
        prefix = tok.split(":", 1)[0].strip()
        if prefix.isascii() and prefix.isdigit():
            bot_id = prefix
    return bot_key, bot_id


def _detect_current_bot_hint(env: Mapping[str, str] | None = None) -> str:
    """Detect which Telegram bot spawned the current agent process without exposing tokens."""
    bot_key, bot_id = _detect_ambient_bot_identity(env=env)
    if bot_key:
        return bot_key
    if bot_id:
        return bot_id
    return "sg"


def resolve_bot_target(
    explicit_bot: Any = None,
    *,
    env: Mapping[str, str] | None = None,
) -> str:
    """Resolve target bot key/ID and fail closed on cross-bot overrides inside a Telegram bridge turn.

    - None / "" / "auto": auto-detects the spawning bot (`AGY_TG_ENV_FILE` > `AGY_TG_BOT_TOKEN` > `"sg"`).
    - Inside an active Telegram bridge turn (`AGY_BOT_CHAT_ID` or `AGY_BOT_HANDLE` set alongside
      `AGY_TG_ENV_FILE` / `AGY_TG_BOT_TOKEN`), refuses explicit `--bot <other>` overrides targeting
      a different bot so one bot can never misroute Live Cards or sessions into another bot's DM.
    - Outside Telegram bridge turns (standalone CLI/cron), explicit `--bot <key>` remains permitted.
    """
    e = os.environ if env is None else env
    env_key, env_id = _detect_ambient_bot_identity(env=e)
    req = "" if explicit_bot is None else str(explicit_bot).strip()
    if not req or req.lower() == "auto":
        return _detect_current_bot_hint(env=e)

    in_tg_turn = bool(env_key or env_id) and bool(
        str(e.get("AGY_BOT_CHAT_ID") or "").strip()
        or str(e.get("AGY_BOT_HANDLE") or "").strip()
    )
    if in_tg_turn:
        allowed_aliases = {a.lower() for a in (env_key, env_id) if a}
        req_low = req.lower()
        if req_low not in allowed_aliases:
            owner_desc = f"机器人 '{env_key}'" if env_key is not None else f"机器人 ID '{env_id}'"
            raise ValueError(
                f"安全隔离拦截：当前 Telegram 会话归属{owner_desc}，"
                f"禁止通过 --bot '{req}' 跨机器人拉起或操控浏览器；请省略 --bot（默认 auto 自动绑定当前机器人）。"
            )
    return req


def _load_hub_conn() -> tuple[str, str]:
    base = DEFAULT_BASE_URL
    if CONFIG_FILE.is_file():
        try:
            cfg = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            host = cfg.get("host", "127.0.0.1")
            port = cfg.get("port", 18795)
            base = f"http://{host}:{port}"
        except Exception:
            pass
    tok = LOCAL_TOKEN_FILE.read_text(encoding="utf-8").strip() if LOCAL_TOKEN_FILE.is_file() else ""
    return base, tok


class LiveBrowserClient:
    """Client for controlling the persistent AsyncCamoufox Live Browser Hub."""

    def __init__(
        self,
        bot: str | None = None,
        *,
        user_id: int | str | None = None,
        chat_id: int | str | None = None,
        owner_kind: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.base_url, self.token = _load_hub_conn()
        self._owner_kind: str | None = validate_owner_kind(owner_kind)
        self._env: Mapping[str, str] | None = env
        self.bot: str | None = validate_owner_identity_preflight(
            owner_kind=self._owner_kind,
            explicit_bot=bot,
            explicit_user_id=user_id,
            explicit_chat_id=chat_id,
            env=env,
        )
        self._explicit_user_id: Any = None
        self._explicit_chat_id: Any = None
        if user_id is not None or chat_id is not None:
            # Validate explicit arguments immediately at construction time
            resolve_tg_identity(explicit_user_id=user_id, explicit_chat_id=chat_id, env=env)
            self._explicit_user_id = user_id
            self._explicit_chat_id = chat_id
        self.session = requests.Session()
        self.session.trust_env = False  # Always direct to 127.0.0.1

    def _omit_bot_identity(self) -> bool:
        return getattr(self, "_owner_kind", None) == "external_harness" or self.bot is None

    def _assert_pure_external_harness_payload(self, payload: Mapping[str, Any]) -> None:
        if getattr(self, "_owner_kind", None) == "external_harness":
            assert_pure_external_harness_payload(payload)

    def _identity_payload(
        self,
        *,
        user_id: Any = None,
        chat_id: Any = None,
    ) -> dict[str, Any]:
        owner_kind = getattr(self, "_owner_kind", None)
        env = getattr(self, "_env", None)
        eff_uid = user_id if user_id is not None else self._explicit_user_id
        eff_cid = chat_id if chat_id is not None else self._explicit_chat_id
        if owner_kind == "external_harness":
            validate_owner_identity_preflight(
                owner_kind="external_harness",
                explicit_bot=None,
                explicit_user_id=eff_uid,
                explicit_chat_id=eff_cid,
                env=env,
            )
            return {}
        return resolve_tg_identity(explicit_user_id=eff_uid, explicit_chat_id=eff_cid, env=env)

    @property
    def user_id(self) -> int | None:
        ident = self._identity_payload()
        return _parse_strict_positive_int(ident.get("user_id"))

    @property
    def chat_id(self) -> int | str | None:
        ident = self._identity_payload()
        return ident.get("chat_id")

    def _headers(self) -> dict[str, str]:
        return {"X-Live-Token": self.token}

    def is_alive(self) -> bool:
        try:
            r = self.session.get(f"{self.base_url}/healthz", timeout=1.5)
            return r.status_code == 200
        except Exception:
            return False

    def yield_lock_if_idle(self) -> bool:
        if not self.token:
            return False
        try:
            r = self.session.post(
                f"{self.base_url}/internal/yield-lock",
                headers=self._headers(),
                timeout=8.0,
            )
            return r.status_code == 200 and bool(r.json().get("ok"))
        except Exception:
            return False

    def status(self, *, user_id: Any = None, chat_id: Any = None) -> dict[str, Any]:
        ident = self._identity_payload(user_id=user_id, chat_id=chat_id)
        kwargs: dict[str, Any] = {"headers": self._headers(), "timeout": 5.0}
        if ident:
            params: dict[str, Any] = {**ident}
            if not self._omit_bot_identity():
                params["bot"] = self.bot
            self._assert_pure_external_harness_payload(params)
            kwargs["params"] = params
        r = self.session.get(f"{self.base_url}/internal/status", **kwargs)
        r.raise_for_status()
        return r.json()

    def start(
        self,
        url: str | None = None,
        notify: bool = True,
        *,
        profile: str | None = None,
        os_name: str | None = None,
        locale: str | None = None,
        window: list[int] | str | None = None,
        mobile: bool = False,
        webgl_config: list[str] | str | None = None,
        block_webrtc: bool | None = None,
        geoip: bool | str | None = None,
        proxy: str | dict[str, str] | None = None,
        proxy_bao_ref: str | None = None,
        ephemeral: bool = False,
        restart: bool = False,
        allow_override: Any = False,
        user_id: Any = None,
        chat_id: Any = None,
        expected_session_gen: int | None = None,
    ) -> dict[str, Any]:
        ident = self._identity_payload(user_id=user_id, chat_id=chat_id)
        payload: dict[str, Any] = {"url": url, "notify": notify, **ident}
        if not self._omit_bot_identity():
            payload["bot"] = self.bot
        if expected_session_gen is not None:
            payload["expected_session_gen"] = expected_session_gen
        if profile is not None:
            payload["profile"] = profile
        if os_name is not None:
            payload["os"] = os_name
        if locale is not None:
            payload["locale"] = locale
        if window is not None:
            payload["window"] = window
        if mobile:
            payload["mobile"] = True
        if webgl_config is not None:
            payload["webgl_config"] = webgl_config
        if block_webrtc is not None:
            payload["block_webrtc"] = block_webrtc
        if geoip is not None:
            payload["geoip"] = geoip
        if proxy is not None:
            payload["proxy"] = proxy
        if proxy_bao_ref is not None:
            payload["proxy_bao_ref"] = proxy_bao_ref
        if ephemeral:
            payload["ephemeral"] = True
        if restart:
            payload["restart"] = True
        if allow_override is not False:
            payload["allow_override"] = allow_override
        self._assert_pure_external_harness_payload(payload)
        r = self.session.post(
            f"{self.base_url}/internal/start",
            headers=self._headers(),
            json=payload,
            timeout=65.0,
        )
        return r.json()

    def list_profiles(self) -> dict[str, Any]:
        ident = self._identity_payload()
        if self.is_alive() and self.token:
            kwargs: dict[str, Any] = {"headers": self._headers(), "timeout": 5.0}
            if ident:
                params: dict[str, Any] = {**ident}
                if not self._omit_bot_identity():
                    params["bot"] = self.bot
                self._assert_pure_external_harness_payload(params)
                kwargs["params"] = params
            r = self.session.get(f"{self.base_url}/internal/profiles", **kwargs)
            return r.json()
        raw_env_scope = (
            str(os.environ.get("AGY_BOT_CHAT_SCOPE") or os.environ.get("AGY_CHAT_SCOPE") or "").strip().lower()
        )
        raw_ident_scope = str(ident.get("chat_scope") or "").strip().lower()
        raw_env_cid = os.environ.get("AGY_BOT_CHAT_ID")
        has_env_non_dm_cid = (
            raw_env_cid is not None
            and raw_env_cid != ""
            and _parse_strict_positive_int(raw_env_cid) is None
        )
        is_group_or_non_dm = (
            raw_env_scope in ("group", "supergroup", "channel")
            or raw_ident_scope in ("group", "supergroup", "channel")
            or has_env_non_dm_cid
            or (
                bool(ident)
                and (
                    _parse_strict_positive_int(ident.get("user_id")) is None
                    or (
                        ident.get("chat_id") is not None
                        and _parse_strict_positive_int(ident.get("chat_id")) is None
                    )
                )
            )
        )
        if is_group_or_non_dm:
            return {"ok": True, "active_profile": None, "profiles": []}
        srv = _import_server_module()

        return {"ok": True, "active_profile": None, "profiles": srv.list_profiles()}

    def create_profile(self, name: str, overwrite: bool = False, **kwargs: Any) -> dict[str, Any]:
        payload = {"name": name, "overwrite": overwrite, **{k: v for k, v in kwargs.items() if v is not None}}
        self._assert_pure_external_harness_payload(payload)
        if self.is_alive() and self.token:
            r = self.session.post(
                f"{self.base_url}/internal/profiles",
                headers=self._headers(),
                json=payload,
                timeout=10.0,
            )
            return r.json()
        srv = _import_server_module()

        prof = srv.create_profile(name, kwargs, overwrite=overwrite)
        return {"ok": True, "profile": prof}

    def delete_profile(self, name: str) -> dict[str, Any]:
        if self.is_alive() and self.token:
            safe_name = urllib.parse.quote(name, safe="")
            r = self.session.delete(
                f"{self.base_url}/internal/profiles/{safe_name}",
                headers=self._headers(),
                timeout=10.0,
            )
            return r.json()
        srv = _import_server_module()

        return srv.delete_profile(name)

    def stop(
        self,
        *,
        force: bool = False,
        user_id: Any = None,
        chat_id: Any = None,
        expected_session_gen: int | None = None,
    ) -> dict[str, Any]:
        ident = self._identity_payload(user_id=user_id, chat_id=chat_id)
        req_kwargs: dict[str, Any] = {"headers": self._headers(), "timeout": 20.0}
        if ident or force or expected_session_gen is not None:
            body: dict[str, Any] = {**ident}
            if not self._omit_bot_identity():
                body["bot"] = self.bot
            if force:
                body["force"] = True
            if expected_session_gen is not None:
                body["expected_session_gen"] = expected_session_gen
            self._assert_pure_external_harness_payload(body)
            req_kwargs["json"] = body
        r = self.session.post(f"{self.base_url}/internal/stop", **req_kwargs)
        return r.json()

    def action(
        self,
        action: str,
        timeout_http: float = 120.0,
        *,
        expected_session_gen: int | None = None,
        **kwargs: Any,
    ) -> dict[str, Any]:
        call_uid = kwargs.pop("user_id", None)
        call_cid = kwargs.pop("chat_id", None)
        ident = self._identity_payload(user_id=call_uid, chat_id=call_cid)
        payload: dict[str, Any] = {"action": action, **ident, **kwargs}
        if not self._omit_bot_identity():
            payload.setdefault("bot", self.bot)
        if expected_session_gen is not None:
            payload["expected_session_gen"] = expected_session_gen
        if action == "wait_human" and "timeout" in payload and payload["timeout"] is not None:
            payload["timeout"] = _validate_positive_timeout(payload["timeout"])
        self._assert_pure_external_harness_payload(payload)
        r = self.session.post(
            f"{self.base_url}/internal/action",
            headers=self._headers(),
            json=payload,
            timeout=timeout_http,
        )
        return r.json()

    def update_config(self, **kwargs: Any) -> dict[str, Any]:
        call_uid = kwargs.pop("user_id", None)
        call_cid = kwargs.pop("chat_id", None)
        ident = self._identity_payload(user_id=call_uid, chat_id=call_cid)
        payload: dict[str, Any] = {**ident, **kwargs}
        if not self._omit_bot_identity():
            payload.setdefault("bot", self.bot)
        self._assert_pure_external_harness_payload(payload)
        r = self.session.post(
            f"{self.base_url}/internal/config",
            headers=self._headers(),
            json=payload,
            timeout=15.0,
        )
        return r.json()


# ---------------- Cooperative Sync Bridge for `open_google_browser()` ----------------


class SyncLiveBridge:
    """Wraps a sync Playwright BrowserContext to stream frames & honor human takeover."""

    def __init__(
        self,
        raw_ctx: Any,
        bot_hint: str | None = None,
        notify: bool | None = None,
        user_id: int | None = None,
        profile_dir: str | Path | None = None,
        pinned_launch: bool = False,
        chat_id: int | None = None,
        allow_google: bool = False,
        profile_name: str | None = None,
        owner_kind: str | None = None,
        owner_id: str | None = None,
        notify_channel: str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.raw_ctx = raw_ctx
        clean_owner_kind = validate_owner_kind(owner_kind)
        clean_owner_id = validate_owner_id(owner_id)
        clean_notify_channel, resolved_notify = resolve_notify_settings(
            notify_channel,
            notify=notify,
        )
        resolved_bot = validate_owner_identity_preflight(
            owner_kind=clean_owner_kind,
            explicit_bot=bot_hint,
            explicit_user_id=user_id,
            explicit_chat_id=chat_id,
            env=env,
        )
        self._owner_kind: str | None = clean_owner_kind
        self._owner_id: str | None = clean_owner_id
        self._notify_channel: str | None = clean_notify_channel
        if clean_owner_kind is not None or env is not None:
            self.client = LiveBrowserClient(
                bot=None if clean_owner_kind == "external_harness" else resolved_bot,
                user_id=user_id,
                chat_id=chat_id,
                owner_kind=clean_owner_kind,
                env=env,
            )
        else:
            self.client = LiveBrowserClient(bot=bot_hint, user_id=user_id, chat_id=chat_id)
        if clean_owner_kind is not None:
            self.client._owner_kind = clean_owner_kind
        if env is not None:
            self.client._env = env
        if clean_owner_kind == "external_harness" or (clean_owner_kind == "human" and resolved_bot is None):
            self.client.bot = None
        env_map = os.environ if env is None else env
        self.notify = (env_map.get("AGY_LIVE_NOTIFY", "1") != "0") if resolved_notify is None else resolved_notify
        self.enabled = self.client.is_alive() and bool(self.client.token)
        self.active_idx = 0
        self._in_checkpoint = False
        self._held_buttons: dict[str, Any] = {}
        self._acked_tab_cmds: list[str] = []
        self._rejected_tab_cmds: list[str] = []
        self._pending_toasts: list[dict[str, Any]] = []
        self._pinned_verified: bool = False
        self._allow_google_verified: bool = False
        self._google_allowed_server: bool | None = None
        self._google_policy_server: str | None = None
        self._profile_name: str | None = str(profile_name).strip() if profile_name else None
        self._profile_dir: Path | None = Path(profile_dir) if profile_dir is not None else None
        self._sync_lease_id: str | None = None
        self._sync_session_gen: int | None = None
        self._last_error: str | None = None if self.enabled else "Live Browser Hub unavailable or missing local token"
        self._last_status_code: int | None = None
        self._last_push_ok: bool = False
        self._last_takeover: bool = False
        self._last_takeover_gen: int | None = None
        self._last_commands_count: int = 0
        self._upload_pages: dict[int, dict[str, Any]] = {}
        self._upload_chooser_store: Any = None
        self._upload_executing = False
        from browser_hub.upload_policy import UploadStagingManager
        self._upload_staging: Any = UploadStagingManager.from_env(
            manager_name="sync_live_bridge",
            auto_sweep=False,
            auto_reap=True,
        )
        if self.enabled:
            self._upload_staging.sweep_orphans()
        self._last_screenshot_error: str | None = None
        self._last_screenshot_exc_type: str | None = None
        self._x11_display: str | None = self._resolve_display()
        self._last_clip: str = self._read_x11_clip()
        if self.enabled:
            try:
                ident = self.client._identity_payload()
                start_body: dict[str, Any] = {
                    "ai_status": "已启动同步浏览器会话",
                }
                if self._owner_kind == "external_harness":
                    start_body["owner_kind"] = "external_harness"
                else:
                    if self.client.bot is not None:
                        start_body["bot"] = self.client.bot
                    start_body.update(ident)
                    if self._owner_kind is not None:
                        start_body["owner_kind"] = self._owner_kind
                if self._owner_id is not None:
                    start_body["owner_id"] = self._owner_id
                if self._notify_channel is not None:
                    start_body["takeover_notify_channel"] = self._notify_channel
                if ident and _parse_strict_positive_int(ident.get("user_id")) is None:
                    # Group / non-private / invalid TG identity: never send live cards
                    self.notify = False
                if profile_dir is not None:
                    start_body["profile_dir"] = str(profile_dir)
                if self._profile_name:
                    start_body["profile"] = self._profile_name
                if pinned_launch:
                    start_body["pinned_launch"] = True
                if allow_google is True:
                    start_body["allow_google"] = True
                if self._owner_kind == "external_harness":
                    assert_pure_external_harness_payload(start_body)
                resp = self.client.session.post(
                    f"{self.client.base_url}/internal/sync/start",
                    headers=self.client._headers(),
                    json=start_body,
                    timeout=3.0,
                )
                status_code = getattr(resp, "status_code", 200)
                self._last_status_code = status_code
                start_data = resp.json() if hasattr(resp, "json") else {}
                if status_code >= 400 or (isinstance(start_data, dict) and start_data.get("ok") is False):
                    err_val = start_data.get("error") if isinstance(start_data, dict) else None
                    self._last_error = str(err_val or f"HTTP {status_code}")
                    self.enabled = False
                elif isinstance(start_data, dict):
                    self._last_error = None
                    self._sync_lease_id = start_data.get("sync_lease_id")
                    self._sync_session_gen = start_data.get("session_gen")
                    self._last_takeover = bool(start_data.get("takeover", False))
                    start_tgen = _parse_strict_int_no_ws(start_data.get("takeover_gen"))
                    if start_tgen is not None:
                        self._last_takeover_gen = start_tgen
                    self._pinned_verified = start_data.get("pinned_verified") is True
                    self._allow_google_verified = start_data.get("allow_google_verified") is True
                    if isinstance(start_data.get("google_allowed"), bool):
                        self._google_allowed_server = start_data["google_allowed"]
                    if isinstance(start_data.get("google_policy"), str) and start_data["google_policy"].strip():
                        self._google_policy_server = start_data["google_policy"].strip().lower()
            except Exception as exc:
                self._last_error = str(exc) or type(exc).__name__
                self.enabled = False

    @property
    def last_error(self) -> str | None:
        return getattr(self, "_last_error", None)

    @property
    def last_status_code(self) -> int | None:
        return getattr(self, "_last_status_code", None)

    @property
    def last_push_ok(self) -> bool:
        return bool(getattr(self, "_last_push_ok", False))

    @property
    def last_takeover(self) -> bool:
        return bool(getattr(self, "_last_takeover", False))

    @property
    def last_takeover_gen(self) -> int | None:
        return getattr(self, "_last_takeover_gen", None)

    @property
    def last_commands_count(self) -> int:
        return int(getattr(self, "_last_commands_count", 0))

    @property
    def last_screenshot_error(self) -> str | None:
        return getattr(self, "_last_screenshot_error", None)

    @property
    def last_screenshot_exc_type(self) -> str | None:
        return getattr(self, "_last_screenshot_exc_type", None)

    def _sync_headers(self) -> dict[str, str]:
        hdrs = dict(self.client._headers())
        lease_id = getattr(self, "_sync_lease_id", None)
        if lease_id:
            hdrs["X-Sync-Lease-Id"] = str(lease_id)
        return hdrs

    def close(self, *, skip_final_checkpoint: bool = False) -> None:
        self._release_held_buttons_sync()
        self._clear_pending_toasts()
        store = getattr(self, "_upload_chooser_store", None)
        if store is not None:
            store.entries.clear()
        if not self.enabled:
            return
        try:
            if not skip_final_checkpoint:
                self.sync_checkpoint(ai_status="会话即将完成", allow_takeover_loop=False)
            self._release_held_buttons_sync()
            stop_body: dict[str, Any] = {}
            if self._sync_lease_id:
                stop_body["lease_id"] = self._sync_lease_id
            if self._sync_session_gen is not None:
                stop_body["session_gen"] = self._sync_session_gen
            if getattr(self, "_owner_kind", None) == "external_harness":
                assert_pure_external_harness_payload(stop_body)
            self.client.session.post(
                f"{self.client.base_url}/internal/sync/stop",
                headers=self._sync_headers(),
                json=stop_body,
                timeout=5.0,
            )
        except Exception:
            pass
        finally:
            self._release_held_buttons_sync()
            self._clear_acked_tab_cmds()
            self._clear_pending_toasts()
            staging = getattr(self, "_upload_staging", None)
            if staging is not None:
                staging.close()
            self.enabled = False

    def _record_acked_tab_cmd(self, raw_cmd_id: Any) -> None:
        clean = _sanitize_tab_cmd_id(raw_cmd_id)
        if not clean:
            return
        acked = getattr(self, "_acked_tab_cmds", None)
        if acked is None:
            acked = []
            self._acked_tab_cmds = acked
        if clean not in acked:
            acked.append(clean)
            if len(acked) > 32:
                del acked[:-32]

    def _record_rejected_tab_cmd(self, raw_cmd_id: Any) -> None:
        clean = _sanitize_tab_cmd_id(raw_cmd_id)
        if not clean:
            return
        acked = getattr(self, "_acked_tab_cmds", None)
        if isinstance(acked, list):
            try:
                acked.remove(clean)
            except ValueError:
                pass
        rejected = getattr(self, "_rejected_tab_cmds", None)
        if rejected is None:
            rejected = []
            self._rejected_tab_cmds = rejected
        if clean not in rejected:
            rejected.append(clean)
            if len(rejected) > 32:
                del rejected[:-32]

    def _clear_acked_tab_cmds(self) -> None:
        acked = getattr(self, "_acked_tab_cmds", None)
        if isinstance(acked, list):
            acked.clear()
        rejected = getattr(self, "_rejected_tab_cmds", None)
        if isinstance(rejected, list):
            rejected.clear()

    def _clear_pending_toasts(self) -> None:
        pending = getattr(self, "_pending_toasts", None)
        if isinstance(pending, list):
            pending.clear()

    def _enqueue_nav_toast(
        self,
        message: str,
        *,
        session_gen: Any = None,
        takeover_gen: Any = None,
    ) -> None:
        clean = sanitize_toast_text(message, max_len=MAX_NAV_TOAST_LEN)
        if not clean:
            return
        sgen = _parse_strict_int_no_ws(session_gen)
        if sgen is None:
            sgen = _parse_strict_int_no_ws(getattr(self, "_sync_session_gen", None))
        tgen = _parse_strict_int_no_ws(takeover_gen)
        if tgen is None:
            tgen = _parse_strict_int_no_ws(getattr(self, "_last_takeover_gen", None))
        if sgen is None or tgen is None:
            return
        pending = getattr(self, "_pending_toasts", None)
        if pending is None:
            pending = []
            self._pending_toasts = pending
        pending.append({"message": clean, "session_gen": sgen, "takeover_gen": tgen})
        if len(pending) > _MAX_PENDING_TOASTS:
            del pending[:-_MAX_PENDING_TOASTS]

    def _flush_pending_toasts(self) -> None:
        pending = getattr(self, "_pending_toasts", None)
        if not pending:
            return
        if not self.enabled or not self._last_takeover:
            pending.clear()
            return
        items = list(pending)
        pending.clear()
        for item in items:
            if not self.enabled or not self._last_takeover:
                self._clear_pending_toasts()
                break
            lease_id = getattr(self, "_sync_lease_id", None)
            cur_sgen = _parse_strict_int_no_ws(getattr(self, "_sync_session_gen", None))
            cur_tgen = _parse_strict_int_no_ws(getattr(self, "_last_takeover_gen", None))
            if not lease_id or cur_sgen is None or cur_tgen is None:
                self._clear_pending_toasts()
                break
            item_sgen = item.get("session_gen")
            item_tgen = item.get("takeover_gen")
            if (
                not isinstance(item_sgen, int)
                or isinstance(item_sgen, bool)
                or not isinstance(item_tgen, int)
                or isinstance(item_tgen, bool)
                or item_sgen != cur_sgen
                or item_tgen != cur_tgen
            ):
                continue
            body: dict[str, Any] = {
                "message": str(item.get("message") or ""),
                "lease_id": str(lease_id),
                "session_gen": item_sgen,
                "takeover_gen": item_tgen,
            }
            if getattr(self, "_owner_kind", None) == "external_harness":
                assert_pure_external_harness_payload(body)
            try:
                resp = self.client.session.post(
                    f"{self.client.base_url}/internal/sync/toast",
                    headers={**self._sync_headers(), "X-Sync-Session-Gen": str(item_sgen)},
                    json=body,
                    timeout=2.5,
                )
                sc = getattr(resp, "status_code", 200)
                if sc == 409:
                    # Takeover/generation conflict on best-effort toast: clear queue & abort flush
                    # without killing a healthy live mirror (real lease conflicts are fenced by sync/push).
                    self._clear_pending_toasts()
                    break
                if sc == 410:
                    err_txt = ""
                    try:
                        err_payload = resp.json()
                        if isinstance(err_payload, dict):
                            err_txt = str(err_payload.get("error") or "")
                    except Exception:
                        pass
                    self._clear_pending_toasts()
                    self._last_status_code = sc
                    self._last_push_ok = False
                    self._last_error = err_txt or f"Sync toast rejected with HTTP {sc}"
                    self._release_held_buttons_sync()
                    self._clear_acked_tab_cmds()
                    self.enabled = False
                    break
            except Exception:
                self._clear_pending_toasts()
                break

    def _upload_page_state(self, page: Any) -> dict[str, Any]:
        """Register identity before push; same-URL navigations advance a local epoch."""
        states = getattr(self, "_upload_pages", None)
        if states is None:
            states = self._upload_pages = {}
        for key, value in list(states.items()):
            if self._is_raw_page_closed(value["page"]):
                states.pop(key, None)
                store = getattr(self, "_upload_chooser_store", None)
                if store is not None:
                    for chooser_key, entry in list(store.entries.items()):
                        if entry["binding"][-2] == value["token"]:
                            store.entries.pop(chooser_key, None)
                staging = getattr(self, "_upload_staging", None)
                if staging is not None:
                    staging.revoke_page_token(value["token"])
        state = states.get(id(page))
        if state is not None:
            return state
        state = {"page": page, "token": secrets.token_urlsafe(24), "epoch": 0, "valid": False}
        states[id(page)] = state

        def navigated(frame: Any) -> None:
            if frame is getattr(page, "main_frame", None):
                state["epoch"] += 1
                store = getattr(self, "_upload_chooser_store", None)
                if store is not None:
                    for key, entry in list(store.entries.items()):
                        if entry["binding"][-2] == state["token"]:
                            store.entries.pop(key, None)

        def chooser_opened(chooser: Any) -> None:
            if getattr(self, "_upload_executing", False):
                return
            try:
                from browser_hub.upload_execution import SyncChooserStore
                if getattr(self, "_upload_chooser_store", None) is None:
                    self._upload_chooser_store = SyncChooserStore()
                self._upload_chooser_store.register(
                    secrets.token_urlsafe(24), chooser, self._upload_binding(state)
                )
            except Exception:
                pass

        def closed(*_args: Any) -> None:
            states.pop(id(page), None)
            store = getattr(self, "_upload_chooser_store", None)
            if store is not None:
                for chooser_key, entry in list(store.entries.items()):
                    if entry["binding"][-2] == state["token"]:
                        store.entries.pop(chooser_key, None)
            staging = getattr(self, "_upload_staging", None)
            if staging is not None:
                staging.revoke_page_token(state["token"])

        try:
            page.on("framenavigated", navigated)
            page.on("filechooser", chooser_opened)
            try:
                page.on("close", closed)
            except Exception:
                pass
            state["valid"] = True
        except Exception:
            pass
        return state

    def _upload_binding(self, state: dict[str, Any]) -> tuple[Any, ...]:
        return (getattr(self, "_sync_lease_id", None), getattr(self, "_sync_session_gen", None),
                getattr(self, "_last_takeover_gen", None), getattr(self, "_owner_kind", None),
                getattr(self, "_owner_id", None), getattr(self, "_profile_name", None),
                state["token"], state["epoch"])

    def _exec_upload_sync(self, cmd: dict[str, Any]) -> None:
        """Execute an authenticated queued job against this producer's exact page."""
        from browser_hub.upload_execution import execute_upload_sync
        from browser_hub.upload_policy import UploadError, UploadPolicy, require_local_hub

        require_local_hub(self.client.base_url)
        page = self._active_raw_page()
        state = self._upload_page_state(page) if page is not None else None
        binding = self._upload_binding(state) if state is not None else ()
        body = {key: cmd.get(key) for key in (
            "upload_id", "session_gen", "takeover_gen", "profile", "page_url", "active_tab_index",
            "upload_page_token", "upload_nav_epoch"
        )}
        body["lease_id"] = getattr(self, "_sync_lease_id", None)

        def local_guard() -> None:
            if (not self.enabled or state is None or not state["valid"]
                    or self._is_raw_page_closed(page) or self._active_raw_page() is not page
                    or self._upload_binding(state) != binding
                    or cmd.get("upload_page_token") != state["token"]
                    or type(cmd.get("upload_nav_epoch")) is not int
                    or cmd.get("upload_nav_epoch") != state["epoch"]
                    or cmd.get("profile") != getattr(self, "_profile_name", None)
                    or type(cmd.get("active_tab_index")) is not int
                    or cmd.get("active_tab_index") != self.active_idx
                    or cmd.get("page_url") != page.url
                    or type(cmd.get("session_gen")) is not int
                    or cmd.get("session_gen") != getattr(self, "_sync_session_gen", None)
                    or type(cmd.get("takeover_gen")) is not int
                    or cmd.get("takeover_gen") != getattr(self, "_last_takeover_gen", None)
                    or getattr(self, "_last_takeover", True)):
                raise UploadError("UPLOAD_SESSION_CHANGED")

        def guard() -> None:
            local_guard()
            try:
                response = self.client.session.post(
                    f"{self.client.base_url}/internal/sync/upload/check", headers=self._sync_headers(),
                    json=body, timeout=3.0, allow_redirects=False,
                )
                data = response.json()
                if response.status_code != 200 or not isinstance(data, dict) or data.get("ok") is not True:
                    err_code = data.get("code") if isinstance(data, dict) else None
                    if err_code in ("UPLOAD_UNAUTHORIZED", "UPLOAD_SESSION_CHANGED"):
                        raise UploadError(err_code)
                    raise UploadError("UPLOAD_UNAUTHORIZED")
            except UploadError:
                raise
            except Exception:
                raise UploadError("UPLOAD_UNAUTHORIZED") from None
            local_guard()

        staging = getattr(self, "_upload_staging", None)
        if staging is None:
            from browser_hub.upload_policy import UploadStagingManager
            staging = UploadStagingManager.from_env(
                manager_name="sync_live_bridge",
                auto_sweep=False,
                auto_reap=True,
            )
            self._upload_staging = staging
        lease_scope = (
            "sync_external",
            getattr(self, "_sync_lease_id", None),
            getattr(self, "_sync_session_gen", None),
            state["token"] if state is not None else "",
        )
        committed_leases: list[Any] = []
        result: dict[str, Any] = {"ok": False, "code": "UPLOAD_FAILED"}
        try:
            guard()
            self._upload_executing = True
            result = execute_upload_sync(
                page,
                cmd.get("request"),
                policy=UploadPolicy.from_env(),
                guard=guard,
                chooser_store=getattr(self, "_upload_chooser_store", None),
                binding=binding,
                timeout_ms=cmd.get("timeout_ms", 10000),
                lease_manager=staging,
                lease_scope=lease_scope,
                lease_out=committed_leases,
            )
        except UploadError as exc:
            result = {"ok": False, "code": exc.code}
        except Exception:
            pass
        finally:
            self._upload_executing = False
        committed_ok = False
        try:
            resp_res = self.client.session.post(
                f"{self.client.base_url}/internal/sync/upload/result", headers=self._sync_headers(),
                json={**body, "result": result}, timeout=3.0, allow_redirects=False,
            )
            if getattr(resp_res, "status_code", 200) < 400:
                resp_data = resp_res.json() if hasattr(resp_res, "json") else {"ok": True}
                committed_ok = isinstance(resp_data, dict) and resp_data.get("ok") is True
        except Exception:
            committed_ok = False
        if not committed_ok:
            for lease in committed_leases:
                lease.revoke()

    def _active_raw_page(self) -> Any | None:
        pages = list(self.raw_ctx.pages)
        if not pages:
            return None
        if self.active_idx >= len(pages):
            self.active_idx = len(pages) - 1
        if self.active_idx < 0:
            self.active_idx = 0
        return pages[self.active_idx]

    def _resolve_display(self) -> str | None:
        close_fn = getattr(self.raw_ctx, "close", None)
        for cell in getattr(close_fn, "__closure__", None) or ():
            try:
                val = cell.cell_contents
            except ValueError:
                continue
            disp_num = getattr(val, "_display", None)
            if isinstance(disp_num, int):
                return f":{disp_num}"
        return None

    def _read_x11_clip(self) -> str:
        xclip = shutil.which("xclip") or "/usr/bin/xclip"
        if not self._x11_display or not os.path.isfile(xclip):
            return ""
        try:
            r = subprocess.run(
                [xclip, "-o", "-selection", "clipboard", "-t", "UTF8_STRING"],
                env={"DISPLAY": self._x11_display, "PATH": "/usr/bin:/bin"},
                capture_output=True,
                timeout=0.4,
            )
            if r.returncode == 0:
                return r.stdout.decode("utf-8", errors="replace")[:25000]
        except Exception:
            pass
        return ""

    def _push_clip(self, payload: dict[str, Any]) -> None:
        if not self.enabled or (not payload.get("text") and not payload.get("preview")):
            return
        try:
            body = dict(payload)
            if getattr(self, "_owner_kind", None) == "external_harness":
                for forbidden_k in _EXTERNAL_HARNESS_FORBIDDEN_FIELDS:
                    body.pop(forbidden_k, None)
            lease_id = getattr(self, "_sync_lease_id", None)
            if lease_id:
                body["lease_id"] = lease_id
            sync_sgen = getattr(self, "_sync_session_gen", None)
            if sync_sgen is not None:
                body["session_gen"] = sync_sgen
            if getattr(self, "_owner_kind", None) == "external_harness":
                assert_pure_external_harness_payload(body)
            resp = self.client.session.post(
                f"{self.client.base_url}/internal/sync/clipboard",
                headers=self._sync_headers(),
                json=body,
                timeout=2.5,
            )
            if getattr(resp, "status_code", 200) in (409, 410):
                self._last_status_code = getattr(resp, "status_code", None)
                self._last_push_ok = False
                self._last_error = f"Sync clipboard rejected with HTTP {self._last_status_code}"
                self._release_held_buttons_sync()
                self._clear_pending_toasts()
                self.enabled = False
        except Exception:
            pass

    def sync_checkpoint(
        self,
        ai_status: str = "",
        cursor: tuple[float, float, str] | None = None,
        allow_takeover_loop: bool = True,
        takeover_timeout: float | None = None,
    ) -> bool:
        """Push current frame & process human commands. Returns True iff exited due to takeover_timeout."""
        validated_timeout: float | None = None
        if takeover_timeout is not None:
            validated_timeout = _validate_positive_timeout(takeover_timeout)
        if self._in_checkpoint:
            return False
        if not self.enabled:
            self._last_push_ok = False
            return False
        deadline = (time.monotonic() + validated_timeout) if validated_timeout is not None else None
        timed_out = False
        self._in_checkpoint = True
        try:
            while True:
                self._last_push_ok = False
                self._last_commands_count = 0
                page = self._active_raw_page()
                if not page:
                    self._last_error = "No active page available for sync push"
                    break
                try:
                    jpeg = page.screenshot(type="jpeg", quality=56, animations="allow", timeout=2500)
                    self._last_screenshot_error = None
                    self._last_screenshot_exc_type = None
                except Exception as exc:
                    jpeg = b""
                    self._last_screenshot_error = str(exc) or type(exc).__name__
                    self._last_screenshot_exc_type = type(exc).__name__

                pages = list(self.raw_ctx.pages)
                tabs = []
                for i, p in enumerate(pages):
                    try:
                        t = p.title()
                    except Exception:
                        t = ""
                    tabs.append(
                        {"index": i, "title": t or p.url or f"Tab {i + 1}", "url": p.url, "active": i == self.active_idx}
                    )

                vw, vh = 1280, 800
                vp = page.viewport_size
                if vp and vp.get("width") and vp.get("height"):
                    vw, vh = int(vp["width"]), int(vp["height"])
                else:
                    try:
                        dims = page.evaluate("() => ({w: window.innerWidth, h: window.innerHeight})")
                        if dims and dims.get("w") and dims.get("h"):
                            vw, vh = int(dims["w"]), int(dims["h"])
                    except Exception:
                        pass

                is_harness = getattr(self, "_owner_kind", None) == "external_harness"
                params: dict[str, str] = {
                    "url": page.url,
                    "title": tabs[self.active_idx]["title"] if tabs else "",
                    "vw": str(vw),
                    "vh": str(vh),
                    "ai_status": ai_status,
                    "tabs": json.dumps(tabs, ensure_ascii=False),
                }
                upload_state = self._upload_page_state(page)
                if upload_state["valid"]:
                    params["upload_page_token"] = upload_state["token"]
                    params["upload_nav_epoch"] = str(upload_state["epoch"])
                    store = getattr(self, "_upload_chooser_store", None)
                    if store is not None:
                        store.prune()
                        params["upload_choosers"] = json.dumps([
                            {"id": key, "page_token": entry["binding"][-2],
                             "nav_epoch": entry["binding"][-1],
                             "multiple": entry["chooser"].is_multiple() is True,
                             "created_ts": entry["created_ts"]}
                            for key, entry in store.entries.items()
                            if entry["binding"] == self._upload_binding(upload_state)
                        ])
                if not is_harness and self.client.bot is not None:
                    params["bot"] = self.client.bot if self.notify else ""
                lease_id = getattr(self, "_sync_lease_id", None)
                if lease_id:
                    params["lease_id"] = str(lease_id)
                sync_sgen = getattr(self, "_sync_session_gen", None)
                if sync_sgen is not None:
                    params["session_gen"] = str(sync_sgen)
                if cursor:
                    params["cx"] = str(cursor[0])
                    params["cy"] = str(cursor[1])
                    params["actor"] = cursor[2]
                acked_snap = list(getattr(self, "_acked_tab_cmds", None) or []) if jpeg else []
                if acked_snap:
                    params["ack_tab_cmds"] = ",".join(acked_snap)
                rejected_snap = list(getattr(self, "_rejected_tab_cmds", None) or [])
                if rejected_snap:
                    params["reject_tab_cmds"] = ",".join(rejected_snap)
                if is_harness:
                    assert_pure_external_harness_payload(params)

                qs = urllib.parse.urlencode(params)
                resp = self.client.session.post(
                    f"{self.client.base_url}/internal/sync/push?{qs}",
                    headers={**self._sync_headers(), "Content-Type": "image/jpeg"},
                    data=jpeg,
                    timeout=4.0,
                )
                status_code = getattr(resp, "status_code", 200)
                self._last_status_code = status_code
                if status_code in (409, 410):
                    err_txt = f"HTTP {status_code}"
                    try:
                        err_payload = resp.json()
                        if isinstance(err_payload, dict) and err_payload.get("error"):
                            err_txt = str(err_payload["error"])
                    except Exception:
                        pass
                    self._last_error = err_txt
                    self._release_held_buttons_sync()
                    self._clear_acked_tab_cmds()
                    self._clear_pending_toasts()
                    self.enabled = False
                    break
                if status_code >= 400:
                    err_txt = f"HTTP {status_code}"
                    try:
                        err_payload = resp.json()
                        if isinstance(err_payload, dict) and err_payload.get("error"):
                            err_txt = str(err_payload["error"])
                    except Exception:
                        pass
                    self._last_error = err_txt
                    break
                try:
                    data = resp.json()
                except Exception as exc:
                    self._last_error = str(exc) or type(exc).__name__
                    break
                if not isinstance(data, dict):
                    self._last_error = f"Invalid sync push JSON response (HTTP {status_code})"
                    break
                if data.get("ok") is False:
                    self._last_error = str(data.get("error") or f"HTTP {status_code}")
                    self._release_held_buttons_sync()
                    self._clear_acked_tab_cmds()
                    self._clear_pending_toasts()
                    self.enabled = False
                    break
                if status_code != 200 or data.get("ok") is not True:
                    self._last_error = str(data.get("error") or f"Unexpected sync push response (HTTP {status_code})")
                    break
                resp_lease = data.get("sync_lease_id")
                if lease_id and resp_lease is not None and str(resp_lease) != str(lease_id):
                    self._last_error = "Mismatched sync_lease_id"
                    self._release_held_buttons_sync()
                    self._clear_pending_toasts()
                    self.enabled = False
                    break
                is_takeover = bool(data.get("takeover"))
                resp_sgen = data.get("session_gen")
                resp_tgen = data.get("takeover_gen")
                if sync_sgen is not None and resp_sgen is not None:
                    try:
                        if int(resp_sgen) != int(sync_sgen):
                            self._last_error = "Mismatched sync session_gen"
                            self._release_held_buttons_sync()
                            self._clear_pending_toasts()
                            self.enabled = False
                            break
                    except (TypeError, ValueError):
                        self._last_error = "Invalid sync session_gen"
                        self._release_held_buttons_sync()
                        self._clear_pending_toasts()
                        self.enabled = False
                        break
                if acked_snap:
                    cur_acked = getattr(self, "_acked_tab_cmds", None)
                    if isinstance(cur_acked, list):
                        for cid in acked_snap:
                            try:
                                cur_acked.remove(cid)
                            except ValueError:
                                pass
                if rejected_snap:
                    cur_rejected = getattr(self, "_rejected_tab_cmds", None)
                    if isinstance(cur_rejected, list):
                        for cid in rejected_snap:
                            try:
                                cur_rejected.remove(cid)
                            except ValueError:
                                pass
                self._last_push_ok = True
                self._last_error = None
                self._last_takeover = is_takeover
                tgen_parsed = _parse_strict_int_no_ws(resp_tgen)
                if tgen_parsed is not None:
                    self._last_takeover_gen = tgen_parsed
                cur_clip = self._read_x11_clip()
                if cur_clip and cur_clip != self._last_clip:
                    self._last_clip = cur_clip
                    self._push_clip({"text": cur_clip, "source": "网页复制按钮 / Ctrl+C"})
                cmds = data.get("commands") or []
                self._last_commands_count = len(cmds)
                for cmd in cmds:
                    if not self.enabled:
                        self._release_held_buttons_sync()
                        break
                    act = cmd.get("action")
                    if act == "upload":
                        self._exec_upload_sync(cmd)
                        continue
                    cmd_sgen = cmd.get("session_gen")
                    cmd_tgen = cmd.get("takeover_gen")
                    if resp_sgen is not None:
                        if cmd_sgen is None or isinstance(cmd_sgen, bool):
                            continue
                        try:
                            if int(cmd_sgen) != int(resp_sgen):
                                continue
                        except (TypeError, ValueError):
                            continue
                    # Strictly honor takeover barrier & generation binding:
                    # once takeover is released or takeover_gen changed, only run cleanup `mouseup`
                    # or read-only `extract`; discard stale/unstamped mutating commands.
                    is_cleanup_up = act == "mouseup" and (bool(cmd.get("cleanup")) or not is_takeover)
                    if act not in ("mouseup", "extract"):
                        if not is_takeover:
                            continue
                        if resp_tgen is not None:
                            if cmd_tgen is None or isinstance(cmd_tgen, bool):
                                continue
                            try:
                                if int(cmd_tgen) != int(resp_tgen):
                                    continue
                            except (TypeError, ValueError):
                                continue
                    elif act == "mouseup" and not is_cleanup_up:
                        if resp_tgen is not None:
                            if cmd_tgen is None or isinstance(cmd_tgen, bool):
                                continue
                            try:
                                if int(cmd_tgen) != int(resp_tgen):
                                    continue
                            except (TypeError, ValueError):
                                continue
                    cursor = self._exec_human_sync(cmd)
                if self.enabled and self._last_takeover and getattr(self, "_pending_toasts", None):
                    self._flush_pending_toasts()
                if not is_takeover or not self._last_takeover or not self.enabled:
                    self._release_held_buttons_sync()
                    self._clear_pending_toasts()
                if not allow_takeover_loop or not is_takeover or not self.enabled:
                    break
                if deadline is not None and time.monotonic() >= deadline:
                    timed_out = True
                    self._release_held_buttons_sync()
                    break
                ai_status = "人工接管中（脚本已挂起等待）"
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        timed_out = True
                        self._release_held_buttons_sync()
                        break
                    time.sleep(min(0.09, remaining))
                else:
                    time.sleep(0.09)
        except Exception as exc:
            self._last_push_ok = False
            self._last_error = str(exc) or type(exc).__name__
            if not self.enabled:
                self._release_held_buttons_sync()
        finally:
            if not self.enabled:
                self._release_held_buttons_sync()
                staging = getattr(self, "_upload_staging", None)
                if staging is not None:
                    staging.revoke_all()
            self._in_checkpoint = False
        return timed_out

    @staticmethod
    def _is_raw_page_closed(page: Any) -> bool:
        fn = getattr(page, "is_closed", None)
        if callable(fn):
            try:
                return bool(fn())
            except Exception:
                return False
        return bool(fn) if fn is not None else False

    def _is_sync_google_nav_blocked(self, url: str) -> bool:
        """Enforce Google domain navigation policy using server-authoritative `google_allowed` / `google_policy`."""
        if getattr(self, "_pinned_verified", False):
            return False
        if getattr(self, "_allow_google_verified", False):
            return False
        srv_allowed = getattr(self, "_google_allowed_server", None)
        if srv_allowed is True:
            return False
        try:
            script_dir = str(Path(__file__).resolve().parent)
            if script_dir not in sys.path:
                sys.path.insert(0, script_dir)
            import live_browser_server as _srv  # type: ignore[import-not-found]

            if srv_allowed is False:
                return _srv.is_google_destination_url(url)
            try:
                _srv.enforce_google_profile_policy(
                    url,
                    is_pinned=False,
                    allow_google=False,
                    profile_name=getattr(self, "_profile_name", None),
                    profile_dir=getattr(self, "_profile_dir", None),
                    google_policy=getattr(self, "_google_policy_server", None),
                )
                return False
            except ValueError:
                return True
        except Exception:
            # Fail-closed regex fallback matching live_browser_server._GOOGLE_HOST_RE
            import re as _re

            host = (urllib.parse.urlparse(url).hostname or "").lower()
            is_g = bool(
                _re.match(
                    r"^(?:[a-z0-9-]+\.)*(?:"
                    r"google\.[a-z]{2,3}(?:\.[a-z]{2})?|"
                    r"gmail\.com|googlemail\.com|"
                    r"youtube\.com|youtu\.be|"
                    r"googleapis\.com|googleusercontent\.com|gstatic\.com|googlevideo\.com|withgoogle\.com|"
                    r"g\.co|goo\.gl"
                    r")$",
                    host,
                )
            )
            if srv_allowed is False:
                return is_g
            return is_g and (os.environ.get("AGY_LIVE_BROWSER_REQUIRE_PINNED", "").strip() == "1")

    def _release_held_buttons_sync(self) -> None:
        held = getattr(self, "_held_buttons", None)
        if not held:
            return
        if isinstance(held, dict):
            entries = list(held.items())
            held.clear()
        else:
            fallback_page = self._active_raw_page()
            entries = [(btn, fallback_page) for btn in list(held)]
            held.clear()
        for btn, orig_page in entries:
            target_page = orig_page if orig_page is not None else self._active_raw_page()
            if target_page is None or self._is_raw_page_closed(target_page):
                continue
            try:
                target_page.mouse.up(button=btn)
            except Exception:
                pass

    def _exec_human_sync(self, cmd: dict[str, Any]) -> tuple[float, float, str] | None:
        page = self._active_raw_page()
        if not page:
            if cmd.get("action") in ("switch_tab", "new_tab", "close_tab"):
                self._record_rejected_tab_cmd(cmd.get("cmd_id"))
            return None
        held = getattr(self, "_held_buttons", None)
        if held is None:
            held = {}
            self._held_buttons = held
        act = cmd.get("action")
        orig_page = page
        cursor_out: tuple[float, float, str] | None = None
        try:
            if act == "move":
                x, y = float(cmd.get("x", 0)), float(cmd.get("y", 0))
                cursor_out = (x, y, "human")
                page.mouse.move(x, y)
            elif act == "mousedown":
                x, y = float(cmd.get("x", 0)), float(cmd.get("y", 0))
                btn = str(cmd.get("button") or "left")
                if btn not in ("left", "right", "middle"):
                    btn = "left"
                cursor_out = (x, y, "human")
                # If this same button is already recorded as held on another page, release that
                # original page first (if still open) so overwriting `held[btn]` never strands it!
                if isinstance(held, dict):
                    prev_page = held.get(btn)
                    if prev_page is not None and prev_page is not page:
                        held.pop(btn, None)
                        if not self._is_raw_page_closed(prev_page):
                            try:
                                prev_page.mouse.up(button=btn)
                            except Exception:
                                pass
                page.mouse.move(x, y)
                if isinstance(held, dict):
                    held[btn] = page
                else:
                    held.add(btn)
                page.mouse.down(button=btn)
            elif act == "mouseup":
                x, y = float(cmd.get("x", 0)), float(cmd.get("y", 0))
                btn = str(cmd.get("button") or "left")
                if btn not in ("left", "right", "middle"):
                    btn = "left"
                cursor_out = (x, y, "human")
                orig_page = held.pop(btn, None) if isinstance(held, dict) else None
                if not isinstance(held, dict):
                    held.discard(btn)
                if orig_page is not None and orig_page is not page:
                    # Button was originally pressed on another page: release ONLY on that page if
                    # still open; if the original page is already closed, drop the stale record and
                    # NEVER fall back to sending mouse.up to an unrelated current page!
                    if not self._is_raw_page_closed(orig_page):
                        orig_page.mouse.up(button=btn)
                elif orig_page is None and cmd.get("cleanup"):
                    # Server-internal cleanup for a button not currently held: no-op
                    pass
                else:
                    page.mouse.move(x, y)
                    page.mouse.up(button=btn)
            elif act == "rightclick":
                x, y = float(cmd.get("x", 0)), float(cmd.get("y", 0))
                cursor_out = (x, y, "human")
                page.mouse.click(x, y, button="right")
            elif act in ("click", "dblclick"):
                x, y = float(cmd.get("x", 0)), float(cmd.get("y", 0))
                cursor_out = (x, y, "human")
                if act == "dblclick":
                    page.mouse.dblclick(x, y)
                else:
                    try:
                        click_count = max(1, min(3, int(cmd.get("click_count") or 1)))
                    except (TypeError, ValueError):
                        click_count = 1
                    btn = str(cmd.get("button") or "left")
                    if btn not in ("left", "right", "middle"):
                        btn = "left"
                    if click_count == 1 and btn == "left":
                        page.mouse.click(x, y)
                    else:
                        page.mouse.click(x, y, button=btn, click_count=click_count)
            elif act == "wheel":
                page.mouse.wheel(float(cmd.get("dx", 0)), float(cmd.get("dy", 0)))
            elif act == "type":
                txt = str(cmd.get("text", ""))
                if cmd.get("replace"):
                    page.keyboard.press("Control+A")
                    page.keyboard.press("Backspace")
                if txt:
                    if txt.isascii() and len(txt) <= 64:
                        page.keyboard.type(txt, delay=15)
                    else:
                        page.keyboard.insert_text(txt)
                if cmd.get("submit"):
                    page.keyboard.press("Enter")
            elif act == "press":
                k = str(cmd.get("key", ""))
                if k:
                    page.keyboard.press(k)
            elif act == "clear_field":
                page.keyboard.press("Control+A")
                page.keyboard.press("Backspace")
            elif act == "goto":
                u = str(cmd.get("url", "")).strip()
                if u:
                    if self._is_sync_google_nav_blocked(u):
                        self._enqueue_nav_toast(
                            sanitize_navigation_error_toast(None, url=u, blocked_google=True),
                            session_gen=cmd.get("session_gen"),
                            takeover_gen=cmd.get("takeover_gen"),
                        )
                    else:
                        try:
                            page.goto(u, wait_until="domcontentloaded", timeout=45000)
                        except Exception as goto_exc:
                            self._enqueue_nav_toast(
                                sanitize_navigation_error_toast(goto_exc, url=u),
                                session_gen=cmd.get("session_gen"),
                                takeover_gen=cmd.get("takeover_gen"),
                            )
            elif act == "back":
                page.go_back(wait_until="domcontentloaded", timeout=15000)
            elif act == "forward":
                page.go_forward(wait_until="domcontentloaded", timeout=15000)
            elif act == "reload":
                page.reload(wait_until="domcontentloaded", timeout=30000)
            elif act == "switch_tab":
                idx = int(cmd.get("index", 0))
                pages_now = list(self.raw_ctx.pages)
                if 0 <= idx < len(pages_now):
                    target_page = pages_now[idx]
                    if target_page is not page:
                        self._release_held_buttons_sync()
                    try:
                        target_page.bring_to_front()
                    except Exception:
                        pages_fb = list(self.raw_ctx.pages)
                        if orig_page in pages_fb:
                            self.active_idx = pages_fb.index(orig_page)
                        raise
                    pages_after = list(self.raw_ctx.pages)
                    if target_page in pages_after:
                        self.active_idx = pages_after.index(target_page)
                        self._record_acked_tab_cmd(cmd.get("cmd_id"))
                    else:
                        if orig_page in pages_after:
                            self.active_idx = pages_after.index(orig_page)
                        self._record_rejected_tab_cmd(cmd.get("cmd_id"))
                else:
                    self._record_acked_tab_cmd(cmd.get("cmd_id"))
            elif act == "new_tab":
                self._release_held_buttons_sync()
                np = self.raw_ctx.new_page()
                try:
                    np.goto("about:blank", wait_until="domcontentloaded", timeout=30000)
                except Exception:
                    pages_fb = list(self.raw_ctx.pages)
                    if orig_page in pages_fb:
                        self.active_idx = pages_fb.index(orig_page)
                    raise
                pages_after = list(self.raw_ctx.pages)
                if np in pages_after:
                    self.active_idx = pages_after.index(np)
                    self._record_acked_tab_cmd(cmd.get("cmd_id"))
                else:
                    if orig_page in pages_after:
                        self.active_idx = pages_after.index(orig_page)
                    self._record_rejected_tab_cmd(cmd.get("cmd_id"))
            elif act == "close_tab":
                idx = int(cmd.get("index", -1))
                pages_now = list(self.raw_ctx.pages)
                if len(pages_now) > 1 and 0 <= idx < len(pages_now):
                    self._release_held_buttons_sync()
                    pages_now[idx].close()
                    self.active_idx = max(0, min(self.active_idx, len(self.raw_ctx.pages) - 1))
                self._record_acked_tab_cmd(cmd.get("cmd_id"))
            elif act == "extract":
                mode = str(cmd.get("mode") or "point")
                req_id = cmd.get("req_id")
                cmd_sgen = cmd.get("session_gen")
                cmd_tgen = cmd.get("takeover_gen")

                def _emit_extract(payload_dict: dict[str, Any]) -> None:
                    out_p = dict(payload_dict)
                    if req_id:
                        out_p["req_id"] = str(req_id)
                    if cmd_sgen is not None:
                        out_p["session_gen"] = cmd_sgen
                    if cmd_tgen is not None:
                        out_p["takeover_gen"] = cmd_tgen
                    self._push_clip(out_p)

                if mode == "page":
                    txt = page.evaluate("() => (document.body && document.body.innerText || '').trim().slice(0, 25000)")
                    if txt:
                        _emit_extract({"text": txt, "source": "整页可见文字"})
                elif mode == "url":
                    _emit_extract({"text": page.url, "href": page.url, "source": "当前网页网址"})
                elif mode == "selection":
                    sel_txt = page.evaluate(
                        """() => {
                            const ae = document.activeElement;
                            if (ae && ae.nodeType === 1) {
                                const tag = (ae.tagName || '').toUpperCase();
                                if (tag === 'INPUT' || tag === 'TEXTAREA') {
                                    const tp = (ae.type || 'text').toLowerCase();
                                    const ac = ((ae.getAttribute && ae.getAttribute('autocomplete')) || '').toLowerCase();
                                    const nm = ((ae.name || '') + ' ' + (ae.id || '')).toLowerCase();
                                    const isSensitive = tp === 'password' || ac.includes('password') || ac.includes('cc-') || ac.includes('one-time-code') || /\\b(otp|cvv|cvc|passcode|pin|card[-_]?num)\\b/.test(nm);
                                    if (isSensitive) return '';
                                }
                            }
                            return (window.getSelection && window.getSelection().toString() || '').trim().slice(0, 25000);
                        }"""
                    )
                    if sel_txt:
                        _emit_extract(
                            {
                                "text": sel_txt,
                                "href": page.url,
                                "source": f"网页已选中文字 ({len(sel_txt)}字)",
                            }
                        )
                elif mode in ("range", "range_preview"):
                    x1, y1 = float(cmd.get("x1", 0)), float(cmd.get("y1", 0))
                    x2, y2 = float(cmd.get("x2", 0)), float(cmd.get("y2", 0))
                    range_txt = page.evaluate(
                        """({x1, y1, x2, y2}) => {
                            function isSensitiveEl(el) {
                                if (!el || el.nodeType !== 1) return false;
                                const tag = (el.tagName || '').toUpperCase();
                                if (tag !== 'INPUT' && tag !== 'TEXTAREA') return false;
                                const tp = (el.type || 'text').toLowerCase();
                                const ac = ((el.getAttribute && el.getAttribute('autocomplete')) || '').toLowerCase();
                                const nm = ((el.name || '') + ' ' + (el.id || '')).toLowerCase();
                                return tp === 'password' || ac.includes('password') || ac.includes('cc-') || ac.includes('one-time-code') || /\\b(otp|cvv|cvc|passcode|pin|card[-_]?num)\\b/.test(nm);
                            }
                            if (isSensitiveEl(document.elementFromPoint(x1, y1)) || isSensitiveEl(document.elementFromPoint(x2, y2))) {
                                return '';
                            }
                            function getCaret(x, y) {
                                if (document.caretPositionFromPoint) {
                                    const p = document.caretPositionFromPoint(x, y);
                                    if (p && p.offsetNode) return { node: p.offsetNode, offset: p.offset };
                                }
                                if (document.caretRangeFromPoint) {
                                    const r = document.caretRangeFromPoint(x, y);
                                    if (r && r.startContainer) return { node: r.startContainer, offset: r.startOffset };
                                }
                                return null;
                            }
                            const c1 = getCaret(x1, y1);
                            const c2 = getCaret(x2, y2);
                            if (!c1 || !c2) return '';
                            const range = document.createRange();
                            let forward = true;
                            if (c1.node === c2.node) {
                                forward = c1.offset <= c2.offset;
                            } else {
                                const cmp = c1.node.compareDocumentPosition(c2.node);
                                forward = !!(cmp & Node.DOCUMENT_POSITION_FOLLOWING);
                            }
                            try {
                                if (forward) {
                                    range.setStart(c1.node, c1.offset);
                                    range.setEnd(c2.node, c2.offset);
                                } else {
                                    range.setStart(c2.node, c2.offset);
                                    range.setEnd(c1.node, c1.offset);
                                }
                                const sel = window.getSelection();
                                sel.removeAllRanges();
                                sel.addRange(range);
                                return (sel.toString() || '').trim().slice(0, 20000);
                            } catch (_) {
                                return '';
                            }
                        }""",
                        {"x1": x1, "y1": y1, "x2": x2, "y2": y2},
                    )
                    cleaned_rt = str(range_txt or "").strip()
                    if mode == "range_preview":
                        prev_body: dict[str, Any] = {"preview": True, "text": cleaned_rt}
                        if "extract_gen" in cmd:
                            prev_body["extract_gen"] = cmd["extract_gen"]
                        _emit_extract(prev_body)
                    elif cleaned_rt:
                        _emit_extract(
                            {
                                "text": cleaned_rt,
                                "source": f"涂抹选定 ({len(cleaned_rt)}字)",
                            }
                        )
                else:
                    x, y = float(cmd.get("x", 0)), float(cmd.get("y", 0))
                    ext = page.evaluate(
                        """({x, y}) => {
                            let el = document.elementFromPoint(x, y);
                            if (!el) return null;
                            const tag = (el.tagName || '').toUpperCase();
                            if (tag === 'INPUT' || tag === 'TEXTAREA') {
                                const tp = (el.type || 'text').toLowerCase();
                                const ac = ((el.getAttribute && el.getAttribute('autocomplete')) || '').toLowerCase();
                                const nm = ((el.name || '') + ' ' + (el.id || '')).toLowerCase();
                                const isSensitive = tp === 'password' || ac.includes('password') || ac.includes('cc-') || ac.includes('one-time-code') || /\\b(otp|cvv|cvc|passcode|pin|card[-_]?num)\\b/.test(nm);
                                const val = isSensitive ? '' : String(el.value || el.placeholder || '').trim();
                                return val ? { text: val.slice(0, 20000), blockText: '', href: '', source: '输入框内容' } : null;
                            }
                            const linkEl = el.closest('a[href]');
                            const href = linkEl ? String(linkEl.href || '') : '';
                            const codeEl = el.closest('code, pre, samp, kbd');
                            if (codeEl && (codeEl.innerText || '').trim()) {
                                return {
                                    text: codeEl.innerText.trim().slice(0, 20000),
                                    blockText: '',
                                    href: href.slice(0, 4000),
                                    source: `<${codeEl.tagName.toLowerCase()}> 代码块`
                                };
                            }
                            // Container-margin guard (parity with hosted extract_content_async): avoid grabbing huge wrapper containers!
                            if (el.children && el.children.length > 0 && ((el.innerText || '').trim().length > 220)) {
                                const candidates = el.querySelectorAll('p, li, td, th, h1, h2, h3, h4, h5, h6, blockquote, code, pre, a, span');
                                let nearest = null;
                                let bestDist = 999999;
                                for (const c of candidates) {
                                    const ct = (c.innerText || '').trim();
                                    if (!ct || ct.length > 1500) continue;
                                    const rect = c.getBoundingClientRect();
                                    if (!rect.width || !rect.height) continue;
                                    const dx = x < rect.left ? (rect.left - x) : (x > rect.right ? x - rect.right : 0);
                                    const dy = y < rect.top ? (rect.top - y) : (y > rect.bottom ? y - rect.bottom : 0);
                                    const d = Math.hypot(dx, dy);
                                    if (d < bestDist && d <= 60) {
                                        bestDist = d;
                                        nearest = c;
                                    }
                                }
                                if (nearest) el = nearest;
                            }
                            let cur = el;
                            let targetNode = el;
                            let bestText = '';
                            let bestTag = (el.tagName || '').toLowerCase();
                            while (cur && cur !== document.body && cur !== document.documentElement) {
                                const t = (cur.innerText || cur.textContent || '').trim();
                                if (t) {
                                    bestText = t;
                                    targetNode = cur;
                                    bestTag = (cur.tagName || '').toLowerCase();
                                    if (t.length >= 2) break;
                                }
                                cur = cur.parentElement;
                            }
                            if (!bestText || bestText.length > 4000) return null;
                            let blockText = '';
                            const blockEl = targetNode.closest('p, li, td, th, blockquote, h1, h2, h3, h4');
                            if (blockEl && blockEl !== targetNode) {
                                const bt = (blockEl.innerText || '').trim();
                                if (bt && bt !== bestText && bt.length <= 4000) blockText = bt;
                            }
                            return {
                                text: bestText.slice(0, 20000),
                                blockText: blockText.slice(0, 20000),
                                href: href.slice(0, 4000),
                                source: `点选段落 <${bestTag}>`
                            };
                        }""",
                        {"x": x, "y": y},
                    )
                    if ext:
                        _emit_extract(ext)
        except Exception:
            if act in ("switch_tab", "new_tab", "close_tab"):
                cur_page = self._active_raw_page()
                if cur_page is orig_page and not self._is_raw_page_closed(orig_page):
                    self._record_rejected_tab_cmd(cmd.get("cmd_id"))
                elif cur_page is not None:
                    self._record_acked_tab_cmd(cmd.get("cmd_id"))
        return cursor_out


class WrappedSyncLocator:
    _HOOKED = {"click", "dblclick", "fill", "type", "press", "check", "uncheck", "select_option", "tap"}

    def __init__(self, raw_loc: Any, bridge: SyncLiveBridge) -> None:
        self._raw = raw_loc
        self._bridge = bridge
        if hasattr(raw_loc, "_impl_obj"):
            self._impl_obj = raw_loc._impl_obj

    @property
    def first(self) -> "WrappedSyncLocator":
        return WrappedSyncLocator(self._raw.first, self._bridge)

    @property
    def last(self) -> "WrappedSyncLocator":
        return WrappedSyncLocator(self._raw.last, self._bridge)

    def nth(self, index: int) -> "WrappedSyncLocator":
        return WrappedSyncLocator(self._raw.nth(index), self._bridge)

    def locator(self, *args: Any, **kwargs: Any) -> "WrappedSyncLocator":
        return WrappedSyncLocator(self._raw.locator(*args, **kwargs), self._bridge)

    def filter(self, *args: Any, **kwargs: Any) -> "WrappedSyncLocator":
        return WrappedSyncLocator(self._raw.filter(*args, **kwargs), self._bridge)

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._raw, name)
        if name in self._HOOKED and callable(attr):
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                self._bridge.sync_checkpoint(ai_status=f"准备执行: {name}")
                res = attr(*args, **kwargs)
                self._bridge.sync_checkpoint(ai_status=f"已执行: {name}")
                return res
            return _wrapped
        return attr


class WrappedSyncPage:
    _HOOKED = {"goto", "click", "dblclick", "fill", "type", "press", "check", "uncheck", "select_option", "reload", "go_back", "go_forward"}

    def __init__(self, raw_page: Any, bridge: SyncLiveBridge) -> None:
        self._raw = raw_page
        self._bridge = bridge
        if hasattr(raw_page, "_impl_obj"):
            self._impl_obj = raw_page._impl_obj

    def locator(self, *args: Any, **kwargs: Any) -> WrappedSyncLocator:
        return WrappedSyncLocator(self._raw.locator(*args, **kwargs), self._bridge)

    def get_by_role(self, *args: Any, **kwargs: Any) -> WrappedSyncLocator:
        return WrappedSyncLocator(self._raw.get_by_role(*args, **kwargs), self._bridge)

    def get_by_text(self, *args: Any, **kwargs: Any) -> WrappedSyncLocator:
        return WrappedSyncLocator(self._raw.get_by_text(*args, **kwargs), self._bridge)

    def get_by_label(self, *args: Any, **kwargs: Any) -> WrappedSyncLocator:
        return WrappedSyncLocator(self._raw.get_by_label(*args, **kwargs), self._bridge)

    def get_by_placeholder(self, *args: Any, **kwargs: Any) -> WrappedSyncLocator:
        return WrappedSyncLocator(self._raw.get_by_placeholder(*args, **kwargs), self._bridge)

    def wait_for_timeout(self, timeout: float) -> None:
        end = time.monotonic() + (timeout / 1000.0)
        while time.monotonic() < end:
            step_ms = min(250.0, max(10.0, (end - time.monotonic()) * 1000.0))
            self._raw.wait_for_timeout(step_ms)
            self._bridge.sync_checkpoint(ai_status="等待页面响应...")

    def wait_for_human(
        self,
        reason: str = "请完成手动确认后点击【交还给 AI】",
        timeout: float = 600.0,
    ) -> None:
        """Explicitly pause sync script and pump live takeover loop until user resumes AI or timeout."""
        timeout_s = _validate_positive_timeout(timeout)
        if not self._bridge.enabled:
            raise RuntimeError("Live Browser 同步会话未启用，无法发起人工接管")
        cfg_kwargs: dict[str, Any] = {
            "takeover": True,
            "reason": reason,
            "ensure_card": bool(self._bridge.notify),
        }
        if self._bridge._sync_session_gen is not None:
            cfg_kwargs["expected_session_gen"] = self._bridge._sync_session_gen
        cfg_res = self._bridge.client.update_config(**cfg_kwargs)
        if not isinstance(cfg_res, dict) or not cfg_res.get("ok"):
            err = (
                (cfg_res or {}).get("error")
                or (cfg_res or {}).get("card_error")
                or "无法启用人工接管或发送私聊卡片"
            )
            tk_sgen = _parse_strict_int_no_ws((cfg_res or {}).get("session_gen"))
            tk_tgen = _parse_strict_int_no_ws((cfg_res or {}).get("takeover_gen"))
            if isinstance(cfg_res, dict) and cfg_res.get("takeover") and tk_sgen is not None and tk_tgen is not None:
                try:
                    self._bridge.client.update_config(
                        takeover=False,
                        reason="发卡失败，自动清理接管状态",
                        expected_session_gen=tk_sgen,
                        expected_takeover_gen=tk_tgen,
                    )
                except Exception:
                    pass
            raise RuntimeError(str(err))
        tk_sgen = _parse_strict_int_no_ws(cfg_res.get("session_gen"))
        if tk_sgen is None:
            tk_sgen = self._bridge._sync_session_gen
        tk_tgen = _parse_strict_int_no_ws(cfg_res.get("takeover_gen"))
        timed_out = self._bridge.sync_checkpoint(
            ai_status=reason,
            allow_takeover_loop=True,
            takeover_timeout=timeout_s,
        )
        if timed_out:
            release_kwargs: dict[str, Any] = {
                "takeover": False,
                "reason": f"等待人工交还超时（{timeout_s:g}s），已自动清理接管状态",
            }
            if tk_sgen is not None:
                release_kwargs["expected_session_gen"] = tk_sgen
            if tk_tgen is not None:
                release_kwargs["expected_takeover_gen"] = tk_tgen
            try:
                self._bridge.client.update_config(**release_kwargs)
            except Exception:
                pass
            self._bridge._release_held_buttons_sync()
            raise TimeoutError(f"wait_for_human timed out after {timeout_s:g}s")

    def __getattr__(self, name: str) -> Any:
        attr = getattr(self._raw, name)
        if name in self._HOOKED and callable(attr):
            def _wrapped(*args: Any, **kwargs: Any) -> Any:
                label = f"{name}({str(args[0])[:45]})" if args else name
                self._bridge.sync_checkpoint(ai_status=f"正在执行: {label}")
                res = attr(*args, **kwargs)
                self._bridge.sync_checkpoint(ai_status=f"已完成: {label}")
                return res
            return _wrapped
        return attr


class WrappedSyncContext:
    def __init__(self, raw_ctx: Any, bridge: SyncLiveBridge) -> None:
        self._raw = raw_ctx
        self._bridge = bridge
        if hasattr(raw_ctx, "_impl_obj"):
            self._impl_obj = raw_ctx._impl_obj

    @property
    def pages(self) -> list[WrappedSyncPage]:
        return [WrappedSyncPage(p, self._bridge) for p in self._raw.pages]

    def new_page(self, *args: Any, **kwargs: Any) -> WrappedSyncPage:
        p = self._raw.new_page(*args, **kwargs)
        self._bridge.active_idx = max(0, len(self._raw.pages) - 1)
        self._bridge.sync_checkpoint(ai_status="新建标签页")
        return WrappedSyncPage(p, self._bridge)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw, name)


# ---------------- CLI Entrypoint ----------------


def _parse_geoip_arg(raw: Any) -> bool | str | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        return raw
    txt = str(raw).strip()
    low = txt.lower()
    if low in ("true", "1", "yes"):
        return True
    if low in ("false", "0", "no"):
        return False
    return txt


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Control AGY Live Browser (Telegram Mini App real-time view + human takeover)."
    )
    p.add_argument(
        "--bot",
        default=None,
        help="Bot target: omit or 'auto' (default; automatically binds to the spawning bridge bot from AGY_TG_ENV_FILE/AGY_TG_BOT_TOKEN; omit inside Telegram turns and external_harness sessions) or any bridge .env.<key> name for standalone CLI.",
    )
    p.add_argument("--user-id", default=None, help="Explicit positive Telegram admin user ID for private DM ownership.")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("status", help="Inspect Live Browser Hub status and public Mini App URL.")

    p_start = sub.add_parser("start", help="Start hosted Camoufox session (pinned default or named profile).")
    p_start.add_argument("--url", help="Optional initial URL to open.")
    p_start.add_argument("--no-notify", action="store_true", help="Skip sending Telegram live card.")
    p_start.add_argument("--profile", help="Profile name (defaults to host-pinned profile or 'default').")
    p_start.add_argument("--os", dest="os_name", choices=["windows", "macos", "linux"], help="Override OS fingerprint.")
    p_start.add_argument("--locale", help="Override browser locale (e.g. en-US, zh-CN, ja-JP).")
    p_start.add_argument("--window", help="Override window size WxH (e.g. 1440x900).")
    p_start.add_argument("--mobile", action="store_true", help="Use mobile portrait viewport preset (430x932, non-pinned profiles only).")
    p_start.add_argument("--webgl", dest="webgl_config", help="Override WebGL VENDOR,RENDERER.")
    p_start.add_argument("--block-webrtc", action="store_true", default=None, help="Block WebRTC leaks.")
    p_start.add_argument("--geoip", nargs="?", const="true", default=None, help="Enable Camoufox GeoIP (true or IP).")
    p_start.add_argument("--proxy", help="Egress proxy URL (e.g. socks5://proxy.example.com:1080).")
    p_start.add_argument("--proxy-bao", dest="proxy_bao_ref", help="OpenBao secret ref for proxy (e.g. kv/proxies/us-west).")
    p_start.add_argument("--ephemeral", action="store_true", help="Use temporary profile directory cleaned up on stop.")
    p_start.add_argument("--restart", action="store_true", help="Safely restart & switch profile if idle.")
    p_start.add_argument(
        "--confirm-override",
        action="store_true",
        help="Explicitly confirm overriding fingerprint/egress on a dedicated Google profile for this launch (requires user consent; does not mutate profiles.json).",
    )

    p_prof = sub.add_parser("profile", help="Manage named browser profiles, fingerprints, and proxy egress.")
    prof_sub = p_prof.add_subparsers(dest="profile_cmd", required=True)

    prof_sub.add_parser("list", help="List configured and host-pinned browser profiles.")

    p_prof_create = prof_sub.add_parser("create", help="Create a named browser profile.")
    p_prof_create.add_argument("name", help="Profile name (alphanumeric, '.', '_', '-').")
    p_prof_create.add_argument("--os", dest="os_name", choices=["windows", "macos", "linux"], default="windows")
    p_prof_create.add_argument("--locale", help="Browser locale (e.g. en-US, ja-JP).")
    p_prof_create.add_argument("--window", help="Window size WxH (e.g. 1440x900).")
    p_prof_create.add_argument("--mobile", action="store_true", help="Use mobile portrait viewport preset (430x932).")
    p_prof_create.add_argument("--webgl", dest="webgl_config", help="WebGL VENDOR,RENDERER.")
    p_prof_create.add_argument("--block-webrtc", action="store_true", default=None, help="Block WebRTC leaks.")
    p_prof_create.add_argument("--geoip", nargs="?", const="true", default=None, help="Enable Camoufox GeoIP (true or IP).")
    p_prof_create.add_argument("--proxy", help="Proxy URL (e.g. socks5://proxy.example.com:1080).")
    p_prof_create.add_argument("--proxy-bao", dest="proxy_bao_ref", help="OpenBao secret ref for proxy (e.g. kv/proxies/us-west).")
    p_prof_create.add_argument("--ephemeral", action="store_true", help="Mark profile ephemeral (non-persistent).")
    p_prof_create.add_argument(
        "--allow-google",
        action="store_true",
        help="Mark persistent profile as a dedicated Google-capable profile (requires AGY_LIVE_BROWSER_ALLOW_DEDICATED_GOOGLE_PROFILES=1).",
    )
    p_prof_create.add_argument(
        "--account",
        default=None,
        help="Optional account label/identifier (1..128 chars, no whitespace/control chars; never store passwords).",
    )
    p_prof_create.add_argument("--overwrite", action="store_true", help="Overwrite existing profile config (while idle).")

    p_prof_del = prof_sub.add_parser("delete", help="Delete a non-pinned, stopped named profile.")
    p_prof_del.add_argument("name", help="Profile name to delete.")

    sub.add_parser("stop", help="Stop hosted browser session and release profile lock.")

    p_open = sub.add_parser("open", help="Navigate active tab to URL (auto-starts if idle).")
    p_open.add_argument("url", help="Target URL.")

    p_click = sub.add_parser("click", help="Click CSS/Playwright selector or 'x,y' coordinates.")
    p_click.add_argument("target", help="Selector or 'x,y'.")

    p_wheel = sub.add_parser(
        "wheel", help="Human wheel scroll (dy in px; positive = down). Uses real X11 XTest wheel notches when available."
    )
    p_wheel.add_argument("dy", type=float, help="Vertical wheel delta in pixels (positive = down).")
    p_wheel.add_argument("dx", type=float, nargs="?", default=0.0, help="Optional horizontal wheel delta.")
    p_wheel.add_argument("--x", type=float, default=None, help="Optional viewport x to move the pointer to first.")
    p_wheel.add_argument("--y", type=float, default=None, help="Optional viewport y to move the pointer to first.")

    p_move = sub.add_parser("move", help="Move the real pointer to 'x,y' without clicking (human trajectory).")
    p_move.add_argument("target", help="'x,y' in viewport coordinates.")

    p_fill = sub.add_parser("fill", help="Fill input selector with text.")
    p_fill.add_argument("selector")
    p_fill.add_argument("text")
    p_fill.add_argument("--submit", action="store_true", help="Press Enter after filling.")

    p_type = sub.add_parser("type", help="Type text into current focused element.")
    p_type.add_argument("text")
    p_type.add_argument("--submit", action="store_true", help="Press Enter after typing.")

    p_press = sub.add_parser("press", help="Press keyboard key (e.g. Enter, Tab, Escape).")
    p_press.add_argument("key")

    p_wait = sub.add_parser("wait", help="Wait milliseconds (e.g. 2000) or until selector visible.")
    p_wait.add_argument("target")

    p_text = sub.add_parser("text", help="Read visible innerText of selector (default: body).")
    p_text.add_argument("selector", nargs="?", default="body")

    p_eval = sub.add_parser("eval", help="Evaluate JavaScript expression on active page.")
    p_eval.add_argument("expression")

    p_shot = sub.add_parser("screenshot", help="Save screenshot to path.")
    p_shot.add_argument("path")
    p_shot.add_argument("--full-page", action="store_true")

    p_human = sub.add_parser(
        "wait-human",
        help="Switch to Human Takeover mode and wait until user clicks [交还给 AI] in Telegram.",
    )
    p_human.add_argument("--reason", default="请在实时面板完成操作后点击【▶️ 交还给 AI】")
    p_human.add_argument("--timeout", type=float, default=600.0)

    p_pub = sub.add_parser("set-public-url", help="Set public HTTPS Mini App URL (e.g. Cloudflare Tunnel).")
    p_pub.add_argument("url", help="HTTPS URL (or empty string to clear).")

    p_card = sub.add_parser("notify", help="Force send/refresh Telegram Live Browser card.")
    p_card.add_argument("--new", action="store_true", help="Send a fresh card message.")

    p_cdp = sub.add_parser(
        "attach-cdp",
        help="Attach a loopback-only external CDP browser to Live Browser Hub for real-time view & human takeover.",
    )
    p_cdp.add_argument(
        "--cdp-url",
        required=True,
        help="Loopback CDP endpoint (ws://127.0.0.1:<port>/devtools/... or http://127.0.0.1:<port>).",
    )
    p_cdp_mode = p_cdp.add_mutually_exclusive_group()
    p_cdp_mode.add_argument(
        "--wait-human",
        action="store_true",
        help="Immediately activate human takeover and wait until user clicks [交还给 AI] (default).",
    )
    p_cdp_mode.add_argument(
        "--watch",
        action="store_true",
        help="Stream live frames continuously without forcing immediate takeover.",
    )
    p_cdp.add_argument("--reason", default="请在实时面板完成操作后点击【▶️ 交还给 AI】")
    p_cdp.add_argument(
        "--timeout",
        type=float,
        default=None,
        help="Wait timeout in seconds (default: 600 for --wait-human; unlimited for --watch).",
    )
    p_cdp.add_argument("--url", default=None, help="Optional initial http(s):// URL to open after attaching.")
    p_cdp.add_argument("--no-notify", action="store_true", help="Skip sending Telegram Live Card.")
    p_cdp.add_argument("--profile", default=None, help="Optional profile name label for the attached external CDP session.")
    p_cdp.add_argument(
        "--profile-dir",
        dest="profile_dir",
        default=None,
        help="Optional absolute host profile directory path for external Google whitelist verification.",
    )
    p_cdp.add_argument(
        "--allow-google",
        dest="allow_google",
        action="store_true",
        default=False,
        help="Request Google domain access for a host-whitelisted external profile directory.",
    )
    p_cdp.add_argument(
        "--owner-kind",
        dest="owner_kind",
        default=None,
        help="Optional session owner kind (agy_bot | external_harness | human).",
    )
    p_cdp.add_argument(
        "--owner-id",
        dest="owner_id",
        default=None,
        help="Optional session owner identifier (^[a-z0-9][a-z0-9._-]{0,31}$).",
    )
    p_cdp.add_argument(
        "--notify-channel",
        dest="notify_channel",
        default=None,
        help="Optional takeover notification channel (telegram | webui | none).",
    )
    p_cdp.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit a single JSON result object on stdout (no human text).",
    )

    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:]) if argv is None else list(argv)
    args = build_parser().parse_args(raw_argv)
    try:
        if args.cmd == "attach-cdp":
            cdp_mod = _import_cdp_bridge_module()
            cdp_mode = "watch" if args.watch else "wait_human"
            # Pure local validations BEFORE interpreter re-exec, HTTP, or CDP connect.
            cdp_mod.validate_loopback_cdp_url(args.cdp_url, allow_http=True)
            if args.url is not None:
                cdp_mod.validate_navigation_url(args.url)
            if cdp_mode == "wait_human" or args.timeout is not None:
                cdp_mod.validate_timeout(args.timeout)
            owner_kind = validate_owner_kind(args.owner_kind)
            owner_id = validate_owner_id(args.owner_id)
            notify_channel, effective_notify = resolve_notify_settings(
                args.notify_channel,
                no_notify=bool(args.no_notify),
            )
            validate_owner_identity_preflight(
                owner_kind=owner_kind,
                explicit_bot=args.bot,
                explicit_user_id=args.user_id,
            )
            cdp_mod.maybe_reexec_into_playwright_python([str(Path(__file__).resolve()), *raw_argv])
            out = cdp_mod.run_cdp_live_bridge(
                args.cdp_url,
                mode=cdp_mode,
                reason=args.reason,
                timeout=args.timeout,
                url=args.url,
                bot=args.bot,
                user_id=args.user_id,
                notify=effective_notify,
                profile=args.profile,
                profile_dir=args.profile_dir,
                allow_google=bool(args.allow_google),
                owner_kind=owner_kind,
                owner_id=owner_id,
                notify_channel=notify_channel,
            )
        else:
            cli = LiveBrowserClient(bot=args.bot, user_id=args.user_id)
            if args.cmd == "status":
                out = cli.status()
            elif args.cmd == "start":
                out = cli.start(
                    url=args.url,
                    notify=not args.no_notify,
                    profile=args.profile,
                    os_name=args.os_name,
                    locale=args.locale,
                    window=args.window,
                    mobile=args.mobile,
                    webgl_config=args.webgl_config,
                    block_webrtc=args.block_webrtc,
                    geoip=_parse_geoip_arg(args.geoip),
                    proxy=args.proxy,
                    proxy_bao_ref=args.proxy_bao_ref,
                    ephemeral=args.ephemeral,
                    restart=args.restart,
                    allow_override=args.confirm_override,
                )
            elif args.cmd == "profile":
                if args.profile_cmd == "list":
                    out = cli.list_profiles()
                elif args.profile_cmd == "create":
                    out = cli.create_profile(
                        args.name,
                        overwrite=args.overwrite,
                        os=args.os_name,
                        locale=args.locale,
                        window=args.window,
                        mobile=True if args.mobile else None,
                        webgl_config=args.webgl_config,
                        block_webrtc=args.block_webrtc,
                        geoip=_parse_geoip_arg(args.geoip),
                        proxy=args.proxy,
                        proxy_bao_ref=args.proxy_bao_ref,
                        persistent=False if args.ephemeral else True,
                        allow_google=bool(args.allow_google),
                        account=args.account,
                    )
                elif args.profile_cmd == "delete":
                    out = cli.delete_profile(args.name)
                else:
                    raise SystemExit(f"Unknown profile command: {args.profile_cmd}")
            elif args.cmd == "stop":
                out = cli.stop()
            elif args.cmd == "open":
                out = cli.action("goto", url=args.url)
            elif args.cmd == "click":
                out = cli.action("click", target=args.target)
            elif args.cmd == "wheel":
                wheel_kwargs: dict[str, Any] = {"dx": args.dx, "dy": args.dy}
                if args.x is not None and args.y is not None:
                    wheel_kwargs["x"] = args.x
                    wheel_kwargs["y"] = args.y
                out = cli.action("wheel", **wheel_kwargs)
            elif args.cmd == "move":
                try:
                    mx, my = [float(p) for p in str(args.target).split(",", 1)]
                except (TypeError, ValueError):
                    raise SystemExit("move target must be 'x,y'")
                out = cli.action("move", x=mx, y=my)
            elif args.cmd == "fill":
                out = cli.action("fill", selector=args.selector, text=args.text, submit=args.submit)
            elif args.cmd == "type":
                out = cli.action("type", text=args.text, submit=args.submit)
            elif args.cmd == "press":
                out = cli.action("press", key=args.key)
            elif args.cmd == "wait":
                out = cli.action("wait", target=args.target)
            elif args.cmd == "text":
                out = cli.action("text", selector=args.selector)
            elif args.cmd == "eval":
                out = cli.action("eval", expression=args.expression)
            elif args.cmd == "screenshot":
                out = cli.action("screenshot", path=args.path, full_page=args.full_page)
            elif args.cmd == "wait-human":
                timeout_s = _validate_positive_timeout(args.timeout)
                out = cli.action(
                    "wait_human",
                    reason=args.reason,
                    timeout=timeout_s,
                    timeout_http=timeout_s + 15.0,
                )
            elif args.cmd == "set-public-url":
                out = cli.update_config(public_url=args.url)
            elif args.cmd == "notify":
                out = cli.update_config(ensure_card=True, force_new=args.new)
            else:
                raise SystemExit(f"Unknown command: {args.cmd}")
    except (ValueError, KeyError, RuntimeError, TimeoutError, OSError, requests.RequestException) as exc:
        out = {"ok": False, "error": str(exc) or type(exc).__name__}
    except Exception as exc:
        if args.cmd == "attach-cdp" and getattr(args, "json", False):
            out = {"ok": False, "error": str(exc) or type(exc).__name__}
        else:
            raise

    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0 if out.get("ok", True) else 1


if __name__ == "__main__":
    raise SystemExit(main())

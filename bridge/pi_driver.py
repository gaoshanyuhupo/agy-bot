#!/usr/bin/env python3
"""Native Pluggable Pi Driver (`pi --mode rpc`) for `agy-cli-bot`.

Flat standalone module (no top-level `import bridge`) registered into
`bridge/agent_driver.py`'s `DriverRegistry` under `"pi"` and alias `"pi_local"`.

Protocol & Security Invariants (C1–C8):
- C1 (LF-Only Binary Framing): Spawns `pi --mode rpc` with `shell=False`,
  `start_new_session=True`, and binary pipes (`text=False`). Reads stdout strictly
  delimited by `b"\\n"` (stripping at most one trailing `b"\\r"`), decoding UTF-8
  with `errors="replace"` so raw `U+2028`/`U+2029` and embedded `\\r` inside JSON
  strings never split records, and malformed non-JSON lines are skipped safely.
- C2 (RPC Run Lifecycle & Settlement): Sends startup `get_state` probe to record
  `sessionId` and emit `init`; normalizes streaming `message_update` (`text_delta`,
  `thinking_delta`), `tool_execution_start`/`tool_execution_end` (with
  `duration_seconds = durationMs / 1000.0`), and defers terminal `result` strictly
  to `agent_settled` (never prematurely on `agent_end(willRetry=true)`), while
  immediately settling `prompt` responses with `success: false` or
  `data.disposition == "handled"`.
- C3 (Headless Extension UI & `/compact` RPC): Immediately replies
  `{"type":"extension_ui_response","id":<id>,"cancelled":true}` to blocking dialog
  methods (`select`, `confirm`, `input`, `editor`), performs zero writes for
  fire-and-forget methods (`notify`, `setStatus`, `setWidget`, `setTitle`,
  `set_editor_text`), and translates `raw_slash=True` `/compact [...]` into a
  native RPC `{"id": ..., "type": "compact", ...}` command correlated by `id`.
- C4 (Readonly / Untrusted Fail-Closed CLI): Enforces `--tools read,grep,find,ls`,
  `--no-mcp`, `--exclude-tools mcp__*`, `--no-extensions`, `--no-approve` for
  readonly/safe/untrusted/guest contexts, denies unsafe/privileged `extra_args`,
  never passes `--api-key` in argv, and delegates through `build_base_session_env()`
  and `enforce_readonly_cli_args()`.
- C5 (Binary Whitelist, Anti-Symlink & Scalar Injection): Whitelists portable Pi
  binary paths (allowing whitelisted npm symlinks like `~/.local/bin/pi` while
  blocking arbitrary symlinks and untrusted `AGY_PI_ALLOWED_BINS`), validates
  `conv` against strict regex for `--session-id`, validates `session_dir` /
  `agent_dir` with component-wise `lstat` anti-symlink / anti-traversal checks,
  and rejects flag/control injection in `model` / `effort`.
- C6 (Process-Tree Cleanup, Bounded Stderr & Crash Convergence): Drains stderr
  with bounded chunk reads into a capped `deque(maxlen=80)`, reaps full process
  trees (including `setsid` descendants) via `agent_driver._kill_process_tree`,
  and guarantees at most 1 `result(ERROR)` and exactly 1 idempotent `__eof__`.
"""

from __future__ import annotations

import collections
import dataclasses
import json
import math
import os
import queue
import re
import stat
import subprocess
import threading
import time
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

if __package__:
    from . import agent_driver, federation_registry, stream_redaction  # type: ignore
else:
    import agent_driver  # type: ignore
    import federation_registry  # type: ignore
    import stream_redaction  # type: ignore


PI_CAPABILITIES = agent_driver.DriverCapabilities(
    engine_name="pi",
    supports_compact=True,
    supports_resume=True,
    supports_stream_json=True,
    supports_permission_modes=True,
    supports_native_tools=True,
    supports_transcript_liveness=False,
)

DEFAULT_PI_ALLOWED_BINS: Tuple[str, ...] = (
    os.path.join(os.path.expanduser("~"), ".local", "bin", "pi"),
    "/usr/local/bin/pi",
    "/usr/bin/pi",
)

PI_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$")
PI_VALID_THINKING_LEVELS: FrozenSet[str] = frozenset(
    {"off", "minimal", "low", "medium", "high", "xhigh", "max"}
)
_COMPACT_CMD_RE = re.compile(r"^/compact(?:\s|$)")

_PI_UI_DIALOG_METHODS: FrozenSet[str] = frozenset({"select", "confirm", "input", "editor"})
_PI_UI_FIRE_AND_FORGET_METHODS: FrozenSet[str] = frozenset(
    {"notify", "setStatus", "setWidget", "setTitle", "set_editor_text"}
)

_PI_BIN_FORBIDDEN_CHARS: FrozenSet[str] = frozenset(
    {"\x00", "\r", "\n", "\t", " ", ";", "|", "&", "$", "`", "'", '"', "(", ")", "<", ">", "*", "?", "[", "]", "\\", "!"}
)

_PI_EXTRA_ARGS_ALWAYS_FORBIDDEN: FrozenSet[str] = frozenset(
    {
        "--approve",
        "-a",
        "--api-key",
        "--extension",
        "-e",
        "--tools",
        "-t",
        "--exclude-tools",
        "-xt",
        "--no-tools",
        "-nt",
        "--no-builtin-tools",
        "-nbt",
        "--session",
        "--session-id",
        "--continue",
        "-c",
        "--resume",
        "-r",
        "--fork",
        "--agent-dir",
        "--session-dir",
        "--mode",
        "-p",
        "--print",
        "--provider",
        "--model",
        "--thinking",
        "--export",
        "--list-models",
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-allow-all",
        "--yolo",
        "-y",
        "--full-auto",
        "--auto-approve",
        "--accept-edits",
    }
)

_PI_EXTRA_ARGS_SHORT_PREFIXES: Tuple[str, ...] = (
    "-a",
    "-e",
    "-t",
    "-p",
    "-c",
    "-r",
    "-y",
    "-xt",
    "-nt",
    "-nbt",
)

_PI_READONLY_EXTRA_FORBIDDEN: FrozenSet[str] = frozenset(
    {
        "--skill",
        "--prompt-template",
        "--system-prompt",
        "--append-system-prompt",
        "--mcp",
        "--mcp-config",
        "--theme",
        "--use-theme",
        "--models",
    }
)

_STDERR_MAX_LINE_BYTES = 1024
_STDERR_MAX_LINES = 80
_STDERR_TEXT_MAX_CHARS = 1200

_PI_MAX_THINKING_BLOCKS_PER_TURN = 64
_PI_MAX_THINKING_TRACKED_INDICES = 64
_PI_MAX_THINKING_CHARS_PER_TURN = 65536

PI_MODELS_JSON_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB upper bound for models.json
_PI_PROVIDER_ID_MAX_CHARS = 256
_PI_MODEL_ID_MAX_CHARS = 512
_PI_DISPLAY_NAME_MAX_CHARS = 256
_PI_CATALOG_CACHE_MAX_ENTRIES = 16
_PI_CATALOG_CACHE_LOCK = threading.Lock()
_PI_CATALOG_CACHE: Dict[Tuple[str, int, int, int, int], Dict[str, Any]] = {}


# ---------------------------------------------------------------- Validation Helpers (C4, C5)
def _default_pi_allowed_bins() -> Tuple[str, ...]:
    return (
        os.path.join(os.path.expanduser("~"), ".local", "bin", "pi"),
        "/usr/local/bin/pi",
        "/usr/bin/pi",
    )


def _host_env_is_restricted(host_env: Mapping[str, str]) -> bool:
    """Return True if the host process environment carries any restricted/untrusted/readonly markers."""
    if str(host_env.get("AGY_UNTRUSTED_SESSION") or "").strip() == "1":
        return True
    if str(host_env.get("AGY_MEMORY_READONLY") or "").strip() == "1":
        return True
    if str(host_env.get("AGY_RBAC_ROLE") or "").strip().lower() == "readonly":
        return True
    host_trust = str(host_env.get("AGY_TRUST_LEVEL") or "").strip().lower()
    if host_trust in ("readonly_guest", "remote_untrusted"):
        return True
    return False


def _build_pi_bin_check_env(
    sec_ctx: agent_driver.SessionSecurityContext,
    child_env: Mapping[str, str],
    host_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Build controlled env mapping for `validate_pi_binary()` based on `sec_ctx` + host restrictions (B1/C5).

    Never passes raw `os.environ` directly:
    - If `sec_ctx` is restricted, `sec_ctx.trust_level != "local_admin"`, or `host_env` carries
      restricted markers (`AGY_UNTRUSTED_SESSION=1`, `AGY_MEMORY_READONLY=1`, `AGY_RBAC_ROLE=readonly`,
      or untrusted/readonly host `AGY_TRUST_LEVEL`), `AGY_PI_ALLOWED_BINS` is strictly disabled.
    - Otherwise (`sec_ctx.trust_level == "local_admin"`, non-restricted `sec_ctx`, and clean host env),
      `AGY_PI_ALLOWED_BINS` is honored even if `os.environ` does not explicitly set `AGY_TRUST_LEVEL`.
    """
    h_env = os.environ if host_env is None else host_env
    host_restricted = _host_env_is_restricted(h_env)
    allow_override = (
        (not _is_restricted_context(sec_ctx))
        and (sec_ctx.trust_level == "local_admin")
        and (not host_restricted)
    )
    out: Dict[str, str] = {
        "AGY_TRUST_LEVEL": sec_ctx.trust_level,
        "AGY_RBAC_ROLE": sec_ctx.rbac_role,
    }
    if not allow_override:
        if sec_ctx.untrusted or str(h_env.get("AGY_UNTRUSTED_SESSION") or "").strip() == "1":
            out["AGY_UNTRUSTED_SESSION"] = "1"
        if sec_ctx.untrusted or str(h_env.get("AGY_MEMORY_READONLY") or "").strip() == "1":
            out["AGY_MEMORY_READONLY"] = "1"
        if sec_ctx.readonly or str(h_env.get("AGY_RBAC_ROLE") or "").strip().lower() == "readonly":
            out["AGY_RBAC_ROLE"] = "readonly"
        return out

    extra_bins = str(child_env.get("AGY_PI_ALLOWED_BINS") or h_env.get("AGY_PI_ALLOWED_BINS") or "").strip()
    if extra_bins:
        out["AGY_PI_ALLOWED_BINS"] = extra_bins
    return out


def _env_allows_pi_bin_override(env: Optional[Mapping[str, str]] = None) -> bool:
    """Permit `AGY_PI_ALLOWED_BINS` ONLY in clean `local_admin` environments (C5)."""
    e = os.environ if env is None else env
    if str(e.get("AGY_UNTRUSTED_SESSION") or "").strip() == "1":
        return False
    if str(e.get("AGY_MEMORY_READONLY") or "").strip() == "1":
        return False
    if str(e.get("AGY_RBAC_ROLE") or "").strip().lower() == "readonly":
        return False
    trust = str(e.get("AGY_TRUST_LEVEL") or "").strip().lower()
    if trust != "local_admin":
        return False
    return True


def validate_pi_binary(
    binary_path: Optional[str],
    *,
    allowed_bins: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Validate `binary_path` against portable Pi whitelist with npm-symlink support (C5).

    Rules:
    1. Candidate path must be absolute, contain no `..` path segments, and contain no
       control characters or shell metacharacters.
    2. `cand_real = os.path.realpath(cand_abs)` must match the resolved whitelist and
       point to an executable regular non-symlink file.
    3. If `cand_abs` is a symlink (e.g. `~/.local/bin/pi -> ../lib/node_modules/.../cli.js`)
       or traverses any symlink (`cand_abs != cand_real`), `cand_abs` itself MUST appear in
       the whitelisted absolute-path set (rejects arbitrary `/tmp/evil-symlink`).
    """
    defaults = _default_pi_allowed_bins()
    if binary_path is None:
        raw = defaults[0]
    else:
        raw = str(binary_path).strip()
    if not raw:
        raise ValueError("FORBIDDEN_BINARY: pi binary path cannot be empty")
    if any((ord(ch) < 32 or ord(ch) == 127 or ch in _PI_BIN_FORBIDDEN_CHARS) for ch in raw):
        raise ValueError(f"FORBIDDEN_BINARY: unsafe characters in pi binary path: {raw!r}")
    if not os.path.isabs(raw):
        raise ValueError(f"FORBIDDEN_BINARY: pi binary path must be absolute: {raw!r}")
    if ".." in raw.split("/"):
        raise ValueError(f"FORBIDDEN_BINARY: path traversal rejected in pi binary path: {raw!r}")

    e = os.environ if env is None else env
    whitelist_raw: List[str] = list(defaults)
    if _env_allows_pi_bin_override(e):
        env_extra = str(e.get("AGY_PI_ALLOWED_BINS") or "").strip()
        if env_extra:
            for item in env_extra.split(":"):
                s_item = item.strip()
                if s_item:
                    whitelist_raw.append(s_item)
    if allowed_bins:
        for item in allowed_bins:
            s_item = str(item or "").strip()
            if s_item:
                whitelist_raw.append(s_item)

    allowed_abs_set: set[str] = set()
    allowed_resolved: set[str] = set()
    for p in whitelist_raw:
        if not os.path.isabs(p) or ".." in p.split("/"):
            continue
        if any((ord(ch) < 32 or ord(ch) == 127 or ch in _PI_BIN_FORBIDDEN_CHARS) for ch in p):
            continue
        norm_p = os.path.normpath(p)
        allowed_abs_set.add(norm_p)
        allowed_resolved.add(os.path.realpath(norm_p))

    cand_abs = os.path.normpath(raw)
    cand_is_link = os.path.islink(cand_abs)
    if cand_is_link and cand_abs not in allowed_abs_set:
        raise ValueError(
            f"FORBIDDEN_BINARY: symlink executable {raw!r} is not explicitly in the Pi binary whitelist"
        )

    cand_real = os.path.realpath(cand_abs)
    if cand_abs != cand_real and cand_abs not in allowed_abs_set:
        raise ValueError(
            f"FORBIDDEN_BINARY: symlink-traversed executable {raw!r} is not explicitly in the Pi binary whitelist"
        )
    if cand_real not in allowed_resolved:
        raise ValueError(f"FORBIDDEN_BINARY: executable {raw!r} is not in the Pi binary whitelist")
    if not os.path.isfile(cand_real) or os.path.islink(cand_real) or not os.access(cand_real, os.X_OK):
        raise ValueError(
            f"FORBIDDEN_BINARY: resolved executable {cand_real!r} must be an executable regular file"
        )
    return cand_real


def validate_pi_session_id(conv: Optional[str]) -> str:
    """Strictly validate Pi `--session-id` value (regex + anti-traversal, C5)."""
    if conv is None or conv == "":
        return ""
    if not isinstance(conv, str):
        raise ValueError(f"FORBIDDEN_SESSION_ID: invalid session_id type: {type(conv).__name__}")
    val = conv.strip()
    if not val:
        return ""
    if ".." in val or not PI_SESSION_ID_RE.fullmatch(val):
        raise ValueError(
            f"FORBIDDEN_SESSION_ID: invalid Pi session_id {conv!r} "
            "(expected ^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$ without '..')"
        )
    return val


def validate_pi_dir_path(raw_path: Optional[str], *, label: str = "dir") -> str:
    """Validate `session_dir` / `agent_dir` against traversal and symlinks via component-wise `lstat` (C5)."""
    if raw_path is None or raw_path == "":
        return ""
    if not isinstance(raw_path, str):
        raise ValueError(f"FORBIDDEN_PATH: invalid {label} type: {type(raw_path).__name__}")
    val = raw_path.strip()
    if not val:
        return ""
    if val.startswith("-"):
        raise ValueError(f"FORBIDDEN_PATH: {label} cannot start with '-': {raw_path!r}")
    if "\\" in val or any((ord(ch) < 32 or ord(ch) == 127) for ch in val):
        raise ValueError(f"FORBIDDEN_PATH: unsafe characters in {label}: {raw_path!r}")
    if not os.path.isabs(val):
        raise ValueError(f"FORBIDDEN_PATH: {label} must be an absolute path: {raw_path!r}")

    raw_parts = [seg for seg in val.split("/") if seg != ""]
    if any(seg in (".", "..") for seg in raw_parts):
        raise ValueError(f"FORBIDDEN_PATH: path traversal segment rejected in {label}: {raw_path!r}")

    norm = os.path.normpath(val)
    cur = os.sep
    for seg in raw_parts:
        cur = os.path.join(cur, seg)
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            # Remaining leaf directories may not exist yet; ancestor components have all passed lstat.
            break
        except OSError as exc:
            raise ValueError(f"FORBIDDEN_PATH: cannot inspect {label} component {cur!r}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"FORBIDDEN_PATH: symlink rejected in {label}: {cur!r}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"FORBIDDEN_PATH: non-directory component rejected in {label}: {cur!r}")
    return norm


def _validate_pi_scalar(value: Optional[str], *, field_name: str, allow_empty: bool = True) -> str:
    """Validate scalar CLI option values (`effort`) against flag/control injection (C5)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid {field_name} type: {type(value).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in {field_name}: {value!r}")
    s_val = value.strip()
    if not s_val:
        if allow_empty:
            return ""
        raise ValueError(f"FORBIDDEN_CLI_FLAG: empty {field_name} value")
    if s_val.startswith("-"):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: {field_name} cannot start with '-': {value!r}")
    if any(ch.isspace() for ch in s_val):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: whitespace rejected in {field_name}: {value!r}")
    return s_val


def validate_pi_provider_id(raw: Any) -> str:
    """Validate a Pi provider ID (no leading '-', no whitespace/control chars, no '/', no '..')."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("FORBIDDEN_PI_PROVIDER: provider id must be a non-empty string")
    if len(raw) > _PI_PROVIDER_ID_MAX_CHARS:
        raise ValueError("FORBIDDEN_PI_PROVIDER: provider id exceeds maximum length")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw):
        raise ValueError("FORBIDDEN_PI_PROVIDER: control character rejected in provider id")
    if any(ch.isspace() for ch in raw):
        raise ValueError("FORBIDDEN_PI_PROVIDER: whitespace rejected in provider id")
    if raw.startswith("-"):
        raise ValueError("FORBIDDEN_PI_PROVIDER: provider id cannot start with '-'")
    if "/" in raw or "\\" in raw or ".." in raw or raw == ".":
        raise ValueError("FORBIDDEN_PI_PROVIDER: forbidden path characters in provider id")
    return raw


def validate_pi_model_id(raw: Any) -> str:
    """Validate a Pi model ID (allows internal '/' segments, rejects leading '-', empty segments, '..', control/whitespace)."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("FORBIDDEN_PI_MODEL: model id must be a non-empty string")
    if len(raw) > _PI_MODEL_ID_MAX_CHARS:
        raise ValueError("FORBIDDEN_PI_MODEL: model id exceeds maximum length")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw):
        raise ValueError("FORBIDDEN_PI_MODEL: control character rejected in model id")
    if any(ch.isspace() for ch in raw):
        raise ValueError("FORBIDDEN_PI_MODEL: whitespace rejected in model id")
    if raw.startswith("-"):
        raise ValueError("FORBIDDEN_PI_MODEL: model id cannot start with '-'")
    if "\\" in raw or ".." in raw:
        raise ValueError("FORBIDDEN_PI_MODEL: forbidden path sequence in model id")
    if raw.startswith("/") or raw.endswith("/"):
        raise ValueError("FORBIDDEN_PI_MODEL: model id cannot start or end with '/'")
    for seg in raw.split("/"):
        if not seg or seg in (".", "..") or seg.startswith("-"):
            raise ValueError("FORBIDDEN_PI_MODEL: invalid path segment in model id")
    return raw


def validate_pi_model_slug(raw: Any) -> str:
    """Validate a Pi model slug (`<provider>/<model_id>` or bare `<model_id>`) against flag/control injection."""
    if not isinstance(raw, str) or not raw:
        raise ValueError("FORBIDDEN_PI_MODEL: model slug must be a non-empty string")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw):
        raise ValueError("FORBIDDEN_PI_MODEL: control character rejected in model slug")
    if any(ch.isspace() for ch in raw):
        raise ValueError("FORBIDDEN_PI_MODEL: whitespace rejected in model slug")
    if raw.startswith("-"):
        raise ValueError("FORBIDDEN_PI_MODEL: model slug cannot start with '-'")
    if "\\" in raw or ".." in raw or raw.startswith("/") or raw.endswith("/"):
        raise ValueError("FORBIDDEN_PI_MODEL: forbidden path sequence in model slug")
    if "/" in raw:
        prov, mid = raw.split("/", 1)
        validate_pi_provider_id(prov)
        validate_pi_model_id(mid)
        return f"{prov}/{mid}"
    validate_pi_model_id(raw)
    return raw


def _validate_pi_cli_model(value: Any, *, field_name: str) -> str:
    """Strictly validate Pi CLI/env model values (`--model` / `PI_MODEL`) with zero `.strip()` bypass (C5/B1).

    - `None` or exact `""` -> returns `""` (unset).
    - Non-`str` values or any ASCII control char (`ord(ch) < 32 or ord(ch) == 127`, including leading/trailing
      `\\n`/`\\r`/`\\t` or pure `\\n`) are rejected fail-closed BEFORE checking `default` / `__follow_dm__`.
    - Exact `"default"` / `"__follow_dm__"` (case-insensitive, no whitespace/control chars) -> returns `""`.
    - All other values must pass `validate_pi_model_slug()` (allowing multi-slash model IDs & `:effort` suffixes
      while blocking `..`, `\\`, leading/trailing `/`, empty segments `//`, segment-leading `-`, whitespace,
      control characters, and overlength IDs).
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid {field_name} type: {type(value).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in {field_name}: {value!r}")
    if value == "":
        return ""
    if value.lower() in ("default", "__follow_dm__"):
        return ""
    try:
        return validate_pi_model_slug(value)
    except ValueError as exc:
        raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid {field_name}: {exc}") from exc


def _sanitize_pi_display_name(raw: Any, *, fallback: str) -> str:
    if isinstance(raw, str):
        cleaned = "".join((" " if (ord(ch) < 32 or ord(ch) == 127) else ch) for ch in raw)
        cleaned = " ".join(cleaned.split()).strip()
        if cleaned:
            return cleaned[:_PI_DISPLAY_NAME_MAX_CHARS]
    return fallback[:_PI_DISPLAY_NAME_MAX_CHARS]


def _sanitize_pi_input_modalities(raw: Any) -> List[str]:
    if not isinstance(raw, list):
        return []
    out: List[str] = []
    for item in raw:
        if isinstance(item, str):
            s = item.strip()
            if s and not any((ord(ch) < 32 or ord(ch) == 127) for ch in s):
                out.append(s[:64])
    return out


def _clone_pi_catalog(catalog: Dict[str, Any]) -> Dict[str, Any]:
    provs_out: List[Dict[str, Any]] = []
    for p in catalog.get("providers", ()):
        models_out: List[Dict[str, Any]] = []
        for m in p.get("models", ()):
            models_out.append(
                {
                    "id": m["id"],
                    "slug": m["slug"],
                    "name": m["name"],
                    "input": list(m.get("input") or ()),
                    "contextWindow": m.get("contextWindow"),
                    "maxTokens": m.get("maxTokens"),
                    "reasoning": m.get("reasoning"),
                }
            )
        provs_out.append(
            {
                "id": p["id"],
                "name": p["name"],
                "count": len(models_out),
                "models": models_out,
            }
        )
    return {"providers": provs_out}


def resolve_pi_models_json_path(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Resolve and strictly validate Pi `models.json` path (anti-traversal, anti-symlink, fail-closed).

    Precedence:
    1. `PI_CODING_AGENT_DIR` (if non-empty; invalid path returns `None` with NO fallback to default).
    2. `PI_AGENT_DIR` (if non-empty; invalid path returns `None` with NO fallback to default).
    3. Default `<HOME>/.pi/agent` (also verified component-wise against symlinks).
    """
    e = os.environ if env is None else env
    raw_ca = str(e.get("PI_CODING_AGENT_DIR") or "").strip() if isinstance(e, Mapping) else ""
    raw_ad = str(e.get("PI_AGENT_DIR") or "").strip() if isinstance(e, Mapping) else ""

    if raw_ca:
        try:
            agent_dir = validate_pi_dir_path(raw_ca, label="PI_CODING_AGENT_DIR")
        except ValueError:
            return None
    elif raw_ad:
        try:
            agent_dir = validate_pi_dir_path(raw_ad, label="PI_AGENT_DIR")
        except ValueError:
            return None
    else:
        raw_home = str(e.get("HOME") or "").strip() if isinstance(e, Mapping) else ""
        if not raw_home:
            raw_home = os.path.expanduser("~")
        default_dir = os.path.join(raw_home, ".pi", "agent")
        try:
            agent_dir = validate_pi_dir_path(default_dir, label="pi_agent_dir")
        except ValueError:
            return None

    if not agent_dir:
        return None
    try:
        dir_st = os.lstat(agent_dir)
    except OSError:
        return None
    if stat.S_ISLNK(dir_st.st_mode) or not stat.S_ISDIR(dir_st.st_mode):
        return None

    models_path = os.path.join(agent_dir, "models.json")
    try:
        file_st = os.lstat(models_path)
    except OSError:
        return None
    if stat.S_ISLNK(file_st.st_mode) or not stat.S_ISREG(file_st.st_mode):
        return None
    if file_st.st_size < 0 or file_st.st_size > PI_MODELS_JSON_MAX_BYTES:
        return None
    return models_path


def load_pi_model_catalog(env: Optional[Mapping[str, str]] = None) -> Dict[str, Any]:
    """Pure read-only, anti-symlink, size-bounded Pi `models.json` catalog loader.

    Security guarantees:
    - Never executes any `!command` or shell expression.
    - Strictly ignores and never retains `apiKey`, `headers`, `baseUrl`, or `oauth`.
    - Opens `models.json` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, validates `S_ISREG` and
      size <= 5 MiB, reads at most `5 MiB + 1` bytes, and safely degrades to `{"providers": []}`
      on any I/O, symlink/FIFO, size, UTF-8, JSON, or schema error without leaking file contents.
    """
    models_path = resolve_pi_models_json_path(env=env)
    if not models_path:
        return {"providers": []}

    has_nofollow = hasattr(os, "O_NOFOLLOW")
    pre_lstat: Optional[os.stat_result] = None
    if not has_nofollow:
        try:
            pre_lstat = os.lstat(models_path)
        except OSError:
            return {"providers": []}
        if stat.S_ISLNK(pre_lstat.st_mode) or not stat.S_ISREG(pre_lstat.st_mode):
            return {"providers": []}

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(models_path, open_flags)
    except OSError:
        return {"providers": []}

    cache_key: Optional[Tuple[str, int, int, int, int]] = None
    raw_chunks: List[bytes] = []
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return {"providers": []}
        if pre_lstat is not None and (pre_lstat.st_dev != st.st_dev or pre_lstat.st_ino != st.st_ino):
            return {"providers": []}
        if st.st_size < 0 or st.st_size > PI_MODELS_JSON_MAX_BYTES:
            return {"providers": []}

        cache_key = (models_path, int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
        with _PI_CATALOG_CACHE_LOCK:
            cached = _PI_CATALOG_CACHE.get(cache_key)
        if cached is not None:
            return _clone_pi_catalog(cached)

        limit = PI_MODELS_JSON_MAX_BYTES + 1
        total_read = 0
        while total_read < limit:
            chunk = os.read(fd, min(65536, limit - total_read))
            if not chunk:
                break
            raw_chunks.append(chunk)
            total_read += len(chunk)
        if total_read > PI_MODELS_JSON_MAX_BYTES:
            return {"providers": []}
    except OSError:
        return {"providers": []}
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    try:
        raw_text = b"".join(raw_chunks).decode("utf-8")
        doc = json.loads(raw_text)
    except Exception:
        return {"providers": []}

    if not isinstance(doc, dict):
        return {"providers": []}
    provs_raw = doc.get("providers")
    if not isinstance(provs_raw, dict):
        return {"providers": []}

    providers_out: List[Dict[str, Any]] = []
    for raw_pid, raw_pobj in provs_raw.items():
        try:
            pid = validate_pi_provider_id(raw_pid)
        except ValueError:
            continue
        if not isinstance(raw_pobj, dict):
            continue
        raw_models = raw_pobj.get("models")
        if not isinstance(raw_models, list):
            continue
        pname = _sanitize_pi_display_name(raw_pobj.get("name"), fallback=pid)
        seen_mids: set[str] = set()
        models_out: List[Dict[str, Any]] = []
        for mobj in raw_models:
            if not isinstance(mobj, dict):
                continue
            try:
                mid = validate_pi_model_id(mobj.get("id"))
            except ValueError:
                continue
            if mid in seen_mids:
                continue
            seen_mids.add(mid)
            mname = _sanitize_pi_display_name(mobj.get("name"), fallback=mid)
            inp = _sanitize_pi_input_modalities(mobj.get("input"))
            ctx_win = _safe_finite_int(mobj.get("contextWindow"))
            if ctx_win is not None and ctx_win < 0:
                ctx_win = None
            max_tok = _safe_finite_int(mobj.get("maxTokens"))
            if max_tok is not None and max_tok < 0:
                max_tok = None
            reasoning = mobj.get("reasoning") if isinstance(mobj.get("reasoning"), bool) else None
            models_out.append(
                {
                    "id": mid,
                    "slug": f"{pid}/{mid}",
                    "name": mname,
                    "input": inp,
                    "contextWindow": ctx_win,
                    "maxTokens": max_tok,
                    "reasoning": reasoning,
                }
            )
        if models_out:
            providers_out.append(
                {
                    "id": pid,
                    "name": pname,
                    "count": len(models_out),
                    "models": models_out,
                }
            )

    catalog = {"providers": providers_out}
    if cache_key is not None:
        with _PI_CATALOG_CACHE_LOCK:
            if len(_PI_CATALOG_CACHE) >= _PI_CATALOG_CACHE_MAX_ENTRIES:
                _PI_CATALOG_CACHE.clear()
            _PI_CATALOG_CACHE[cache_key] = catalog
    return _clone_pi_catalog(catalog)


def list_pi_providers(env: Optional[Mapping[str, str]] = None) -> List[Dict[str, Any]]:
    """Return validated, credential-free Pi provider entries (each with `id`, `name`, `count`, `models`)."""
    return list(load_pi_model_catalog(env=env).get("providers") or ())


def list_pi_models(env: Optional[Mapping[str, str]] = None) -> List[Tuple[str, str]]:
    """Return flattened `[(slug, desc), ...]` catalog from Pi `models.json` (`slug = <provider>/<model_id>`)."""
    out: List[Tuple[str, str]] = []
    for prov in list_pi_providers(env=env):
        pname = prov.get("name") or prov.get("id") or ""
        for m in prov.get("models") or ():
            slug = m.get("slug") or ""
            mname = m.get("name") or m.get("id") or ""
            if slug:
                out.append((slug, f"[{pname}] {mname}"))
    return out


def _model_has_thinking_suffix(model_str: Optional[str]) -> bool:
    if not model_str or ":" not in model_str:
        return False
    _head, _sep, tail = model_str.rpartition(":")
    return tail.strip().lower() in PI_VALID_THINKING_LEVELS


def _is_restricted_context(sec: agent_driver.SessionSecurityContext) -> bool:
    return bool(
        sec.readonly
        or sec.untrusted
        or sec.effective_mode == "safe"
        or (not sec.allow_skip_permissions)
        or sec.trust_level in ("remote_untrusted", "readonly_guest")
    )


def _extract_assistant_text(content: Any) -> str:
    """Extract text from a Pi assistant message `content` (string or list of content blocks)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for blk in content:
            if isinstance(blk, dict) and blk.get("type") == "text" and isinstance(blk.get("text"), str):
                parts.append(blk["text"])
        return "".join(parts)
    return ""


def _extract_assistant_thinkings(content: Any) -> List[Tuple[int, str]]:
    """Extract `(content_index, thinking_text)` pairs from Pi assistant message `content`."""
    if not isinstance(content, list):
        return []
    out: List[Tuple[int, str]] = []
    for idx, blk in enumerate(content):
        if not isinstance(blk, dict) or blk.get("type") != "thinking":
            continue
        raw = blk.get("thinking")
        if not isinstance(raw, str) or not raw:
            raw = blk.get("text")
        if isinstance(raw, str) and raw:
            out.append((idx, raw))
    return out


def _normalize_thinking_index(raw_idx: Any) -> Optional[int]:
    if isinstance(raw_idx, bool):
        return None
    if isinstance(raw_idx, int) and raw_idx >= 0:
        return raw_idx
    return None


def _scrub_thinking_text(text: str) -> str:
    out = federation_registry.redact_secrets(str(text or ""))
    out = stream_redaction.redact_secrets_only(out)
    return out


_PI_THINKING_CS_PREFIXES: Tuple[str, ...] = (
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "sk-",
    "AIza",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "hvs.",
    "whsec_",
    "AKIA",
    "cfut_",
    "cfsd_",
    "cfat_",
    "ibk_",
    "ibssh_",
    "alt_",
    "agy_fed_",
    "agy_oat_",
    "agy_ort_",
    "agy_oac_",
    "agy_pair_",
    "eyJ",
    "lv1/",
    "lv2/",
    "kv/data/",
    "secret/data/",
)
_PI_THINKING_CI_KEYWORDS: Tuple[str, ...] = (
    "bearer",
    "basic",
    "authorization",
    "cookie",
    "set-cookie",
    "token",
    "apikey",
    "api_key",
    "secret",
    "password",
    "passwd",
    "pwd",
    "session",
    "credential",
    "agy_studio_session",
    "hatch_sess",
    "hatch_token",
    "key",
    "auth",
    "sig",
    "signature",
)
_PI_THINKING_CS_PARTIAL_SET: FrozenSet[str] = frozenset(
    p[:i] for p in _PI_THINKING_CS_PREFIXES for i in range(1, len(p) + 1)
)
_PI_THINKING_CI_PARTIAL_SET: FrozenSet[str] = frozenset(
    k[:i] for k in _PI_THINKING_CI_KEYWORDS for i in range(1, len(k) + 1)
)

_PI_THINKING_ACTIVE_TOKEN_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:gh[pousr]_|github_pat_|sk-|AIza|xox[baprs]-|hvs\.|whsec_|AKIA|"
    r"cfut_|cfsd_|cfat_|ibk_|ibssh_|alt_|agy_(?:fed|oat|ort|oac|pair)_|eyJ)"
    r"[A-Za-z0-9_.~+/=-]*$"
)
_PI_THINKING_TG_TOKEN_TAIL_RE = re.compile(r"(?<![A-Za-z0-9_.-])\d{4,12}(?::[A-Za-z0-9_-]*)?$")
_PI_THINKING_VAULT_PATH_TAIL_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:lv[12]|kv/data|secret/data)/[A-Za-z0-9_./*-]*$"
)
_PI_THINKING_AUTH_SCHEME_TAIL_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:bearer|basic|token)[ \t]+[^\s,;\"'`)\]}]*$"""
)
_PI_THINKING_HEADER_TAIL_RE = re.compile(
    r"(?i)(?:\b(?:set-)?cookie[ \t]*:|\bauthorization[ \t]*:|\bagy_studio_session[ \t]*=|\b(?:hatch_sess|hatch_token)[ \t]*=)[^\r\n]*$"
)
_PI_THINKING_UNQUOTED_CRED_TAIL_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?[A-Za-z0-9_.-]{0,40}"""
    r"""(?:token|apikey|api_key|key|secret|password|passwd|pwd|cookie|session|authorization|auth|sig|signature|credential)"""
    r"""(?:"|')?[ \t]*[:=][ \t]*[^\s,;\"'`&)\]}]*$"""
)
_PI_THINKING_CRED_KEY_WAIT_TAIL_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?[A-Za-z0-9_.-]{0,40}"""
    r"""(?:token|apikey|api_key|key|secret|password|passwd|pwd|cookie|session|authorization|auth|sig|signature|credential)"""
    r"""(?:"|')?[ \t]*$"""
)
_PI_THINKING_PEM_PARTIAL_TAIL_RE = re.compile(
    r"-{1,5}(?:B(?:E(?:G(?:I(?:N(?:[ \tA-Z0-9-]{0,48})?)?)?)?)?)?$"
)
_PI_THINKING_TRAILING_WORD_RE = re.compile(r"[A-Za-z0-9_./-]{1,64}$")


class _ThinkingCrossChunkRedactor:
    """Low-latency cross-chunk secret redactor for Pi streaming thinking deltas.

    Emits normal short chunks immediately (preserving U+2028/U+2029 and per-chunk
    streaming latency), while holding back only trailing partial secret prefixes,
    unclosed credentials/tokens, or PEM blocks until closed or explicitly flushed.
    """

    def __init__(self, *, max_hold: int = 4096) -> None:
        self._max_hold = max(256, int(max_hold))
        self._buf: str = ""
        self._in_pem: bool = False
        self._swallow_mode: Optional[str] = None
        self._swallow_quote: str = ""
        self._swallow_escape: bool = False

    def reset(self) -> None:
        self._buf = ""
        self._in_pem = False
        self._swallow_mode = None
        self._swallow_quote = ""
        self._swallow_escape = False

    def has_buffered(self) -> bool:
        return bool(self._buf or self._in_pem or self._swallow_mode is not None)

    @staticmethod
    def _find_hold_index(buf: str) -> Optional[int]:
        if not buf:
            return None
        best: Optional[int] = None

        def _upd(idx: int) -> None:
            nonlocal best
            if best is None or idx < best:
                best = idx

        last_nl = buf.rfind("\n")
        m_hdr = _PI_THINKING_HEADER_TAIL_RE.search(buf, last_nl + 1)
        if m_hdr is not None:
            _upd(m_hdr.start())

        m_q = stream_redaction._UNCLOSED_QUOTED_CRED_RE.search(buf)
        if m_q is not None:
            _upd(m_q.start())

        for pat in (
            _PI_THINKING_ACTIVE_TOKEN_TAIL_RE,
            _PI_THINKING_TG_TOKEN_TAIL_RE,
            _PI_THINKING_VAULT_PATH_TAIL_RE,
            _PI_THINKING_AUTH_SCHEME_TAIL_RE,
            _PI_THINKING_UNQUOTED_CRED_TAIL_RE,
            _PI_THINKING_CRED_KEY_WAIT_TAIL_RE,
            _PI_THINKING_PEM_PARTIAL_TAIL_RE,
        ):
            m = pat.search(buf)
            if m is not None:
                _upd(m.start())

        m_word = _PI_THINKING_TRAILING_WORD_RE.search(buf)
        if m_word is not None:
            w = m_word.group(0)
            w_start = m_word.start()
            if w in _PI_THINKING_CS_PARTIAL_SET or w.lower() in _PI_THINKING_CI_PARTIAL_SET:
                _upd(w_start)
            else:
                # Check compound identifier suffix after last `_`, `-`, or `.` (e.g. `MY_API_KE` -> `ke`)
                for sep in ("_", "-", "."):
                    pos = w.rfind(sep)
                    if pos >= 0 and pos + 1 < len(w):
                        tail = w[pos + 1:]
                        if tail in _PI_THINKING_CS_PARTIAL_SET or tail.lower() in _PI_THINKING_CI_PARTIAL_SET:
                            _upd(w_start)
                            break

        return best

    def _enter_swallow(self, mode: str, quote_char: str = "", tail_buf: str = "") -> None:
        self._swallow_mode = mode
        if mode == "quote":
            self._swallow_quote = quote_char
            bs = 0
            for ch in reversed(tail_buf):
                if ch == "\\":
                    bs += 1
                else:
                    break
            self._swallow_escape = (bs % 2) == 1
        else:
            self._swallow_quote = ""
            self._swallow_escape = False

    def feed(self, chunk: Any) -> str:
        if chunk is None:
            return ""
        s = str(chunk)
        if not s:
            return ""
        self._buf += s
        out_parts: List[str] = []

        while self._buf:
            if self._in_pem:
                m_end = stream_redaction._PEM_END_RE.search(self._buf)
                if m_end is not None:
                    self._buf = self._buf[m_end.end():]
                    self._in_pem = False
                    continue
                if len(self._buf) > 128:
                    self._buf = self._buf[-128:]
                break

            if self._swallow_mode is not None:
                mode = self._swallow_mode
                if mode == "line":
                    nl = self._buf.find("\n")
                    if nl == -1:
                        self._buf = ""
                        break
                    keep = nl - 1 if (nl > 0 and self._buf[nl - 1] == "\r") else nl
                    self._buf = self._buf[keep:]
                    self._swallow_mode = None
                    continue
                if mode == "quote":
                    found_close = -1
                    for idx, ch in enumerate(self._buf):
                        if self._swallow_escape:
                            self._swallow_escape = False
                            continue
                        if ch == "\\":
                            self._swallow_escape = True
                            continue
                        if ch == self._swallow_quote:
                            found_close = idx
                            break
                    if found_close == -1:
                        self._buf = ""
                        break
                    self._buf = self._buf[found_close + 1:]
                    self._swallow_mode = None
                    self._swallow_quote = ""
                    self._swallow_escape = False
                    continue
                m_tb = stream_redaction._TOKEN_BOUNDARY_RE.search(self._buf)
                if m_tb is None:
                    self._buf = ""
                    break
                self._buf = self._buf[m_tb.start():]
                self._swallow_mode = None
                continue

            m_begin = stream_redaction._PEM_BEGIN_RE.search(self._buf)
            if m_begin is not None:
                prefix = self._buf[: m_begin.start()]
                if prefix:
                    out_parts.append(_scrub_thinking_text(prefix))
                out_parts.append("[REDACTED]")
                self._buf = self._buf[m_begin.end():]
                self._in_pem = True
                continue

            hold_idx = self._find_hold_index(self._buf)
            if hold_idx is None:
                out_parts.append(_scrub_thinking_text(self._buf))
                self._buf = ""
                break

            if hold_idx > 0:
                out_parts.append(_scrub_thinking_text(self._buf[:hold_idx]))
                self._buf = self._buf[hold_idx:]

            if len(self._buf) < self._max_hold:
                break

            # Buffer hit max_hold while still inside an unclosed secret/header: redact & swallow tail safely
            m_q = stream_redaction._UNCLOSED_QUOTED_CRED_RE.search(self._buf)
            if m_q is not None:
                q_char = '"' if m_q.group("dq") else "'"
                out_parts.append("[REDACTED]")
                self._enter_swallow("quote", q_char, self._buf)
                self._buf = ""
                break
            if _PI_THINKING_HEADER_TAIL_RE.search(self._buf, self._buf.rfind("\n") + 1) is not None:
                out_parts.append("[REDACTED]")
                self._enter_swallow("line", "", self._buf)
                self._buf = ""
                break
            out_parts.append("[REDACTED]")
            self._enter_swallow("token", "", self._buf)
            self._buf = ""
            break

        return "".join(out_parts)

    def flush(self) -> str:
        if self._in_pem:
            self._buf = ""
            self._in_pem = False
            return ""
        if self._swallow_mode is not None:
            self._buf = ""
            self._swallow_mode = None
            self._swallow_quote = ""
            self._swallow_escape = False
            return ""
        if not self._buf:
            return ""
        m_unclosed_q = stream_redaction._UNCLOSED_QUOTED_CRED_RE.search(self._buf)
        if m_unclosed_q is not None:
            u_start = m_unclosed_q.start()
            prefix = _scrub_thinking_text(self._buf[:u_start]) if u_start > 0 else ""
            self._buf = ""
            return prefix + "[REDACTED]"
        rem = _scrub_thinking_text(self._buf)
        self._buf = ""
        return rem


def _safe_finite_float(val: Any) -> Optional[float]:
    """Return a finite float if `val` is a non-bool finite int/float, else None (B4/C1)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    try:
        f = float(val)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(f):
        return None
    return f


def _safe_finite_int(val: Any) -> Optional[int]:
    """Return an int if `val` is a non-bool finite int/float, else None (B4/C1)."""
    f = _safe_finite_float(val)
    if f is None:
        return None
    try:
        return int(f)
    except (TypeError, ValueError, OverflowError):
        return None


def _normalize_usage(raw: Any) -> Dict[str, Any]:
    """Normalize Pi `usage` object while preserving original finite keys and standard snake_case totals."""
    if not isinstance(raw, dict) or not raw:
        return {}
    out: Dict[str, Any] = {}
    for k, v in raw.items():
        if isinstance(v, float) and not math.isfinite(v):
            continue
        if k == "cost" and isinstance(v, dict):
            clean_cost: Dict[str, Any] = {}
            for ck, cv in v.items():
                cf = _safe_finite_float(cv)
                if cf is not None:
                    clean_cost[ck] = cf
            if clean_cost:
                out["cost"] = clean_cost
        else:
            out[k] = v

    for src_k, dst_k in (
        ("totalTokens", "total_tokens"),
        ("input", "input_tokens"),
        ("output", "output_tokens"),
        ("cacheRead", "cache_read_tokens"),
        ("cacheWrite", "cache_write_tokens"),
    ):
        if dst_k not in out:
            iv = _safe_finite_int(raw.get(src_k))
            if iv is not None:
                out[dst_k] = iv
        else:
            iv = _safe_finite_int(out.get(dst_k))
            if iv is None:
                out.pop(dst_k, None)
            else:
                out[dst_k] = iv

    if "total_tokens" not in out:
        in_t = _safe_finite_int(out.get("input_tokens"))
        out_t = _safe_finite_int(out.get("output_tokens"))
        if in_t is not None or out_t is not None:
            out["total_tokens"] = (in_t or 0) + (out_t or 0)
    return out


def _accumulate_usage(acc: Dict[str, Any], delta_raw: Any) -> Dict[str, Any]:
    """Accumulate provider usage dictionaries across assistant turns within a single prompt run."""
    norm = _normalize_usage(delta_raw)
    if not norm:
        return acc
    merged = dict(acc)
    for k in (
        "input",
        "output",
        "cacheRead",
        "cacheWrite",
        "totalTokens",
        "input_tokens",
        "output_tokens",
        "cache_read_tokens",
        "cache_write_tokens",
        "total_tokens",
    ):
        iv = _safe_finite_int(norm.get(k))
        if iv is not None:
            prev = _safe_finite_int(merged.get(k)) or 0
            merged[k] = prev + iv
    if isinstance(norm.get("cost"), dict):
        prev_cost = dict(merged.get("cost") or {}) if isinstance(merged.get("cost"), dict) else {}
        for ck, cv in norm["cost"].items():
            cf = _safe_finite_float(cv)
            if cf is not None:
                prev_v = _safe_finite_float(prev_cost.get(ck)) or 0.0
                prev_cost[ck] = prev_v + cf
        if prev_cost:
            merged["cost"] = prev_cost
    return merged


# ---------------------------------------------------------------- PiSession & PiDriver
class PiSession(agent_driver.AgentSession):
    """Persistent `pi --mode rpc` subprocess session with strict LF binary framing and security isolation."""

    driver_name: str = "pi"
    capabilities: agent_driver.DriverCapabilities = PI_CAPABILITIES

    def __init__(
        self,
        conv: Optional[str],
        mode: Optional[str],
        model: Optional[str],
        effort: Optional[str],
        *,
        project: Optional[str] = None,
        workdir: Optional[str] = None,
        scope_key: Optional[str] = None,
        readonly: bool = False,
        untrusted: bool = False,
        is_worktree: bool = False,
        trust_level: Optional[str] = None,
        team_id: str = "",
        agent_origin: Optional[str] = None,
        max_runtime_mode: Optional[str] = None,
        bus_role: Optional[str] = None,
        bus_enable: Optional[bool] = None,
        sec_ctx: Optional[agent_driver.SessionSecurityContext] = None,
        exec_plan: Optional[Dict[str, Any]] = None,
        origin_msg_id: int = 0,
        bot_chain: Optional[Sequence[str]] = None,
        mention_hop: int = 0,
        bot_handle: Optional[str] = None,
        chat_id: Optional[int] = None,
        thread_id: Optional[int] = None,
        turn_taint_only: bool = False,
        pi_bin: Optional[str] = None,
        allowed_bins: Optional[Sequence[str]] = None,
        extra_args: Optional[Sequence[str]] = None,
        session_dir: Optional[str] = None,
        agent_dir: Optional[str] = None,
        no_session: bool = False,
        host=None,
    ):
        clean_conv = validate_pi_session_id(conv)
        if model is not None and not isinstance(model, str):
            raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid model type: {type(model).__name__}")
        if effort is not None and not isinstance(effort, str):
            raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid effort type: {type(effort).__name__}")
        self.team_id = agent_driver.validate_team_id(team_id)
        self.extra_args: List[str] = [str(a) for a in (extra_args or ())]
        self.session_dir = session_dir
        self.agent_dir = agent_dir
        self.no_session = bool(no_session)
        self._exec_plan: Optional[Dict[str, Any]] = dict(exec_plan) if isinstance(exec_plan, dict) else None

        sec_ctx = self._init_common_state(
            clean_conv or None,
            mode,
            model,
            effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=readonly,
            untrusted=untrusted,
            is_worktree=is_worktree,
            trust_level=trust_level,
            team_id=self.team_id,
            agent_origin=agent_origin,
            max_runtime_mode=max_runtime_mode,
            bus_role=bus_role,
            bus_enable=bus_enable,
            turn_taint_only=turn_taint_only,
            driver_name="pi",
            capabilities=PI_CAPABILITIES,
            exec_signature=(self._exec_plan.get("signature") if self._exec_plan is not None else None),
            sec_ctx=sec_ctx,
            host=host,
        )

        # Build child environment before validating binary/paths so untrusted/readonly/non-admin contexts stay fail-closed.
        env = agent_driver.build_base_session_env(
            sec_ctx,
            scope_key=self.scope_key,
            exec_plan=self._exec_plan,
            apply_agy_auto_update=False,
            origin_msg_id=origin_msg_id,
            bot_chain=bot_chain,
            mention_hop=mention_hop,
            bot_handle=bot_handle,
            chat_id=chat_id,
            thread_id=thread_id,
            host=self._host,
        )
        bin_check_env = _build_pi_bin_check_env(sec_ctx, env, os.environ)
        requested_bin = pi_bin
        if requested_bin is None:
            env_pi_bin = str(env.get("AGY_PI_BIN") or os.environ.get("AGY_PI_BIN") or "").strip()
            requested_bin = env_pi_bin if env_pi_bin else None
        self.pi_bin = validate_pi_binary(requested_bin, allowed_bins=allowed_bins, env=bin_check_env)

        cmd, env = self._build_command_and_env(env)
        self._last_cmd: List[str] = list(cmd)
        self._last_env: Dict[str, str] = dict(env)

        self.event_q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self.stderr_tail: "collections.deque[str]" = collections.deque(maxlen=_STDERR_MAX_LINES)
        self.eof_reached = False

        self._stdin_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._eof_lock = threading.Lock()

        self._closed = False
        self._eof_emitted = False
        self._init_emitted_cid: Optional[str] = None
        self._exit_code: Optional[int] = None
        self._req_seq = 0
        self._step_seq = 0

        # Active turn state (protected by _state_lock)
        self._turn_active = False
        self._turn_kind = ""
        self._pending_req_id = ""
        self._result_emitted_for_turn = False
        self._turn_text_parts: List[str] = []
        self._turn_last_text_end = ""
        self._turn_last_assistant_text = ""
        self._turn_error = ""
        self._last_assistant_stop_reason = ""
        self._turn_completed_usage: Dict[str, Any] = {}
        self._turn_current_usage: Dict[str, Any] = {}
        self._active_text_step_idx: Optional[int] = None
        self._tool_steps: Dict[str, Tuple[int, float]] = {}
        self._compaction_step_idx: Optional[int] = None
        self._compaction_started_at: Optional[float] = None
        self._checkpoint_done_emitted = False
        self._msg_thinking_states: Dict[Any, Dict[str, bool]] = {}
        self._msg_active_thinking_idx: Optional[int] = None
        self._msg_unindexed_thinking_streamed = False
        self._turn_thinking_emitted = False
        self._turn_thinking_blocks = 0
        self._turn_thinking_chars = 0
        self._thinking_redactor = _ThinkingCrossChunkRedactor()
        self._thinking_redactor_state: Optional[Dict[str, bool]] = None

        h = agent_driver._resolve_host(self._host)
        subproc_mod = getattr(h, "subprocess", subprocess) if h is not None else subprocess
        thread_mod = getattr(h, "threading", threading) if h is not None else threading
        read_st = (
            getattr(h, "_read_proc_starttime", agent_driver._read_proc_starttime)
            if h is not None
            else agent_driver._read_proc_starttime
        )

        self.proc: Optional[subprocess.Popen] = subproc_mod.Popen(
            cmd,
            cwd=self.workdir,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=False,
            bufsize=-1,
            env=env,
            start_new_session=True,
            shell=False,
        )
        _pid = getattr(self.proc, "pid", None)
        self._proc_starttime: Optional[str] = read_st(_pid) if _pid is not None else None

        self._stdout_thread = thread_mod.Thread(target=self._drain_stdout, daemon=True)
        self._stderr_thread = thread_mod.Thread(target=self._drain_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

        # Startup state probe so Pi reports its sessionId and we emit normalized `init`.
        try:
            self._write_rpc({"id": "init-state", "type": "get_state"})
        except Exception:
            pass

    def _validate_extra_args(self, restricted: bool) -> None:
        for tok in self.extra_args:
            raw = str(tok)
            if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw):
                raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in extra_args: {tok!r}")
            stripped = raw.strip()
            low = stripped.lower()
            if low == "--" or stripped.startswith("@"):
                raise ValueError(
                    f"FORBIDDEN_CLI_FLAG: positional/file injection arg {tok!r} is forbidden in PiSession extra_args"
                )
            flag, _eq, _val = low.partition("=")
            if (
                low in _PI_EXTRA_ARGS_ALWAYS_FORBIDDEN
                or flag in _PI_EXTRA_ARGS_ALWAYS_FORBIDDEN
                or (
                    not flag.startswith("--")
                    and len(flag) > 2
                    and flag.startswith(_PI_EXTRA_ARGS_SHORT_PREFIXES)
                )
            ):
                raise ValueError(
                    f"FORBIDDEN_CLI_FLAG: extra_args flag {tok!r} is unconditionally forbidden for PiSession"
                )
            if restricted and (low in _PI_READONLY_EXTRA_FORBIDDEN or flag in _PI_READONLY_EXTRA_FORBIDDEN):
                raise ValueError(
                    f"FORBIDDEN_CLI_FLAG: extra_args flag {tok!r} is forbidden in readonly/safe/untrusted PiSession"
                )

    def _build_command_and_env(self, base_env: Dict[str, str]) -> Tuple[List[str], Dict[str, str]]:
        sec = self.security_context
        restricted = _is_restricted_context(sec)
        self._validate_extra_args(restricted)

        env = dict(base_env)

        # Independently validate & sanitize all dir env vars (no blank-string shadowing or unvalidated env leakage, B2/C5)
        raw_env_pi_sdir = env.get("PI_SESSION_DIR")
        s_env_pi_sdir = str(raw_env_pi_sdir).strip() if raw_env_pi_sdir is not None else ""
        if s_env_pi_sdir:
            s_env_pi_sdir = validate_pi_dir_path(s_env_pi_sdir, label="PI_SESSION_DIR")
            env["PI_SESSION_DIR"] = s_env_pi_sdir
        else:
            env.pop("PI_SESSION_DIR", None)

        raw_env_ca_sdir = env.get("PI_CODING_AGENT_SESSION_DIR")
        s_env_ca_sdir = str(raw_env_ca_sdir).strip() if raw_env_ca_sdir is not None else ""
        if s_env_ca_sdir:
            s_env_ca_sdir = validate_pi_dir_path(s_env_ca_sdir, label="PI_CODING_AGENT_SESSION_DIR")
            env["PI_CODING_AGENT_SESSION_DIR"] = s_env_ca_sdir
        else:
            env.pop("PI_CODING_AGENT_SESSION_DIR", None)

        raw_env_ca_adir = env.get("PI_CODING_AGENT_DIR")
        s_env_ca_adir = str(raw_env_ca_adir).strip() if raw_env_ca_adir is not None else ""
        if s_env_ca_adir:
            s_env_ca_adir = validate_pi_dir_path(s_env_ca_adir, label="PI_CODING_AGENT_DIR")
            env["PI_CODING_AGENT_DIR"] = s_env_ca_adir
        else:
            env.pop("PI_CODING_AGENT_DIR", None)

        eff_session_dir = ""
        if self.session_dir is not None and (not isinstance(self.session_dir, str) or self.session_dir.strip()):
            eff_session_dir = validate_pi_dir_path(self.session_dir, label="session_dir")
        elif s_env_pi_sdir:
            eff_session_dir = s_env_pi_sdir
        elif s_env_ca_sdir:
            eff_session_dir = s_env_ca_sdir
        if eff_session_dir:
            env["PI_CODING_AGENT_SESSION_DIR"] = eff_session_dir

        eff_agent_dir = ""
        if self.agent_dir is not None and (not isinstance(self.agent_dir, str) or self.agent_dir.strip()):
            eff_agent_dir = validate_pi_dir_path(self.agent_dir, label="agent_dir")
        elif s_env_ca_adir:
            eff_agent_dir = s_env_ca_adir
        if eff_agent_dir:
            env["PI_CODING_AGENT_DIR"] = eff_agent_dir

        # Independently validate PI_MODEL env var (fail-closed even when self.model is set, preventing unvalidated env leakage)
        raw_env_model = env.get("PI_MODEL")
        env_cli_model = _validate_pi_cli_model(raw_env_model, field_name="PI_MODEL")
        if env_cli_model:
            env["PI_MODEL"] = env_cli_model
        else:
            env.pop("PI_MODEL", None)

        # Validate model (resolve "__follow_dm__" via host when available so CLI matches `_exec_signature`;
        # exact empty / "default" / unresolved "__follow_dm__" -> fall back to validated PI_MODEL env or Pi settings.json)
        if self.model is not None:
            _validate_pi_cli_model(self.model, field_name="model")
        raw_model = (
            self._exec_plan.get("cli_model")
            if (isinstance(self._exec_plan, dict) and "cli_model" in self._exec_plan)
            else self.model
        )
        if raw_model is not None:
            if not isinstance(raw_model, str):
                raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid model type: {type(raw_model).__name__}")
            if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw_model):
                raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in model: {raw_model!r}")
            if raw_model.lower() == "__follow_dm__":
                resolve_dm = agent_driver._host_attr("_resolve_dm_effective_model", None, host=self._host)
                if callable(resolve_dm):
                    raw_model = resolve_dm()
                else:
                    raw_model = None
        cli_model = _validate_pi_cli_model(raw_model, field_name="model")
        if not cli_model:
            cli_model = env_cli_model

        # Validate effort / thinking level
        if self.effort is not None:
            raw_clean_eff = _validate_pi_scalar(self.effort, field_name="effort")
            if raw_clean_eff and raw_clean_eff.lower() not in PI_VALID_THINKING_LEVELS:
                raise ValueError(
                    f"FORBIDDEN_CLI_FLAG: invalid Pi thinking level {self.effort!r} "
                    f"(allowed: {sorted(PI_VALID_THINKING_LEVELS)})"
                )
        raw_effort = (
            self._exec_plan.get("cli_effort")
            if (isinstance(self._exec_plan, dict) and "cli_effort" in self._exec_plan)
            else self.effort
        )
        cli_thinking = ""
        if raw_effort is not None:
            if not isinstance(raw_effort, str):
                raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid effort type: {type(raw_effort).__name__}")
            clean_eff = _validate_pi_scalar(raw_effort, field_name="effort")
            if clean_eff:
                eff_low = clean_eff.lower()
                if eff_low not in PI_VALID_THINKING_LEVELS:
                    raise ValueError(
                        f"FORBIDDEN_CLI_FLAG: invalid Pi thinking level {raw_effort!r} "
                        f"(allowed: {sorted(PI_VALID_THINKING_LEVELS)})"
                    )
                if not _model_has_thinking_suffix(cli_model):
                    cli_thinking = eff_low

        cmd: List[str] = [self.pi_bin, "--mode", "rpc"]
        if restricted:
            cmd += [
                "--tools", "read,grep,find,ls",
                "--no-mcp",
                "--exclude-tools", "mcp__*",
                "--no-extensions",
                "--no-approve",
            ]
        if cli_model:
            cmd += ["--model", cli_model]
        if cli_thinking:
            cmd += ["--thinking", cli_thinking]
        if self.cid:
            cmd += ["--session-id", validate_pi_session_id(self.cid)]
        elif self.no_session:
            cmd.append("--no-session")
        if eff_session_dir:
            cmd += ["--session-dir", eff_session_dir]
        if eff_agent_dir:
            cmd += ["--agent-dir", eff_agent_dir]
        if self.extra_args:
            cmd.extend(self.extra_args)

        # Defense-in-depth: never allow `--api-key` in argv in any mode.
        for tok in cmd[1:]:
            low_tok = str(tok).strip().lower()
            if low_tok == "--api-key" or low_tok.startswith("--api-key="):
                raise ValueError("FORBIDDEN_CLI_FLAG: --api-key is strictly forbidden in PiSession argv")

        if restricted:
            enforced_sec = dataclasses.replace(
                sec,
                readonly=True,
                allow_skip_permissions=False,
                effective_mode="safe",
            )
            if self.extra_args:
                agent_driver.enforce_readonly_cli_args(["pi", *self.extra_args], enforced_sec)
            cmd = agent_driver.enforce_readonly_cli_args(cmd, enforced_sec)
        else:
            cmd = agent_driver.enforce_readonly_cli_args(cmd, sec)

        return cmd, env

    @property
    def exit_code(self) -> Optional[int]:
        if self.proc is not None and self.proc.poll() is not None:
            self._exit_code = self.proc.returncode
        return self._exit_code

    def is_alive(self) -> bool:
        return (
            not self._closed
            and self.proc is not None
            and self.proc.poll() is None
            and not self.eof_reached
        )

    def _next_req_id(self, prefix: str = "req") -> str:
        with self._state_lock:
            self._req_seq += 1
            return f"{prefix}-{self._req_seq}"

    def _next_step_index(self) -> int:
        self._step_seq += 1
        return self._step_seq

    def _ensure_text_step_index(self) -> int:
        if self._active_text_step_idx is None:
            self._active_text_step_idx = self._next_step_index()
        return self._active_text_step_idx

    def _write_rpc(self, payload: Dict[str, Any]) -> None:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._stdin_lock:
            p = self.proc
            if p is None or p.stdin is None or getattr(p.stdin, "closed", False):
                raise RuntimeError("PiSession stdin is closed")
            p.stdin.write(raw)
            p.stdin.flush()

    def _emit_init_if_needed(self, sid: str) -> None:
        clean_sid = str(sid or "").strip()
        if not clean_sid:
            return
        with self._state_lock:
            self.cid = clean_sid
            if self._init_emitted_cid == clean_sid:
                return
            self._init_emitted_cid = clean_sid
        self.event_q.put({"event": "init", "conversation_id": clean_sid})

    def _signal_eof(self) -> None:
        self.eof_reached = True
        with self._eof_lock:
            if not self._eof_emitted:
                self._eof_emitted = True
                self.event_q.put({"event": "__eof__"})

    def _emit_turn_result_locked(
        self,
        *,
        status: str,
        response: str = "",
        error: str = "",
        usage: Optional[Dict[str, Any]] = None,
        finished_reason: str = "",
    ) -> bool:
        """Emit terminal `result` at most once per active turn (caller MUST hold `_state_lock`)."""
        if self._result_emitted_for_turn:
            return False
        self._result_emitted_for_turn = True
        self._turn_active = False
        self._pending_req_id = ""
        res_obj: Dict[str, Any] = {
            "status": status,
            "conversation_id": self.cid or "",
            "response": _scrub_thinking_text(response) if response else "",
            "error": _scrub_thinking_text(error) if error else "",
            "usage": dict(usage) if isinstance(usage, dict) else {},
            "finished_reason": finished_reason,
        }
        self.event_q.put({"event": "result", "result": res_obj})
        return True

    def _has_open_turn_locked(self) -> bool:
        """Return True iff a turn is currently active and has not yet emitted its terminal result."""
        return bool(self._turn_active and not self._result_emitted_for_turn)

    def _effective_turn_usage_locked(self) -> Dict[str, Any]:
        if self._turn_completed_usage:
            return dict(self._turn_completed_usage)
        return dict(self._turn_current_usage)

    def _reset_msg_thinking_state_locked(self) -> None:
        self._msg_thinking_states = {}
        self._msg_active_thinking_idx = None
        self._msg_unindexed_thinking_streamed = False
        self._thinking_redactor.reset()
        self._thinking_redactor_state = None

    def _reset_turn_thinking_state_locked(self, *, emit_reset: bool = False) -> None:
        had_thinking = bool(
            self._turn_thinking_emitted
            or self._msg_thinking_states
            or self._thinking_redactor.has_buffered()
        )
        self._reset_msg_thinking_state_locked()
        self._turn_thinking_emitted = False
        self._turn_thinking_blocks = 0
        self._turn_thinking_chars = 0
        if emit_reset and had_thinking:
            step_idx = self._ensure_text_step_index()
            self.event_q.put(
                {
                    "event": "step_update",
                    "step_update": {
                        "step_type": "agent_response",
                        "state": "ACTIVE",
                        "step_index": step_idx,
                        "text_delta": "",
                        "thinking_delta": "",
                        "thinking_reset": True,
                    },
                }
            )

    def _get_or_create_thinking_state_locked(
        self, idx_key: Any, *, force_new: bool = False
    ) -> Optional[Dict[str, bool]]:
        if not force_new and idx_key in self._msg_thinking_states:
            return self._msg_thinking_states[idx_key]
        if idx_key not in self._msg_thinking_states and len(self._msg_thinking_states) >= _PI_MAX_THINKING_TRACKED_INDICES:
            return None
        if self._turn_thinking_blocks >= _PI_MAX_THINKING_BLOCKS_PER_TURN:
            return None
        self._turn_thinking_blocks += 1
        st: Dict[str, bool] = {
            "streamed": False,
            "ended": False,
            "boundary_pending": bool(self._turn_thinking_emitted),
        }
        self._msg_thinking_states[idx_key] = st
        return st

    def _emit_scrubbed_thinking_locked(self, scrubbed: str, state: Dict[str, bool]) -> Optional[Dict[str, Any]]:
        if not scrubbed:
            return None
        if self._turn_thinking_chars >= _PI_MAX_THINKING_CHARS_PER_TURN:
            state["streamed"] = True
            state["boundary_pending"] = False
            return None
        remaining = _PI_MAX_THINKING_CHARS_PER_TURN - self._turn_thinking_chars
        if len(scrubbed) > remaining:
            scrubbed = scrubbed[:remaining]
        if not scrubbed:
            return None
        step_idx = self._ensure_text_step_index()
        su: Dict[str, Any] = {
            "step_type": "agent_response",
            "state": "ACTIVE",
            "step_index": step_idx,
            "text_delta": "",
            "thinking_delta": scrubbed,
        }
        if state.get("boundary_pending"):
            su["thinking_boundary"] = True
            state["boundary_pending"] = False
        state["streamed"] = True
        self._turn_thinking_emitted = True
        self._turn_thinking_chars += len(scrubbed)
        return {"event": "step_update", "step_update": su}

    def _flush_thinking_redactor_locked(self) -> None:
        flushed = self._thinking_redactor.flush()
        st = self._thinking_redactor_state
        self._thinking_redactor_state = None
        if flushed and st is not None:
            ev = self._emit_scrubbed_thinking_locked(flushed, st)
            if ev is not None:
                self.event_q.put(ev)

    def _emit_thinking_locked(
        self,
        raw_text: str,
        state: Dict[str, bool],
        *,
        streaming: bool = True,
    ) -> Optional[Dict[str, Any]]:
        if self._turn_thinking_chars >= _PI_MAX_THINKING_CHARS_PER_TURN:
            state["streamed"] = True
            state["boundary_pending"] = False
            if streaming:
                self._thinking_redactor.reset()
                self._thinking_redactor_state = None
            return None
        if not streaming:
            self._flush_thinking_redactor_locked()
            scrubbed = _scrub_thinking_text(raw_text)
            return self._emit_scrubbed_thinking_locked(scrubbed, state)
        if self._thinking_redactor_state is not None and self._thinking_redactor_state is not state:
            self._flush_thinking_redactor_locked()
        self._thinking_redactor_state = state
        state["streamed"] = True
        scrubbed = self._thinking_redactor.feed(raw_text)
        if not scrubbed:
            return None
        return self._emit_scrubbed_thinking_locked(scrubbed, state)

    def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
        if not self.is_alive():
            raise RuntimeError("PiSession is not alive")
        text = str(prompt or "")
        stripped = text.strip()
        is_compact = bool(raw_slash and _COMPACT_CMD_RE.match(stripped))
        compact_instructions = stripped[len("/compact"):].strip() if is_compact else ""

        req_id = self._next_req_id("compact" if is_compact else "prompt")
        with self._state_lock:
            self._turn_active = True
            self._turn_kind = "compact" if is_compact else "prompt"
            self._pending_req_id = req_id
            self._result_emitted_for_turn = False
            self._turn_text_parts = []
            self._turn_last_text_end = ""
            self._turn_last_assistant_text = ""
            self._turn_error = ""
            self._last_assistant_stop_reason = ""
            self._turn_completed_usage = {}
            self._turn_current_usage = {}
            self._active_text_step_idx = None
            self._tool_steps = {}
            self._compaction_step_idx = None
            self._compaction_started_at = time.monotonic() if is_compact else None
            self._checkpoint_done_emitted = False
            self._reset_turn_thinking_state_locked(emit_reset=False)

        if is_compact:
            payload: Dict[str, Any] = {"id": req_id, "type": "compact"}
            if compact_instructions:
                payload["customInstructions"] = compact_instructions
        else:
            payload = {"id": req_id, "type": "prompt", "message": text}

        try:
            self._write_rpc(payload)
        except Exception:
            with self._state_lock:
                self._turn_active = False
                self._pending_req_id = ""
            raise
        self.last_used = time.time()

    def _handle_rpc_record(self, record: Dict[str, Any]) -> None:
        rec_type = str(record.get("type") or "").strip()
        if not rec_type:
            return

        # 1. Optional JSON-mode session header
        if rec_type == "session":
            sid = str(record.get("id") or record.get("sessionId") or "").strip()
            if sid:
                self._emit_init_if_needed(sid)
            return

        # 2. Headless extension UI subprotocol (C3)
        if rec_type == "extension_ui_request":
            method = str(record.get("method") or "")
            ui_id = record.get("id")
            if method in _PI_UI_DIALOG_METHODS and ui_id is not None:
                try:
                    self._write_rpc(
                        {
                            "type": "extension_ui_response",
                            "id": ui_id,
                            "cancelled": True,
                        }
                    )
                except Exception:
                    pass
            # Fire-and-forget methods (`notify`, `setStatus`, `setWidget`, `setTitle`, `set_editor_text`) -> zero writes.
            return

        # 3. Command responses correlated by `id` (C2, C3)
        if rec_type == "response":
            resp_id = record.get("id")
            cmd = str(record.get("command") or "")
            ok = record.get("success") is True
            data = record.get("data")
            err_msg = str(record.get("error") or "")

            if cmd == "get_state" or resp_id == "init-state":
                if ok and isinstance(data, dict):
                    sid = str(data.get("sessionId") or data.get("id") or "").strip()
                    if sid:
                        self._emit_init_if_needed(sid)
                return

            if cmd == "compact":
                with self._state_lock:
                    if self._turn_active and self._turn_kind == "compact" and (
                        not self._pending_req_id or resp_id in (None, self._pending_req_id)
                    ):
                        if not self._checkpoint_done_emitted:
                            self._checkpoint_done_emitted = True
                            step_idx = (
                                self._compaction_step_idx
                                if self._compaction_step_idx is not None
                                else self._next_step_index()
                            )
                            dur_s = (
                                round(max(0.0, time.monotonic() - self._compaction_started_at), 4)
                                if self._compaction_started_at is not None
                                else None
                            )
                            ck_su: Dict[str, Any] = {
                                "step_type": "checkpoint",
                                "state": "DONE",
                                "step_index": step_idx,
                            }
                            if dur_s is not None:
                                ck_su["duration_seconds"] = dur_s
                            self.event_q.put({"event": "step_update", "step_update": ck_su})

                        usage = (
                            _normalize_usage(data.get("usage"))
                            if isinstance(data, dict) and isinstance(data.get("usage"), dict)
                            else {}
                        )
                        if ok:
                            summary = str(data.get("summary") or "") if isinstance(data, dict) else ""
                            self._emit_turn_result_locked(
                                status="SUCCESS",
                                response=summary,
                                error="",
                                usage=usage,
                                finished_reason="compact",
                            )
                        else:
                            self._emit_turn_result_locked(
                                status="ERROR",
                                response="",
                                error=err_msg or "compact failed",
                                usage=usage,
                                finished_reason="compact_error",
                            )
                return

            if cmd == "prompt":
                with self._state_lock:
                    if not self._turn_active or self._turn_kind != "prompt":
                        return
                    if self._pending_req_id and resp_id is not None and resp_id != self._pending_req_id:
                        return
                    if not ok:
                        self._emit_turn_result_locked(
                            status="ERROR",
                            response="",
                            error=err_msg or "prompt rejected",
                            usage=self._effective_turn_usage_locked(),
                            finished_reason="prompt_error",
                        )
                        return
                    disposition = ""
                    handled_text = ""
                    if isinstance(data, dict):
                        disposition = str(data.get("disposition") or "").strip().lower()
                        handled_text = str(data.get("message") or data.get("text") or "")
                    if disposition == "handled":
                        self._emit_turn_result_locked(
                            status="SUCCESS",
                            response=handled_text or self._turn_last_assistant_text,
                            error="",
                            usage=self._effective_turn_usage_locked(),
                            finished_reason="handled",
                        )
                return

            if cmd == "parse" and not ok:
                with self._state_lock:
                    if self._turn_active and not self._result_emitted_for_turn:
                        self._emit_turn_result_locked(
                            status="ERROR",
                            response="",
                            error=err_msg or "RPC parse error",
                            usage=self._effective_turn_usage_locked(),
                            finished_reason="parse_error",
                        )
                return
            return

        # 4. Compaction lifecycle events (only while a prompt or /compact turn is actively open, B5/C2)
        if rec_type == "compaction_start":
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                step_idx = self._next_step_index()
                self._compaction_step_idx = step_idx
                self._compaction_started_at = time.monotonic()
                self._checkpoint_done_emitted = False
                self.event_q.put(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "checkpoint",
                            "state": "ACTIVE",
                            "step_index": step_idx,
                        },
                    }
                )
            return

        if rec_type == "compaction_end":
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                step_idx = (
                    self._compaction_step_idx
                    if self._compaction_step_idx is not None
                    else self._next_step_index()
                )
                dur_s = (
                    round(max(0.0, time.monotonic() - self._compaction_started_at), 4)
                    if self._compaction_started_at is not None
                    else None
                )
                self._checkpoint_done_emitted = True
                su: Dict[str, Any] = {
                    "step_type": "checkpoint",
                    "state": "DONE",
                    "step_index": step_idx,
                }
                if dur_s is not None:
                    su["duration_seconds"] = dur_s
                self.event_q.put({"event": "step_update", "step_update": su})
            return

        # 5. Message streaming events (C1, C2, B5)
        if rec_type == "message_start":
            msg = record.get("message")
            if isinstance(msg, dict) and msg.get("role") == "assistant":
                with self._state_lock:
                    if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                        return
                    self._flush_thinking_redactor_locked()
                    self._active_text_step_idx = self._next_step_index()
                    self._reset_msg_thinking_state_locked()
            return

        if rec_type == "message_update":
            raw_usage = record.get("usage")
            ame = record.get("assistantMessageEvent")
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                if isinstance(raw_usage, dict) and raw_usage:
                    self._turn_current_usage = _normalize_usage(raw_usage)
                ev_out: Optional[Dict[str, Any]] = None
                if isinstance(ame, dict):
                    ame_type = str(ame.get("type") or "")
                    if ame_type == "text_delta":
                        delta = ame.get("delta")
                        if isinstance(delta, str) and delta != "":
                            self._flush_thinking_redactor_locked()
                            step_idx = self._ensure_text_step_index()
                            self._turn_text_parts.append(delta)
                            ev_out = {
                                "event": "step_update",
                                "step_update": {
                                    "step_type": "agent_response",
                                    "state": "ACTIVE",
                                    "step_index": step_idx,
                                    "text_delta": delta,
                                },
                            }
                    elif ame_type == "thinking_start":
                        self._flush_thinking_redactor_locked()
                        norm_idx = _normalize_thinking_index(ame.get("contentIndex"))
                        self._msg_active_thinking_idx = norm_idx
                        self._get_or_create_thinking_state_locked(norm_idx, force_new=True)
                    elif ame_type == "thinking_delta":
                        delta = ame.get("delta")
                        if isinstance(delta, str) and delta != "":
                            norm_idx = _normalize_thinking_index(ame.get("contentIndex"))
                            if norm_idx is None:
                                norm_idx = self._msg_active_thinking_idx
                            if norm_idx is None:
                                self._msg_unindexed_thinking_streamed = True
                            else:
                                self._msg_active_thinking_idx = norm_idx
                            if (
                                self._thinking_redactor_state is not None
                                and self._msg_thinking_states.get(norm_idx) is not self._thinking_redactor_state
                            ):
                                self._flush_thinking_redactor_locked()
                            st = self._get_or_create_thinking_state_locked(norm_idx)
                            if st is not None:
                                ev_out = self._emit_thinking_locked(delta, st, streaming=True)
                    elif ame_type == "thinking_end":
                        self._flush_thinking_redactor_locked()
                        norm_idx = _normalize_thinking_index(ame.get("contentIndex"))
                        if norm_idx is None:
                            norm_idx = self._msg_active_thinking_idx
                        st = self._msg_thinking_states.get(norm_idx)
                        if st is None:
                            st = self._get_or_create_thinking_state_locked(norm_idx)
                        if st is not None:
                            st["ended"] = True
                            if not st.get("streamed"):
                                raw_end = ame.get("content")
                                if not isinstance(raw_end, str) or not raw_end.strip():
                                    raw_end = ame.get("thinking")
                                if isinstance(raw_end, str) and raw_end.strip():
                                    if norm_idx is None:
                                        self._msg_unindexed_thinking_streamed = True
                                    ev_out = self._emit_thinking_locked(raw_end, st, streaming=False)
                        if self._msg_active_thinking_idx == norm_idx:
                            self._msg_active_thinking_idx = None
                    elif ame_type == "text_end":
                        self._flush_thinking_redactor_locked()
                        content = ame.get("content")
                        if isinstance(content, str) and content:
                            self._turn_last_text_end = content
                    elif ame_type == "error":
                        err_val = ame.get("error") or ame.get("reason")
                        if isinstance(err_val, dict):
                            err_str = str(err_val.get("errorMessage") or err_val.get("message") or err_val)
                        else:
                            err_str = str(err_val or "stream error")
                        self._turn_error = err_str
                if ev_out is not None:
                    self.event_q.put(ev_out)
            return

        if rec_type == "message_end":
            msg = record.get("message")
            if isinstance(msg, dict) and msg.get("role") == "assistant":
                extracted = _extract_assistant_text(msg.get("content"))
                extracted_thinkings = _extract_assistant_thinkings(msg.get("content"))
                stop_reason = str(msg.get("stopReason") or "").strip().lower()
                err_msg = str(msg.get("errorMessage") or "").strip()
                msg_usage = msg.get("usage")
                with self._state_lock:
                    if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                        return
                    if isinstance(msg_usage, dict) and msg_usage:
                        self._turn_completed_usage = _accumulate_usage(self._turn_completed_usage, msg_usage)
                    self._last_assistant_stop_reason = stop_reason
                    if stop_reason in ("error", "aborted") or err_msg:
                        self._turn_error = err_msg or stop_reason
                    else:
                        self._turn_error = ""
                        self._flush_thinking_redactor_locked()
                        for blk_idx, raw_th in extracted_thinkings:
                            if not raw_th.strip():
                                continue
                            if self._msg_unindexed_thinking_streamed:
                                break
                            existing_st = self._msg_thinking_states.get(blk_idx)
                            if existing_st is not None and existing_st.get("streamed"):
                                continue
                            st = self._get_or_create_thinking_state_locked(blk_idx)
                            if st is None:
                                break
                            ev_th = self._emit_thinking_locked(raw_th, st, streaming=False)
                            if ev_th is not None:
                                self.event_q.put(ev_th)
                    if extracted:
                        self._turn_last_assistant_text = extracted
                    self._active_text_step_idx = None
                    self._reset_msg_thinking_state_locked()
            return

        # 6. Tool execution lifecycle events (C2, B4, B5)
        if rec_type == "tool_execution_start":
            call_id = str(record.get("toolCallId") or "")
            tool_name = str(record.get("toolName") or "tool")
            args = record.get("args")
            tool_info = args if isinstance(args, dict) else ({"args": args} if args is not None else {})
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                self._flush_thinking_redactor_locked()
                self._reset_msg_thinking_state_locked()
                step_idx = self._next_step_index()
                if call_id:
                    self._tool_steps[call_id] = (step_idx, time.monotonic())
                self.event_q.put(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "ACTIVE",
                            "step_index": step_idx,
                            "tool_name": tool_name,
                            "tool_info": tool_info,
                        },
                    }
                )
            return

        if rec_type == "tool_execution_end":
            call_id = str(record.get("toolCallId") or "")
            tool_name = str(record.get("toolName") or "tool")
            dur_ms = _safe_finite_float(record.get("durationMs"))
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                tracked = self._tool_steps.pop(call_id, None) if call_id else None
                if tracked is not None:
                    step_idx, started_mono = tracked
                else:
                    step_idx = self._next_step_index()
                    started_mono = None
                duration_seconds: Optional[float] = None
                if dur_ms is not None and dur_ms >= 0.0:
                    duration_seconds = dur_ms / 1000.0
                elif started_mono is not None:
                    duration_seconds = round(max(0.0, time.monotonic() - started_mono), 4)
                tool_info: Dict[str, Any] = {
                    "result": record.get("result"),
                    "is_error": bool(record.get("isError", False)),
                }
                su = {
                    "step_type": "tool",
                    "state": "DONE",
                    "step_index": step_idx,
                    "tool_name": tool_name,
                    "tool_info": tool_info,
                }
                if duration_seconds is not None:
                    su["duration_seconds"] = duration_seconds
                self.event_q.put({"event": "step_update", "step_update": su})
            return

        # 7. Retry & Run Settlement events (C2, B5)
        if rec_type == "auto_retry_start":
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                self._turn_error = ""
                self._last_assistant_stop_reason = ""
                self._turn_text_parts = []
                self._turn_last_text_end = ""
                self._turn_last_assistant_text = ""
                self._reset_turn_thinking_state_locked(emit_reset=True)
                self._active_text_step_idx = None
            return

        if rec_type == "auto_retry_end":
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                if record.get("success") is False:
                    final_err = str(record.get("finalError") or "auto retry failed")
                    self._turn_error = final_err
                elif record.get("success") is True:
                    self._turn_error = ""
                    self._last_assistant_stop_reason = ""
            return

        if rec_type == "agent_end":
            messages = record.get("messages")
            will_retry = bool(record.get("willRetry", False))
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                if isinstance(messages, list):
                    had_completed = bool(self._turn_completed_usage)
                    for msg in messages:
                        if not isinstance(msg, dict) or msg.get("role") != "assistant":
                            continue
                        if not had_completed and isinstance(msg.get("usage"), dict) and msg.get("usage"):
                            self._turn_completed_usage = _accumulate_usage(
                                self._turn_completed_usage, msg["usage"]
                            )
                    for msg in reversed(messages):
                        if not isinstance(msg, dict) or msg.get("role") != "assistant":
                            continue
                        extracted = _extract_assistant_text(msg.get("content"))
                        if extracted:
                            self._turn_last_assistant_text = extracted
                        stop_reason = str(msg.get("stopReason") or "").strip().lower()
                        err_msg = str(msg.get("errorMessage") or "").strip()
                        if stop_reason:
                            self._last_assistant_stop_reason = stop_reason
                        if stop_reason in ("error", "aborted") or err_msg:
                            self._turn_error = err_msg or stop_reason
                        elif stop_reason and stop_reason not in ("error", "aborted"):
                            self._turn_error = ""
                        break
                if will_retry:
                    # Automatic retry pending: never emit terminal result; clear transient state for next attempt.
                    self._turn_error = ""
                    self._last_assistant_stop_reason = ""
                    self._turn_text_parts = []
                    self._turn_last_text_end = ""
                    self._turn_last_assistant_text = ""
                    self._reset_turn_thinking_state_locked(emit_reset=True)
                    self._active_text_step_idx = None
                else:
                    self._flush_thinking_redactor_locked()
            return

        if rec_type == "agent_settled":
            aborted = bool(record.get("aborted", False))
            with self._state_lock:
                if not self._has_open_turn_locked() or self._turn_kind != "prompt":
                    return
                self._flush_thinking_redactor_locked()
                response_text = (
                    self._turn_last_assistant_text
                    or self._turn_last_text_end
                    or "".join(self._turn_text_parts)
                )
                usage = self._effective_turn_usage_locked()
                if aborted:
                    status = "ERROR"
                    err_out = self._turn_error or "aborted"
                    reason = "aborted"
                elif self._last_assistant_stop_reason in ("error", "aborted"):
                    status = "ERROR"
                    err_out = self._turn_error or self._last_assistant_stop_reason
                    reason = self._last_assistant_stop_reason
                elif self._turn_error:
                    status = "ERROR"
                    err_out = self._turn_error
                    reason = "error"
                else:
                    status = "SUCCESS"
                    err_out = ""
                    reason = "agent_settled"
                self._emit_turn_result_locked(
                    status=status,
                    response=response_text,
                    error=err_out,
                    usage=usage,
                    finished_reason=reason,
                )
            return

    def _drain_stdout(self) -> None:
        p = self.proc
        stream = p.stdout if p is not None else None
        try:
            if stream is not None:
                while True:
                    # Binary BufferedReader.readline() splits STRICTLY on b"\n" (LF) only —
                    # never on U+2028, U+2029, or embedded b"\r".
                    raw_line = stream.readline()
                    if not raw_line:
                        break
                    if raw_line.endswith(b"\n"):
                        raw_line = raw_line[:-1]
                    if raw_line.endswith(b"\r"):
                        raw_line = raw_line[:-1]
                    if not raw_line:
                        continue
                    line_str = raw_line.decode("utf-8", errors="replace")
                    if not line_str.strip(" \t"):
                        continue
                    try:
                        parsed = json.loads(line_str, strict=False)
                    except Exception:
                        continue
                    if not isinstance(parsed, dict):
                        continue
                    try:
                        self._handle_rpc_record(parsed)
                    except Exception:
                        continue
        except Exception:
            pass
        finally:
            if stream is not None:
                try:
                    if not getattr(stream, "closed", False):
                        stream.close()
                except Exception:
                    pass
            if p is not None:
                try:
                    if p.poll() is None:
                        p.wait(timeout=0.5)
                except Exception:
                    pass
                self._exit_code = p.returncode
            with self._state_lock:
                if self._turn_active and not self._result_emitted_for_turn:
                    rc = self._exit_code
                    stderr_snippet = self.get_stderr_text()[:400]
                    if stderr_snippet:
                        err_msg = f"pi exited unexpectedly (code={rc}): {stderr_snippet}"
                    else:
                        err_msg = f"pi exited unexpectedly (code={rc})"
                    self._emit_turn_result_locked(
                        status="ERROR",
                        response="",
                        error=err_msg,
                        usage=self._effective_turn_usage_locked(),
                        finished_reason="eof",
                    )
            self._signal_eof()

    def _drain_stderr(self) -> None:
        p = self.proc
        stream = p.stderr if p is not None else None
        try:
            if stream is not None:
                while True:
                    chunk = stream.readline(_STDERR_MAX_LINE_BYTES)
                    if not chunk:
                        break
                    self.stderr_tail.append(chunk.decode("utf-8", errors="replace"))
        except Exception:
            pass
        finally:
            if stream is not None:
                try:
                    if not getattr(stream, "closed", False):
                        stream.close()
                except Exception:
                    pass

    def next_event(self, timeout: float = 0.25) -> Optional[Dict[str, Any]]:
        if self._pushback:
            return self._pushback.popleft()
        try:
            return self.event_q.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_stderr_text(self) -> str:
        return "".join(self.stderr_tail)[-_STDERR_TEXT_MAX_CHARS:]

    def close(self, force: bool = False, term_timeout: Optional[float] = None) -> None:
        p = self.proc
        h = agent_driver._resolve_host(self._host)
        kill_tree = (
            getattr(h, "_kill_process_tree", agent_driver._kill_process_tree)
            if h is not None
            else agent_driver._kill_process_tree
        )
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            pre_descendants: List[Tuple[int, Optional[str]]] = []
            try:
                if p is not None:
                    _pid = getattr(p, "pid", None)
                    if _pid is not None and p.poll() is None:
                        try:
                            for dpid in agent_driver._collect_descendant_pids(_pid):
                                dst = agent_driver._read_proc_starttime(dpid)
                                if dst is not None:
                                    pre_descendants.append((dpid, dst))
                        except Exception:
                            pass

                    with self._state_lock:
                        turn_was_active = self._turn_active
                    if not force and turn_was_active and p.poll() is None:
                        try:
                            self._write_rpc({"id": self._next_req_id("abort"), "type": "abort"})
                        except Exception:
                            pass

                    with self._stdin_lock:
                        try:
                            if p.stdin is not None and not getattr(p.stdin, "closed", False):
                                p.stdin.close()
                        except Exception:
                            pass

                    exited_cleanly = False
                    if not force:
                        graceful_wait = 1.0 if term_timeout is None else min(1.0, max(0.05, float(term_timeout)))
                        try:
                            p.wait(timeout=graceful_wait)
                            exited_cleanly = True
                        except Exception:
                            exited_cleanly = False

                    t_out = (1.5 if force else 2.0) if term_timeout is None else float(term_timeout)
                    if p.poll() is None and (force or not exited_cleanly):
                        if _pid is not None:
                            kill_tree(
                                _pid,
                                term_timeout=t_out,
                                proc=p,
                                expected_root_starttime=self._proc_starttime or "__unavailable__",
                            )
                        else:
                            try:
                                p.terminate()
                            except Exception:
                                pass
                        try:
                            if p.poll() is None:
                                p.wait(timeout=1.0)
                        except Exception:
                            pass
                    # Reap any detached setsid descendant captured before root exit if still alive.
                    for dpid, dst in pre_descendants:
                        try:
                            cur_state, cur_st = agent_driver._read_proc_stat_info(dpid)
                            if cur_st is not None and cur_state not in ("Z", "X") and str(cur_st) == str(dst):
                                kill_tree(
                                    dpid,
                                    term_timeout=min(0.5, max(0.1, t_out)),
                                    expected_root_starttime=dst,
                                )
                        except Exception:
                            pass
                    self._exit_code = p.returncode
            finally:
                for th in (self._stdout_thread, self._stderr_thread):
                    if th is not None and th.is_alive() and th is not threading.current_thread():
                        try:
                            th.join(timeout=0.5)
                        except Exception:
                            pass
                if p is not None:
                    with self._stdin_lock:
                        if p.stdin is not None:
                            try:
                                if not getattr(p.stdin, "closed", False):
                                    p.stdin.close()
                            except Exception:
                                pass
                    if p.stdout is not None and (self._stdout_thread is None or not self._stdout_thread.is_alive()):
                        try:
                            if not getattr(p.stdout, "closed", False):
                                p.stdout.close()
                        except Exception:
                            pass
                    if p.stderr is not None and (self._stderr_thread is None or not self._stderr_thread.is_alive()):
                        try:
                            if not getattr(p.stderr, "closed", False):
                                p.stderr.close()
                        except Exception:
                            pass
                with self._state_lock:
                    if self._turn_active and not self._result_emitted_for_turn:
                        self._emit_turn_result_locked(
                            status="ERROR",
                            response="",
                            error="closed",
                            usage=self._effective_turn_usage_locked(),
                            finished_reason="closed",
                        )
                self._signal_eof()


class PiDriver(agent_driver.AgentDriver):
    """Pluggable native AgentDriver for Pi Coding Agent (`pi --mode rpc`)."""

    name: str = "pi"
    capabilities: agent_driver.DriverCapabilities = PI_CAPABILITIES

    def spawn_session(
        self,
        conv,
        mode,
        model,
        effort,
        *,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
        trust_level=None,
        team_id: str = "",
        agent_origin=None,
        max_runtime_mode: Optional[str] = None,
        bus_role: Optional[str] = None,
        bus_enable: Optional[bool] = None,
        sec_ctx: Optional[agent_driver.SessionSecurityContext] = None,
        exec_plan: Optional[Dict[str, Any]] = None,
        origin_msg_id: int = 0,
        bot_chain: Optional[Sequence[str]] = None,
        mention_hop: int = 0,
        bot_handle: Optional[str] = None,
        chat_id: Optional[int] = None,
        thread_id: Optional[int] = None,
        turn_taint_only=False,
        pi_bin: Optional[str] = None,
        allowed_bins: Optional[Sequence[str]] = None,
        extra_args: Optional[Sequence[str]] = None,
        session_dir: Optional[str] = None,
        agent_dir: Optional[str] = None,
        no_session: bool = False,
        host=None,
    ) -> PiSession:
        return PiSession(
            conv,
            mode,
            model,
            effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=readonly,
            untrusted=untrusted,
            is_worktree=is_worktree,
            trust_level=trust_level,
            team_id=team_id,
            agent_origin=agent_origin,
            max_runtime_mode=max_runtime_mode,
            bus_role=bus_role,
            bus_enable=bus_enable,
            sec_ctx=sec_ctx,
            exec_plan=exec_plan,
            origin_msg_id=origin_msg_id,
            bot_chain=bot_chain,
            mention_hop=mention_hop,
            bot_handle=bot_handle,
            chat_id=chat_id,
            thread_id=thread_id,
            turn_taint_only=turn_taint_only,
            pi_bin=pi_bin,
            allowed_bins=allowed_bins,
            extra_args=extra_args,
            session_dir=session_dir,
            agent_dir=agent_dir,
            no_session=no_session,
            host=host,
        )


def register_pi_driver(registry: Optional[agent_driver.DriverRegistry] = None) -> List[str]:
    """Register `"pi"` and alias `"pi_local"` on `registry`."""
    reg = registry if registry is not None else agent_driver.default_registry
    drv = PiDriver()
    registered: List[str] = []
    for name in ("pi", "pi_local"):
        reg.register_driver(name, drv, overwrite=True)
        registered.append(name)
    return registered

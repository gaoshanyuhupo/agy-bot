#!/usr/bin/env python3
"""Native Pluggable Codex CLI Driver (`codex app-server --stdio`) for `agy-cli-bot`.

Flat standalone module (no top-level `import bridge`) registered into
`bridge/agent_driver.py`'s `DriverRegistry` under `"codex"` and alias `"codex_local"`.

Protocol & Security Invariants (CX1–CX6):
- CX1 (JSON-RPC 2.0 Framing & Lifecycle): Spawns `codex app-server --stdio` with
  `shell=False`, `start_new_session=True`, and binary pipes (`text=False`). Reads stdout
  strictly delimited by `b"\\n"` (stripping at most one trailing `b"\\r"`), decoding UTF-8
  with `errors="replace"` so raw `U+2028`/`U+2029` and embedded `\\r` inside JSON strings
  never break framing, and malformed non-JSON lines are ignored safely. Performs
  `initialize` -> `initialized` -> `thread/start` or `thread/resume` -> `init` event ->
  `turn/start`, maps streaming notifications (`item/agentMessage/delta`, `item/started`,
  `item/completed`, `thread/tokenUsage/updated`, `turn/completed`, `turn/failed`), and
  attempts `turn/interrupt` prior to process-tree reaping on `cancel()`.
- CX2 (ServerRequest Fail-Closed): Immediately responds with exact protocol refusal
  schemas to every reverse server request (`item/commandExecution/requestApproval`,
  `item/fileChange/requestApproval`, `item/permissions/requestApproval`,
  `execCommandApproval`, `applyPatchApproval`, `mcpServer/elicitation/request`,
  `item/tool/requestUserInput`) and JSON-RPC `-32601` for unknown methods, preventing
  deadlocks while recording structured denial traces.
- CX3 (Sandbox Downgrade Matrix & Dangerous Flag Blocking): Launches strictly with
  `[codex_bin, "app-server", "--stdio"]` (zero conflict with `enforce_readonly_cli_args`).
  Blocks dangerous/listener/config-override flags in ALL modes synchronously before
  `Popen`. Enforces `sandbox="read-only"` + `approvalPolicy="never"` on BOTH
  `thread/start` and `thread/resume` for any restricted context (`readonly`, `mode="safe"`,
  `untrusted`, `max_runtime_mode="safe"`, `trust_level` in `remote_untrusted`/`readonly_guest`,
  or `not allow_skip_permissions`), and never allows `danger-full-access`.
- CX4 (Binary Whitelist, `CODEX_HOME`/`profile` & Anti-Symlink): Whitelists portable
  Codex binary paths (supporting whitelisted npm symlinks while rejecting arbitrary
  symlinks, traversal, and untrusted `AGY_CODEX_ALLOWED_BINS`), validates `CODEX_HOME`
  component-wise via `lstat`, validates optional `profile` against `PROFILE_NAME_RE`, and
  rejects flag/control/whitespace injection in `conv`/`model`/`effort`.
- CX5 (OpenBao `secret_ref` Ephemeral Injection & Full-Chain Redaction): Resolves
  OpenBao `secret_ref` ephemerally in memory only, enforces `env_key` regex + high-risk
  system env denylist, injects strictly into subprocess `child_env` (never `os.environ` or
  disk), redacts `_last_env` to `"[REDACTED]"`, and scrubs resolved secrets from all
  exceptions, `stderr_tail`, and `result.error`.
- CX6 (Process-Tree Reaping & Idempotent Convergence): Captures descendants (including
  `os.setsid()` grandchildren) and reaps via `agent_driver._kill_process_tree`, bounds
  stderr reads (`1024` bytes/line, `deque(maxlen=80)`), and guarantees at most 1 `result`
  per turn and exactly 1 idempotent `__eof__` across crash/EOF/timeout/concurrent cancel.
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
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

if __package__:
    from . import agent_driver  # type: ignore
    from . import federation_registry  # type: ignore
else:
    import agent_driver  # type: ignore
    import federation_registry  # type: ignore


CODEX_CAPABILITIES = agent_driver.DriverCapabilities(
    engine_name="codex",
    supports_compact=False,
    supports_resume=True,
    supports_stream_json=True,
    supports_permission_modes=True,
    supports_native_tools=True,
    supports_transcript_liveness=False,
)

DEFAULT_CODEX_ALLOWED_BINS: Tuple[str, ...] = (
    os.path.join(os.path.expanduser("~"), ".local", "bin", "codex"),
    "/usr/local/bin/codex",
    "/usr/bin/codex",
)

CODEX_THREAD_ID_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$")
CODEX_ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")
CODEX_VALID_EFFORTS: FrozenSet[str] = frozenset(
    {"none", "minimal", "low", "medium", "high", "xhigh", "max"}
)
CODEX_ALLOWED_SANDBOX_MODES: FrozenSet[str] = frozenset({"read-only", "workspace-write"})

_CODEX_MODEL_MAX_CHARS = 512

_CODEX_BIN_FORBIDDEN_CHARS: FrozenSet[str] = frozenset(
    {
        "\x00", "\r", "\n", "\t", " ", ";", "|", "&", "$", "`", "'", '"',
        "(", ")", "<", ">", "*", "?", "[", "]", "\\", "!",
    }
)

_CODEX_EXTRA_ARGS_ALWAYS_FORBIDDEN: FrozenSet[str] = frozenset(
    {
        "--dangerously-bypass-approvals-and-sandbox",
        "--dangerously-bypass-hook-trust",
        "--dangerously-skip-permissions",
        "--allow-dangerously-skip-permissions",
        "--dangerously-allow-all",
        "--approve-for-me",
        "--auto-approve",
        "--accept-edits",
        "--approve",
        "--full-auto",
        "--yolo",
        "-y",
        "-a",
        "--ask-for-approval",
        "--approval-mode",
        "--approval-policy",
        "-s",
        "--sandbox",
        "--sandbox-mode",
        "-c",
        "--config",
        "--listen",
        "--remote",
        "--add-dir",
        "--ws-auth",
        "--ws-token-file",
        "--ws-token-sha256",
        "--ws-shared-secret-file",
        "--ws-issuer",
        "--ws-audience",
        "--ws-max-clock-skew-seconds",
        "--code-mode-host",
        "--startup-oauth",
        "--startup-sign-out",
        "--forced-login-method",
        "--log-dir",
        "--cloud-skills-snapshot",
        "--startup-client-info",
        "--print-startup-config",
        "--analytics-default-enabled",
        "--api-key",
        "--profile",
        "-p",
        "--model",
        "-m",
        "--cd",
        "-C",
        "--",
    }
)

_CODEX_EXTRA_ARGS_RESTRICTED_FORBIDDEN: FrozenSet[str] = frozenset(
    {
        "--enable",
        "--disable",
    }
)

_CODEX_EXTRA_ARGS_FORBIDDEN_SUBCOMMANDS: FrozenSet[str] = frozenset(
    {
        "daemon",
        "proxy",
        "exec",
        "resume",
        "fork",
        "login",
        "logout",
        "mcp",
        "mcp-server",
        "sandbox",
        "cloud",
        "debug",
    }
)

_CODEX_EXTRA_ARGS_SHORT_PREFIXES: Tuple[str, ...] = (
    "-a",
    "-s",
    "-c",
    "-y",
    "-p",
    "-m",
    "-C",
)

_FORBIDDEN_ENV_KEYS_EXACT: FrozenSet[str] = frozenset(
    {
        "PATH",
        "HOME",
        "USER",
        "LOGNAME",
        "SHELL",
        "TERM",
        "TMPDIR",
        "PWD",
        "OLDPWD",
        "IFS",
        "ENV",
        "BASH_ENV",
        "ZDOTDIR",
        "CODEX_HOME",
        "NODE_OPTIONS",
        "NODE_PATH",
        "NODE_EXTRA_CA_CERTS",
        "UV_THREADPOOL_SIZE",
        "OPENSSL_CONF",
        "SSL_CERT_FILE",
        "SSL_CERT_DIR",
        "CURL_CA_BUNDLE",
        "REQUESTS_CA_BUNDLE",
        "EDITOR",
        "VISUAL",
        "PAGER",
        "DISPLAY",
        "XAUTHORITY",
        "DBUS_SESSION_BUS_ADDRESS",
        "SSH_AUTH_SOCK",
        "SSH_ASKPASS",
        "LANG",
        "LC_ALL",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
    }
)

_FORBIDDEN_ENV_KEY_PREFIXES: Tuple[str, ...] = (
    "LD_",
    "DYLD_",
    "PYTHON",
    "NODE_",
    "BASH_",
    "AGY_",
    "BROWSER_HUB_",
    "VAULT_",
    "BAO_",
    "PI_",
    "CODEX_",
    "CLAUDE_MEM_",
    "GIT_",
    "SSH_",
    "XDG_",
)

_SERVER_REQUEST_REFUSALS: Dict[str, Dict[str, Any]] = {
    "item/commandExecution/requestApproval": {"decision": "decline"},
    "item/fileChange/requestApproval": {"decision": "decline"},
    "execCommandApproval": {"decision": "abort"},
    "applyPatchApproval": {"decision": "abort"},
    "item/permissions/requestApproval": {"permissions": {}},
    "mcpServer/elicitation/request": {"action": "decline"},
    "item/tool/requestUserInput": {"answers": {}},
    "item/tool/call": {"contentItems": [], "success": False},
}

_STDERR_MAX_LINE_BYTES = 1024
_STDERR_MAX_LINES = 80
_STDERR_TEXT_MAX_CHARS = 1200

_DEFAULT_RPC_HANDSHAKE_TIMEOUT_SEC = 15.0
_CANCEL_INTERRUPT_GRACE_SEC = 0.25


# ---------------------------------------------------------------- Validation Helpers (CX3, CX4, CX5)
def _default_codex_allowed_bins() -> Tuple[str, ...]:
    return (
        os.path.join(os.path.expanduser("~"), ".local", "bin", "codex"),
        "/usr/local/bin/codex",
        "/usr/bin/codex",
    )


def _is_restricted_context(sec: agent_driver.SessionSecurityContext) -> bool:
    return bool(
        sec.readonly
        or sec.untrusted
        or sec.effective_mode == "safe"
        or (not sec.allow_skip_permissions)
        or sec.trust_level in ("remote_untrusted", "readonly_guest")
    )


def _host_env_is_restricted(host_env: Mapping[str, str]) -> bool:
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


def _env_allows_codex_bin_override(env: Optional[Mapping[str, str]] = None) -> bool:
    """Permit `AGY_CODEX_ALLOWED_BINS` ONLY in clean `local_admin` environments (CX4)."""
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


def _build_codex_bin_check_env(
    sec_ctx: agent_driver.SessionSecurityContext,
    child_env: Mapping[str, str],
    host_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Build controlled env mapping for `validate_codex_binary()` (CX4)."""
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

    extra_bins = str(
        child_env.get("AGY_CODEX_ALLOWED_BINS") or h_env.get("AGY_CODEX_ALLOWED_BINS") or ""
    ).strip()
    if extra_bins:
        out["AGY_CODEX_ALLOWED_BINS"] = extra_bins
    return out


def validate_codex_binary(
    binary_path: Optional[str],
    *,
    allowed_bins: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Validate `binary_path` against portable Codex whitelist with npm-symlink support (CX4)."""
    defaults = _default_codex_allowed_bins()
    if binary_path is None:
        raw = defaults[0]
    else:
        raw = str(binary_path).strip()
    if not raw:
        raise ValueError("FORBIDDEN_BINARY: codex binary path cannot be empty")
    if any((ord(ch) < 32 or ord(ch) == 127 or ch in _CODEX_BIN_FORBIDDEN_CHARS) for ch in raw):
        raise ValueError(f"FORBIDDEN_BINARY: unsafe characters in codex binary path: {raw!r}")
    if not os.path.isabs(raw):
        raise ValueError(f"FORBIDDEN_BINARY: codex binary path must be absolute: {raw!r}")
    if ".." in raw.split("/"):
        raise ValueError(f"FORBIDDEN_BINARY: path traversal rejected in codex binary path: {raw!r}")

    e = os.environ if env is None else env
    whitelist_raw: List[str] = list(defaults)
    if _env_allows_codex_bin_override(e):
        env_extra = str(e.get("AGY_CODEX_ALLOWED_BINS") or "").strip()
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
        if any((ord(ch) < 32 or ord(ch) == 127 or ch in _CODEX_BIN_FORBIDDEN_CHARS) for ch in p):
            continue
        norm_p = os.path.normpath(p)
        allowed_abs_set.add(norm_p)
        allowed_resolved.add(os.path.realpath(norm_p))

    cand_abs = os.path.normpath(raw)
    cand_is_link = os.path.islink(cand_abs)
    if cand_is_link and cand_abs not in allowed_abs_set:
        raise ValueError(
            f"FORBIDDEN_BINARY: symlink executable {raw!r} is not explicitly in the Codex binary whitelist"
        )

    cand_real = os.path.realpath(cand_abs)
    if cand_abs != cand_real and cand_abs not in allowed_abs_set:
        raise ValueError(
            f"FORBIDDEN_BINARY: symlink-traversed executable {raw!r} is not explicitly in the Codex binary whitelist"
        )
    if cand_real not in allowed_resolved:
        raise ValueError(f"FORBIDDEN_BINARY: executable {raw!r} is not in the Codex binary whitelist")
    if not os.path.isfile(cand_real) or os.path.islink(cand_real) or not os.access(cand_real, os.X_OK):
        raise ValueError(
            f"FORBIDDEN_BINARY: resolved executable {cand_real!r} must be an executable regular file"
        )
    return cand_real


def validate_codex_home(raw_path: Optional[str], *, label: str = "CODEX_HOME") -> str:
    """Validate `CODEX_HOME` against traversal and symlinks via component-wise `lstat` (CX4)."""
    if raw_path is None or raw_path == "":
        return ""
    if not isinstance(raw_path, str):
        raise ValueError(f"FORBIDDEN_PATH: invalid {label} type: {type(raw_path).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw_path):
        raise ValueError(f"FORBIDDEN_PATH: control character rejected in {label}: {raw_path!r}")
    val = raw_path.strip()
    if not val:
        return ""
    if val.startswith("-"):
        raise ValueError(f"FORBIDDEN_PATH: {label} cannot start with '-': {raw_path!r}")
    if "\\" in val:
        raise ValueError(f"FORBIDDEN_PATH: backslash rejected in {label}: {raw_path!r}")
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
            break
        except OSError as exc:
            raise ValueError(f"FORBIDDEN_PATH: cannot inspect {label} component {cur!r}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"FORBIDDEN_PATH: symlink rejected in {label}: {cur!r}")
        if not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"FORBIDDEN_PATH: non-directory component rejected in {label}: {cur!r}")
    return norm


def validate_codex_profile(profile: Optional[str]) -> str:
    """Validate optional Codex profile label against `PROFILE_NAME_RE` (CX4)."""
    if profile is None or profile == "":
        return ""
    return federation_registry.validate_profile_name(profile, allow_empty=True)


def validate_codex_thread_id(conv: Optional[str]) -> str:
    """Strictly validate Codex thread ID (`conv`) against traversal/flags/control chars (CX4)."""
    if conv is None or conv == "":
        return ""
    if not isinstance(conv, str):
        raise ValueError(f"FORBIDDEN_THREAD_ID: invalid thread_id type: {type(conv).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in conv):
        raise ValueError(f"FORBIDDEN_THREAD_ID: control character rejected in thread_id: {conv!r}")
    if any(ch.isspace() for ch in conv):
        raise ValueError(f"FORBIDDEN_THREAD_ID: whitespace rejected in thread_id: {conv!r}")
    if conv.startswith("-") or ".." in conv or "/" in conv or "\\" in conv:
        raise ValueError(f"FORBIDDEN_THREAD_ID: unsafe thread_id rejected: {conv!r}")
    if not CODEX_THREAD_ID_RE.fullmatch(conv):
        raise ValueError(
            f"FORBIDDEN_THREAD_ID: invalid Codex thread_id {conv!r} "
            "(expected ^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$)"
        )
    return conv


def validate_codex_model(value: Any, *, field_name: str = "model") -> str:
    """Strictly validate Codex model identifier against flag/control/whitespace/path injection (CX4)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid {field_name} type: {type(value).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in {field_name}: {value!r}")
    if value == "":
        return ""
    if any(ch.isspace() for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: whitespace rejected in {field_name}: {value!r}")
    if value.lower() in ("default", "__follow_dm__"):
        return ""
    if len(value) > _CODEX_MODEL_MAX_CHARS:
        raise ValueError(f"FORBIDDEN_CLI_FLAG: {field_name} exceeds maximum length")
    if value.startswith("-"):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: {field_name} cannot start with '-': {value!r}")
    if "\\" in value or ".." in value or value.startswith("/") or value.endswith("/"):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: forbidden path sequence in {field_name}: {value!r}")
    for seg in value.split("/"):
        if not seg or seg in (".", "..") or seg.startswith("-"):
            raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid segment in {field_name}: {value!r}")
    return value


def validate_codex_effort(value: Any, *, field_name: str = "effort") -> str:
    """Strictly validate Codex reasoning effort against flag/control/whitespace injection (CX4)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: invalid {field_name} type: {type(value).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in {field_name}: {value!r}")
    if value == "":
        return ""
    if any(ch.isspace() for ch in value):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: whitespace rejected in {field_name}: {value!r}")
    if value.startswith("-"):
        raise ValueError(f"FORBIDDEN_CLI_FLAG: {field_name} cannot start with '-': {value!r}")
    low = value.lower()
    if low == "default":
        return ""
    if low not in CODEX_VALID_EFFORTS:
        raise ValueError(
            f"FORBIDDEN_CLI_FLAG: invalid Codex effort {value!r} "
            f"(allowed: {sorted(CODEX_VALID_EFFORTS)})"
        )
    return "xhigh" if low == "max" else low


def validate_codex_env_key(env_key: Any, *, allow_empty: bool = True) -> str:
    """Validate target environment variable name for ephemeral OpenBao secret injection (CX5)."""
    if env_key is None or env_key == "":
        if allow_empty:
            return ""
        raise ValueError("FORBIDDEN_ENV_KEY: env_key cannot be empty")
    if not isinstance(env_key, str):
        raise ValueError(f"FORBIDDEN_ENV_KEY: invalid env_key type: {type(env_key).__name__}")
    if any((ord(ch) < 32 or ord(ch) == 127) for ch in env_key) or any(ch.isspace() for ch in env_key):
        raise ValueError(f"FORBIDDEN_ENV_KEY: unsafe whitespace/control chars in env_key: {env_key!r}")
    if not CODEX_ENV_KEY_RE.fullmatch(env_key):
        raise ValueError(
            f"FORBIDDEN_ENV_KEY: invalid env_key {env_key!r} (expected ^[A-Z][A-Z0-9_]{{1,63}}$)"
        )
    if (
        env_key in _FORBIDDEN_ENV_KEYS_EXACT
        or any(env_key.startswith(pref) for pref in _FORBIDDEN_ENV_KEY_PREFIXES)
        or "PROXY" in env_key
    ):
        raise ValueError(f"FORBIDDEN_ENV_KEY: protected/high-risk env_key rejected: {env_key!r}")
    return env_key


def validate_codex_sandbox(sandbox: Any, *, allow_empty: bool = True) -> str:
    """Validate optional sandbox mode strictly against `read-only` / `workspace-write` (CX3)."""
    if sandbox is None or sandbox == "":
        if allow_empty:
            return ""
        raise ValueError("FORBIDDEN_SANDBOX_MODE: sandbox cannot be empty")
    if not isinstance(sandbox, str):
        raise ValueError(f"FORBIDDEN_SANDBOX_MODE: invalid sandbox type: {type(sandbox).__name__}")
    low = sandbox.strip().lower()
    if not low and allow_empty:
        return ""
    if low not in CODEX_ALLOWED_SANDBOX_MODES:
        raise ValueError(
            f"FORBIDDEN_SANDBOX_MODE: sandbox {sandbox!r} is forbidden "
            f"(allowed: {sorted(CODEX_ALLOWED_SANDBOX_MODES)})"
        )
    return low


def validate_codex_extra_args(
    extra_args: Optional[Sequence[Any]],
    *,
    restricted: bool = False,
) -> List[str]:
    """Synchronously block dangerous/listener/config-override CLI flags across ALL modes (CX3)."""
    out: List[str] = []
    forbidden_flags = (
        _CODEX_EXTRA_ARGS_ALWAYS_FORBIDDEN | _CODEX_EXTRA_ARGS_RESTRICTED_FORBIDDEN
        if restricted
        else _CODEX_EXTRA_ARGS_ALWAYS_FORBIDDEN
    )
    for tok in extra_args or ():
        raw = str(tok)
        if any((ord(ch) < 32 or ord(ch) == 127) for ch in raw):
            raise ValueError(f"FORBIDDEN_CLI_FLAG: control character rejected in extra_args: {tok!r}")
        stripped = raw.strip()
        if not stripped:
            raise ValueError(f"FORBIDDEN_CLI_FLAG: empty argument rejected in extra_args: {tok!r}")
        low = stripped.lower()
        if stripped.startswith("@") or low in _CODEX_EXTRA_ARGS_FORBIDDEN_SUBCOMMANDS:
            raise ValueError(
                f"FORBIDDEN_CLI_FLAG: subcommand/file arg {tok!r} is forbidden in CodexSession extra_args"
            )
        if not stripped.startswith("-"):
            raise ValueError(
                f"FORBIDDEN_CLI_FLAG: positional argument {tok!r} is forbidden in CodexSession extra_args"
            )
        flag, _eq, _val = low.partition("=")
        orig_flag = stripped.partition("=")[0]
        if (
            low in forbidden_flags
            or flag in forbidden_flags
            or orig_flag in forbidden_flags
            or (
                not flag.startswith("--")
                and len(flag) > 2
                and (
                    flag.startswith(_CODEX_EXTRA_ARGS_SHORT_PREFIXES)
                    or orig_flag.startswith(_CODEX_EXTRA_ARGS_SHORT_PREFIXES)
                )
            )
        ):
            raise ValueError(
                f"FORBIDDEN_CLI_FLAG: dangerous or forbidden flag {tok!r} rejected for CodexSession"
            )
        out.append(stripped)
    return out


def resolve_codex_secret_ref(
    secret_ref: str,
    *,
    secret_resolver: Optional[Callable[[str], str]] = None,
) -> str:
    """Resolve an OpenBao `secret_ref` ephemerally in memory (zero disk writes, zero logging, CX5)."""
    clean_ref = federation_registry.validate_secret_ref(secret_ref)
    if not clean_ref:
        return ""
    if secret_resolver is not None:
        val = str(secret_resolver(clean_ref) or "").strip()
        if not val:
            raise RuntimeError(f"Empty secret returned for secret_ref {clean_ref!r}")
        return val

    path_part, _, field_part = clean_ref.partition("#")
    cmd = ["bao", "get", path_part]
    if field_part:
        cmd += ["--field", field_part]
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=5.0,
        shell=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"OpenBao secret resolution failed for ref {clean_ref!r} (exit={proc.returncode})")
    val = (proc.stdout or "").strip()
    if not val:
        raise RuntimeError(f"OpenBao returned empty secret for ref {clean_ref!r}")
    return val


# ---------------------------------------------------------------- Numeric & Usage Helpers
def _safe_finite_float(val: Any) -> Optional[float]:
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
    f = _safe_finite_float(val)
    if f is None:
        return None
    try:
        return int(f)
    except (TypeError, ValueError, OverflowError):
        return None


def _normalize_codex_token_usage(raw: Any) -> Dict[str, Any]:
    """Normalize Codex `thread/tokenUsage/updated` payload into standard usage keys."""
    if not isinstance(raw, dict) or not raw:
        return {}
    breakdown = raw.get("total") if isinstance(raw.get("total"), dict) else (
        raw.get("last") if isinstance(raw.get("last"), dict) else raw
    )
    if not isinstance(breakdown, dict):
        return {}
    out: Dict[str, Any] = {}
    for src_k, dst_k in (
        ("inputTokens", "input_tokens"),
        ("outputTokens", "output_tokens"),
        ("cachedInputTokens", "cache_read_tokens"),
        ("cacheWriteInputTokens", "cache_write_tokens"),
        ("reasoningOutputTokens", "reasoning_tokens"),
        ("totalTokens", "total_tokens"),
        ("input_tokens", "input_tokens"),
        ("output_tokens", "output_tokens"),
        ("total_tokens", "total_tokens"),
    ):
        iv = _safe_finite_int(breakdown.get(src_k))
        if iv is not None:
            out[dst_k] = iv
            if src_k != dst_k:
                out[src_k] = iv
    ctx_win = _safe_finite_int(raw.get("modelContextWindow"))
    if ctx_win is not None and ctx_win > 0:
        out["context_window"] = ctx_win
    if "total_tokens" not in out:
        in_t = _safe_finite_int(out.get("input_tokens"))
        out_t = _safe_finite_int(out.get("output_tokens"))
        if in_t is not None or out_t is not None:
            out["total_tokens"] = (in_t or 0) + (out_t or 0)
    return out


def _extract_error_message(err_obj: Any) -> str:
    if isinstance(err_obj, str):
        return err_obj.strip()
    if isinstance(err_obj, dict):
        msg = str(err_obj.get("message") or "").strip()
        extra = str(err_obj.get("additionalDetails") or "").strip()
        if msg and extra:
            return f"{msg} ({extra})"
        if msg:
            return msg
        code = err_obj.get("code")
        if code is not None:
            return f"JSON-RPC error {code}"
    return str(err_obj or "").strip()


def _extract_agent_message_text(item: Mapping[str, Any]) -> str:
    raw_text = item.get("text")
    if isinstance(raw_text, str):
        return raw_text
    content = item.get("content")
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: List[str] = []
        for blk in content:
            if isinstance(blk, dict) and isinstance(blk.get("text"), str):
                parts.append(blk["text"])
        return "".join(parts)
    return ""


def _summarize_codex_tool_item(item: Mapping[str, Any], *, scrub: Callable[[str], str]) -> Tuple[str, Dict[str, Any]]:
    itype = str(item.get("type") or "tool")
    if itype == "commandExecution":
        cmd_val = item.get("command")
        info: Dict[str, Any] = {"type": itype}
        if isinstance(cmd_val, str) and cmd_val:
            info["command"] = scrub(cmd_val)
        elif isinstance(cmd_val, list):
            info["command"] = scrub(" ".join(str(x) for x in cmd_val))
        if isinstance(item.get("cwd"), str) and item.get("cwd"):
            info["cwd"] = scrub(item["cwd"])
        if item.get("status"):
            info["status"] = str(item["status"])
        if item.get("exitCode") is not None:
            info["exit_code"] = item.get("exitCode")
        if isinstance(item.get("aggregatedOutput"), str) and item.get("aggregatedOutput"):
            info["output"] = scrub(item["aggregatedOutput"])[:1000]
        return "commandExecution", info
    if itype == "fileChange":
        info = {"type": itype}
        changes = item.get("changes")
        if isinstance(changes, list):
            info["paths"] = [
                scrub(str(c.get("path") or ""))
                for c in changes
                if isinstance(c, dict) and c.get("path")
            ][:20]
        if item.get("status"):
            info["status"] = str(item["status"])
        return "fileChange", info
    if itype in ("mcpToolCall", "dynamicToolCall"):
        server = str(item.get("server") or "").strip()
        tool = str(item.get("tool") or item.get("name") or itype).strip()
        tname = f"{server}.{tool}" if server else tool
        info = {"type": itype}
        if item.get("status"):
            info["status"] = str(item["status"])
        if item.get("error") is not None:
            info["error"] = scrub(_extract_error_message(item.get("error")))
        return tname, info
    if itype == "webSearch":
        info = {"type": itype}
        if isinstance(item.get("query"), str):
            info["query"] = scrub(item["query"])
        return "webSearch", info
    info = {"type": itype}
    if item.get("status"):
        info["status"] = str(item["status"])
    return itype, info


# ---------------------------------------------------------------- CodexSession & CodexDriver
class CodexSession(agent_driver.AgentSession):
    """Persistent `codex app-server --stdio` JSON-RPC 2.0 session with strict security boundaries."""

    driver_name: str = "codex"
    capabilities: agent_driver.DriverCapabilities = CODEX_CAPABILITIES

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
        codex_bin: Optional[str] = None,
        allowed_bins: Optional[Sequence[str]] = None,
        extra_args: Optional[Sequence[str]] = None,
        codex_home: Optional[str] = None,
        profile: Optional[str] = None,
        sandbox: Optional[str] = None,
        secret_ref: str = "",
        env_key: str = "",
        secret_resolver: Optional[Callable[[str], str]] = None,
        timeout_sec: Optional[float] = None,
        rpc_timeout_sec: float = _DEFAULT_RPC_HANDSHAKE_TIMEOUT_SEC,
        host=None,
    ):
        clean_conv = validate_codex_thread_id(conv)
        self.profile = validate_codex_profile(profile)
        self.team_id = agent_driver.validate_team_id(team_id)
        self.extra_args = validate_codex_extra_args(extra_args, restricted=bool(readonly or untrusted))
        self._exec_plan: Optional[Dict[str, Any]] = dict(exec_plan) if isinstance(exec_plan, dict) else None

        # Validate model/effort upfront (CX4)
        self._validated_model = validate_codex_model(model, field_name="model")
        self._validated_effort = validate_codex_effort(effort, field_name="effort")
        if isinstance(self._exec_plan, dict):
            if "cli_model" in self._exec_plan and self._exec_plan["cli_model"] is not None:
                self._validated_model = validate_codex_model(
                    self._exec_plan.get("cli_model"), field_name="cli_model"
                )
            if "cli_effort" in self._exec_plan and self._exec_plan["cli_effort"] is not None:
                self._validated_effort = validate_codex_effort(
                    self._exec_plan.get("cli_effort"), field_name="cli_effort"
                )

        # Validate sandbox before Popen (unconditionally blocks danger-full-access, CX3)
        requested_sandbox = validate_codex_sandbox(sandbox, allow_empty=True)

        # Validate secret_ref & env_key before Popen (CX5)
        self.secret_ref = federation_registry.validate_secret_ref(secret_ref)
        raw_env_key = str(env_key or "").strip() if isinstance(env_key, str) else env_key
        if self.secret_ref and (raw_env_key is None or raw_env_key == ""):
            self.env_key = validate_codex_env_key("OPENAI_API_KEY", allow_empty=False)
        else:
            self.env_key = validate_codex_env_key(raw_env_key, allow_empty=True)

        self.timeout_sec: Optional[float] = (
            float(timeout_sec) if timeout_sec is not None and float(timeout_sec) > 0 else None
        )
        self.rpc_timeout_sec: float = max(0.5, float(rpc_timeout_sec or _DEFAULT_RPC_HANDSHAKE_TIMEOUT_SEC))
        self._runtime_secrets: List[str] = []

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
            driver_name="codex",
            capabilities=CODEX_CAPABILITIES,
            exec_signature=(self._exec_plan.get("signature") if self._exec_plan is not None else None),
            sec_ctx=sec_ctx,
            host=host,
        )

        # Sandbox & approval matrix (CX3)
        self._restricted = _is_restricted_context(sec_ctx)
        self.extra_args = validate_codex_extra_args(extra_args, restricted=self._restricted)
        if self._restricted:
            self.effective_sandbox = "read-only"
        else:
            self.effective_sandbox = requested_sandbox or "workspace-write"
        self.effective_approval_policy = "never"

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

        # Validate CODEX_HOME (both explicit argument and inherited env var, CX4)
        raw_env_codex_home = env.get("CODEX_HOME")
        if raw_env_codex_home is not None and str(raw_env_codex_home).strip():
            clean_env_ch = validate_codex_home(raw_env_codex_home, label="CODEX_HOME")
            env["CODEX_HOME"] = clean_env_ch
        else:
            env.pop("CODEX_HOME", None)

        if codex_home is not None and (not isinstance(codex_home, str) or codex_home != ""):
            clean_arg_ch = validate_codex_home(codex_home, label="codex_home")
            if clean_arg_ch:
                env["CODEX_HOME"] = clean_arg_ch
        self.codex_home: str = env.get("CODEX_HOME", "")

        # Validate binary path against portable whitelist (CX4)
        bin_check_env = _build_codex_bin_check_env(sec_ctx, env, os.environ)
        requested_bin = codex_bin
        if requested_bin is None:
            env_codex_bin = str(env.get("AGY_CODEX_BIN") or os.environ.get("AGY_CODEX_BIN") or "").strip()
            requested_bin = env_codex_bin if env_codex_bin else None
        self.codex_bin = validate_codex_binary(requested_bin, allowed_bins=allowed_bins, env=bin_check_env)

        # Build argv strictly as `[codex_bin, "app-server", "--stdio"]` (+ validated safe extra_args)
        cmd: List[str] = [self.codex_bin, "app-server", "--stdio"]
        if self.extra_args:
            cmd.extend(self.extra_args)

        if self._restricted:
            enforced_sec = dataclasses.replace(
                sec_ctx,
                readonly=True,
                allow_skip_permissions=False,
                effective_mode="safe",
            )
            cmd = agent_driver.enforce_readonly_cli_args(cmd, enforced_sec)
        else:
            cmd = agent_driver.enforce_readonly_cli_args(cmd, sec_ctx)

        # Ephemeral OpenBao secret injection strictly into subprocess `child_env` (CX5)
        child_env = dict(env)
        snapshot_env = dict(env)
        if self.secret_ref:
            target_key = self.env_key or "OPENAI_API_KEY"
            resolved = resolve_codex_secret_ref(self.secret_ref, secret_resolver=secret_resolver)
            self._runtime_secrets.append(resolved)
            child_env[target_key] = resolved
            snapshot_env[target_key] = "[REDACTED]"

        self._last_cmd: List[str] = list(cmd)
        self._last_env: Dict[str, str] = snapshot_env

        self.event_q: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self.stderr_tail: "collections.deque[str]" = collections.deque(maxlen=_STDERR_MAX_LINES)
        self.denied_requests: List[Dict[str, Any]] = []
        self.eof_reached = False

        self._stdin_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._rpc_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._eof_lock = threading.Lock()

        self._closed = False
        self._cancelled = False
        self._cancel_reason = ""
        self._eof_emitted = False
        self._initialized = False
        self._thread_ready = False
        self._init_emitted_cid: Optional[str] = None
        self._exit_code: Optional[int] = None
        self._req_seq = 0
        self._step_seq = 0

        # Pending RPC calls correlated by request id: id -> (Event, [resp_dict_or_err])
        self._pending_rpcs: Dict[str, Tuple[threading.Event, List[Dict[str, Any]]]] = {}
        self._pending_turn_start_id: Optional[str] = None

        # Active turn state (protected by _state_lock)
        self._turn_active = False
        self._active_turn_id: str = ""
        self._result_emitted_for_turn = False
        self._turn_text_parts: List[str] = []
        self._turn_last_agent_message: str = ""
        self._turn_error: str = ""
        self._turn_usage: Dict[str, Any] = {}
        self._turn_denied_actions: List[Dict[str, Any]] = []
        self._active_text_step_idx: Optional[int] = None
        self._tool_steps: Dict[str, Tuple[int, float, Optional[int]]] = {}
        self._reasoning_streamed_ids: "collections.OrderedDict[str, None]" = collections.OrderedDict()
        self._reasoning_active_id: str = ""
        self._reasoning_last_emitted_id: str = ""
        self._reasoning_unindexed_streamed: bool = False
        self._turn_reasoning_emitted: bool = False
        self._reasoning_boundary_pending: bool = False
        self._timeout_timer: Optional[threading.Timer] = None
        self._observed_descendants: Dict[int, str] = {}
        self._last_desc_scan: float = 0.0

        h = agent_driver._resolve_host(self._host)
        subproc_mod = getattr(h, "subprocess", subprocess) if h is not None else subprocess
        thread_mod = getattr(h, "threading", threading) if h is not None else threading
        read_st = (
            getattr(h, "_read_proc_starttime", agent_driver._read_proc_starttime)
            if h is not None
            else agent_driver._read_proc_starttime
        )

        try:
            self.proc: Optional[subprocess.Popen] = subproc_mod.Popen(
                cmd,
                cwd=self.workdir,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=False,
                bufsize=-1,
                env=child_env,
                start_new_session=True,
                shell=False,
            )
        except Exception as exc:
            scrubbed = self._scrub_text(str(exc))
            raise RuntimeError(f"Failed to launch codex app-server: {scrubbed}") from None

        _pid = getattr(self.proc, "pid", None)
        self._proc_starttime: Optional[str] = read_st(_pid) if _pid is not None else None

        self._stdout_thread = thread_mod.Thread(target=self._drain_stdout, daemon=True)
        self._stderr_thread = thread_mod.Thread(target=self._drain_stderr, daemon=True)
        self._stdout_thread.start()
        self._stderr_thread.start()

    def _scrub_text(self, text: str) -> str:
        return federation_registry.redact_secrets(str(text or ""), extra_secrets=self._runtime_secrets)

    def scrub_text(self, text: str) -> str:
        """Public secret scrubbing helper covering both standard secret patterns and runtime secrets (CX5)."""
        return self._scrub_text(text)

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

    def _write_jsonrpc(self, payload: Dict[str, Any]) -> None:
        raw = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
        with self._stdin_lock:
            p = self.proc
            if p is None or p.stdin is None or getattr(p.stdin, "closed", False):
                raise RuntimeError("CodexSession stdin is closed")
            p.stdin.write(raw)
            p.stdin.flush()

    def _emit_init_if_needed(self, tid: str) -> None:
        clean_tid = str(tid or "").strip()
        if not clean_tid:
            return
        with self._state_lock:
            self.cid = clean_tid
            if self._init_emitted_cid == clean_tid:
                return
            self._init_emitted_cid = clean_tid
        self.event_q.put({"event": "init", "conversation_id": clean_tid})

    def _signal_eof(self) -> None:
        self.eof_reached = True
        self._wake_all_pending_rpcs("codex app-server EOF")
        with self._eof_lock:
            if not self._eof_emitted:
                self._eof_emitted = True
                self.event_q.put({"event": "__eof__"})

    def _disarm_timeout_locked(self) -> None:
        timer = self._timeout_timer
        self._timeout_timer = None
        if timer is not None:
            try:
                timer.cancel()
            except Exception:
                pass

    def _emit_turn_result_locked(
        self,
        *,
        status: str,
        response: str = "",
        error: str = "",
        usage: Optional[Dict[str, Any]] = None,
        finished_reason: str = "",
    ) -> bool:
        """Emit terminal `result` at most once per turn (caller MUST hold `_state_lock`)."""
        if self._result_emitted_for_turn:
            return False
        self._result_emitted_for_turn = True
        self._turn_active = False
        self._pending_turn_start_id = None
        self._disarm_timeout_locked()
        res_obj: Dict[str, Any] = {
            "status": status,
            "conversation_id": self.cid or "",
            "response": self._scrub_text(response) if response else "",
            "error": self._scrub_text(error) if error else "",
            "usage": dict(usage) if isinstance(usage, dict) else {},
            "denied_actions": list(self._turn_denied_actions),
            "finished_reason": finished_reason,
        }
        self.event_q.put({"event": "result", "result": res_obj})
        return True

    def _has_open_turn_locked(self) -> bool:
        return bool(self._turn_active and not self._result_emitted_for_turn)

    def _record_reasoning_streamed_id_locked(self, item_id: str) -> None:
        if not item_id:
            return
        if item_id in self._reasoning_streamed_ids:
            self._reasoning_streamed_ids.move_to_end(item_id)
        else:
            if len(self._reasoning_streamed_ids) >= 64:
                self._reasoning_streamed_ids.popitem(last=False)
            self._reasoning_streamed_ids[item_id] = None
        self._reasoning_last_emitted_id = item_id

    def _wake_all_pending_rpcs(self, reason: str) -> None:
        with self._rpc_lock:
            pending = list(self._pending_rpcs.items())
            self._pending_rpcs.clear()
        for _rid, (ev, box) in pending:
            if not box:
                box.append({"error": {"code": -32000, "message": self._scrub_text(reason)}})
            ev.set()

    def _rpc_call(self, method: str, params: Dict[str, Any], *, timeout: Optional[float] = None) -> Dict[str, Any]:
        req_id = self._next_req_id(method.replace("/", "-"))
        wait_ev = threading.Event()
        box: List[Dict[str, Any]] = []
        with self._rpc_lock:
            self._pending_rpcs[req_id] = (wait_ev, box)

        try:
            self._write_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": method,
                    "params": params,
                }
            )
        except Exception as exc:
            with self._rpc_lock:
                self._pending_rpcs.pop(req_id, None)
            raise RuntimeError(self._scrub_text(f"RPC write failed ({method}): {exc}")) from None

        eff_timeout = self.rpc_timeout_sec if timeout is None else max(0.05, float(timeout))
        if self.timeout_sec is not None:
            eff_timeout = min(eff_timeout, self.timeout_sec)

        deadline = time.monotonic() + eff_timeout
        while not wait_ev.is_set():
            if self._closed or self._cancelled or self.eof_reached:
                break
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            wait_ev.wait(timeout=min(0.05, rem))

        with self._rpc_lock:
            self._pending_rpcs.pop(req_id, None)

        if not box:
            if self._cancelled:
                raise RuntimeError(self._cancel_reason or "cancelled")
            if self.eof_reached or self._closed:
                raise RuntimeError(f"codex app-server closed during {method}")
            raise TimeoutError(f"codex app-server RPC timeout waiting for {method}")

        resp = box[0]
        if "error" in resp and resp["error"] is not None:
            err_msg = self._scrub_text(_extract_error_message(resp["error"]))
            raise RuntimeError(f"{method} failed: {err_msg}")
        res = resp.get("result")
        return res if isinstance(res, dict) else {}

    def _ensure_thread_ready(self) -> str:
        if self._thread_ready and self.cid:
            return self.cid

        if not self._initialized:
            self._rpc_call(
                "initialize",
                {
                    "clientInfo": {
                        "name": "agy-cli-bot",
                        "version": "1.0.0",
                    }
                },
            )
            self._write_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "method": "initialized",
                    "params": {},
                }
            )
            self._initialized = True

        if self.cid:
            resume_params: Dict[str, Any] = {
                "threadId": validate_codex_thread_id(self.cid),
                "cwd": self.workdir,
                "sandbox": self.effective_sandbox,
                "approvalPolicy": self.effective_approval_policy,
            }
            if self._validated_model:
                resume_params["model"] = self._validated_model
            res = self._rpc_call("thread/resume", resume_params)
            thread_obj = res.get("thread") if isinstance(res.get("thread"), dict) else {}
            tid = str(thread_obj.get("id") or res.get("threadId") or self.cid).strip()
        else:
            start_params: Dict[str, Any] = {
                "cwd": self.workdir,
                "sandbox": self.effective_sandbox,
                "approvalPolicy": self.effective_approval_policy,
            }
            if self._validated_model:
                start_params["model"] = self._validated_model
            res = self._rpc_call("thread/start", start_params)
            thread_obj = res.get("thread") if isinstance(res.get("thread"), dict) else {}
            tid = str(thread_obj.get("id") or res.get("threadId") or "").strip()
            if not tid:
                raise RuntimeError("thread/start returned no thread.id")

        self._thread_ready = True
        self._emit_init_if_needed(tid)
        return tid

    def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
        if not self.is_alive():
            raise RuntimeError("CodexSession is not alive")
        text = str(prompt or "")

        with self._state_lock:
            self._turn_active = True
            self._active_turn_id = ""
            self._result_emitted_for_turn = False
            self._turn_text_parts = []
            self._turn_last_agent_message = ""
            self._turn_error = ""
            self._turn_usage = {}
            self._turn_denied_actions = []
            self._active_text_step_idx = None
            self._tool_steps = {}
            self._reasoning_streamed_ids = collections.OrderedDict()
            self._reasoning_active_id = ""
            self._reasoning_last_emitted_id = ""
            self._reasoning_unindexed_streamed = False
            self._turn_reasoning_emitted = False
            self._reasoning_boundary_pending = False
            self._pending_turn_start_id = None
            self._disarm_timeout_locked()
            if self.timeout_sec is not None:
                timer = threading.Timer(self.timeout_sec, self._on_turn_timeout)
                timer.daemon = True
                self._timeout_timer = timer
                timer.start()

        try:
            thread_id = self._ensure_thread_ready()
        except Exception as exc:
            err_str = self._scrub_text(str(exc))
            reason = "timeout" if isinstance(exc, TimeoutError) else ("cancelled" if self._cancelled else "rpc_error")
            with self._state_lock:
                self._emit_turn_result_locked(
                    status="ERROR",
                    response="",
                    error=err_str,
                    usage=self._turn_usage,
                    finished_reason=reason,
                )
            if isinstance(exc, TimeoutError):
                self.close(force=True)
            return

        turn_req_id = self._next_req_id("turn-start")
        turn_params: Dict[str, Any] = {
            "threadId": thread_id,
            "input": [{"type": "text", "text": text}],
            "approvalPolicy": self.effective_approval_policy,
        }
        if self._validated_model:
            turn_params["model"] = self._validated_model
        if self._validated_effort:
            turn_params["effort"] = self._validated_effort

        with self._state_lock:
            self._pending_turn_start_id = turn_req_id

        try:
            self._write_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": turn_req_id,
                    "method": "turn/start",
                    "params": turn_params,
                }
            )
        except Exception as exc:
            err_str = self._scrub_text(str(exc))
            with self._state_lock:
                self._emit_turn_result_locked(
                    status="ERROR",
                    response="",
                    error=err_str,
                    usage=self._turn_usage,
                    finished_reason="write_error",
                )
            return
        self.last_used = time.time()

    def _on_turn_timeout(self) -> None:
        self.cancel(reason="timeout")

    def _handle_server_request(self, req_id: Any, method: str, params: Any) -> None:
        """Fail-closed response to reverse JSON-RPC ServerRequest (CX2)."""
        if method in _SERVER_REQUEST_REFUSALS:
            refusal_result = dict(_SERVER_REQUEST_REFUSALS[method])
            reply: Dict[str, Any] = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": refusal_result,
            }
            trace_entry = {
                "method": method,
                "id": req_id,
                "kind": "refused",
                "response": refusal_result,
            }
        else:
            err_payload = {
                "code": -32601,
                "message": f"Method not supported in non-interactive client: {method}",
            }
            reply = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": err_payload,
            }
            trace_entry = {
                "method": method,
                "id": req_id,
                "kind": "unsupported_method",
                "error": err_payload,
            }

        with self._state_lock:
            self.denied_requests.append(trace_entry)
            if self._turn_active:
                self._turn_denied_actions.append(trace_entry)

        try:
            self._write_jsonrpc(reply)
        except Exception:
            pass

    def _handle_rpc_message(self, msg: Dict[str, Any]) -> None:
        has_id = "id" in msg and msg["id"] is not None
        has_method = isinstance(msg.get("method"), str) and bool(msg.get("method"))

        # 1. ServerRequest (server -> client request expecting an immediate response, CX2)
        if has_id and has_method:
            self._handle_server_request(msg["id"], str(msg["method"]), msg.get("params"))
            return

        # 2. JSON-RPC Response to a client request
        if has_id and not has_method:
            rid_str = str(msg["id"])
            waiter: Optional[Tuple[threading.Event, List[Dict[str, Any]]]] = None
            with self._rpc_lock:
                waiter = self._pending_rpcs.pop(rid_str, None)
            if waiter is not None:
                ev, box = waiter
                box.append(msg)
                ev.set()
                return

            # Handle asynchronous response to `turn/start`
            with self._state_lock:
                if self._pending_turn_start_id is not None and rid_str == self._pending_turn_start_id:
                    self._pending_turn_start_id = None
                    if "error" in msg and msg["error"] is not None:
                        err_msg = self._scrub_text(_extract_error_message(msg["error"]))
                        self._emit_turn_result_locked(
                            status="ERROR",
                            response="",
                            error=err_msg or "turn/start RPC error",
                            usage=self._turn_usage,
                            finished_reason="rpc_error",
                        )
                        return
                    res_obj = msg.get("result")
                    if isinstance(res_obj, dict):
                        turn_obj = res_obj.get("turn")
                        if isinstance(turn_obj, dict) and turn_obj.get("id"):
                            self._active_turn_id = str(turn_obj["id"])
            return

        # 3. ServerNotification
        if not has_method:
            return
        method = str(msg.get("method") or "").strip()
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if method == "turn/started":
            self._snapshot_descendants(force=True)
            turn_obj = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            tid = str(turn_obj.get("id") or params.get("turnId") or "").strip()
            if tid:
                with self._state_lock:
                    if self._has_open_turn_locked():
                        self._active_turn_id = tid
            return

        if method == "item/agentMessage/delta":
            delta = params.get("delta")
            if isinstance(delta, str) and delta != "":
                scrubbed_delta = self._scrub_text(delta)
                with self._state_lock:
                    if not self._has_open_turn_locked():
                        return
                    step_idx = self._ensure_text_step_index()
                    self._turn_text_parts.append(scrubbed_delta)
                    self.event_q.put(
                        {
                            "event": "step_update",
                            "step_update": {
                                "step_type": "agent_response",
                                "state": "ACTIVE",
                                "step_index": step_idx,
                                "text_delta": scrubbed_delta,
                            },
                        }
                    )
            return

        if method in ("item/reasoning/summaryTextDelta", "item/reasoning/textDelta"):
            delta = params.get("delta")
            if isinstance(delta, str) and delta != "":
                scrubbed_delta = self._scrub_text(delta)
                raw_item_id = str(params.get("itemId") or "")
                with self._state_lock:
                    if not self._has_open_turn_locked():
                        return
                    item_id = raw_item_id or self._reasoning_active_id
                    step_idx = self._ensure_text_step_index()
                    need_boundary = bool(
                        self._reasoning_boundary_pending
                        or (
                            self._turn_reasoning_emitted
                            and item_id
                            and self._reasoning_last_emitted_id
                            and item_id != self._reasoning_last_emitted_id
                        )
                    )
                    self._reasoning_boundary_pending = False
                    if item_id:
                        self._record_reasoning_streamed_id_locked(item_id)
                    else:
                        self._reasoning_unindexed_streamed = True
                    self._turn_reasoning_emitted = True
                    su_th: Dict[str, Any] = {
                        "step_type": "agent_response",
                        "state": "ACTIVE",
                        "step_index": step_idx,
                        "text_delta": "",
                        "thinking_delta": scrubbed_delta,
                    }
                    if need_boundary:
                        su_th["thinking_boundary"] = True
                    self.event_q.put({"event": "step_update", "step_update": su_th})
            return

        if method == "item/started":
            self._snapshot_descendants(force=True)
            item = params.get("item")
            if not isinstance(item, dict):
                return
            itype = str(item.get("type") or "")
            item_id = str(item.get("id") or "")
            started_ms = _safe_finite_int(params.get("startedAtMs"))
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                if itype in ("userMessage", "hookPrompt"):
                    return
                if itype == "agentMessage":
                    self._active_text_step_idx = self._next_step_index()
                    return
                if itype == "reasoning":
                    self._ensure_text_step_index()
                    self._reasoning_active_id = item_id
                    if self._turn_reasoning_emitted:
                        self._reasoning_boundary_pending = True
                    return
                step_idx = self._next_step_index()
                if item_id:
                    self._tool_steps[item_id] = (step_idx, time.monotonic(), started_ms)
                tname, tinfo = _summarize_codex_tool_item(item, scrub=self._scrub_text)
                self.event_q.put(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "ACTIVE",
                            "step_index": step_idx,
                            "tool_name": tname,
                            "tool_info": tinfo,
                        },
                    }
                )
            return

        if method == "item/completed":
            item = params.get("item")
            if not isinstance(item, dict):
                return
            itype = str(item.get("type") or "")
            item_id = str(item.get("id") or "")
            completed_ms = _safe_finite_int(params.get("completedAtMs"))
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                if itype in ("userMessage", "hookPrompt"):
                    return
                if itype == "agentMessage":
                    extracted = _extract_agent_message_text(item)
                    if extracted:
                        self._turn_last_agent_message = self._scrub_text(extracted)
                    self._active_text_step_idx = None
                    return
                if itype == "reasoning":
                    already_streamed = bool(
                        (item_id and item_id in self._reasoning_streamed_ids)
                        or (item_id and item_id == self._reasoning_last_emitted_id)
                        or self._reasoning_unindexed_streamed
                    )
                    if self._reasoning_active_id == item_id:
                        self._reasoning_active_id = ""
                    self._reasoning_unindexed_streamed = False
                    if not already_streamed:
                        summary = item.get("summary")
                        stext = ""
                        if isinstance(summary, list):
                            stext = "\n".join(str(s) for s in summary if isinstance(s, str) and s.strip()).strip()
                        elif isinstance(summary, str) and summary.strip():
                            stext = summary.strip()
                        if stext:
                            stext = self._scrub_text(stext)
                            step_idx = self._ensure_text_step_index()
                            need_boundary = bool(self._reasoning_boundary_pending or self._turn_reasoning_emitted)
                            self._reasoning_boundary_pending = False
                            if item_id:
                                self._record_reasoning_streamed_id_locked(item_id)
                            self._turn_reasoning_emitted = True
                            su_th = {
                                "step_type": "agent_response",
                                "state": "ACTIVE",
                                "step_index": step_idx,
                                "text_delta": "",
                                "thinking_delta": stext,
                            }
                            if need_boundary:
                                su_th["thinking_boundary"] = True
                            self.event_q.put({"event": "step_update", "step_update": su_th})
                    return
                tracked = self._tool_steps.pop(item_id, None) if item_id else None
                if tracked is not None:
                    step_idx, started_mono, started_ms = tracked
                else:
                    step_idx = self._next_step_index()
                    started_mono = None
                    started_ms = None
                dur_ms = _safe_finite_float(item.get("durationMs"))
                duration_seconds: Optional[float] = None
                if dur_ms is not None and dur_ms >= 0.0:
                    duration_seconds = dur_ms / 1000.0
                elif completed_ms is not None and started_ms is not None and completed_ms >= started_ms:
                    duration_seconds = (completed_ms - started_ms) / 1000.0
                elif started_mono is not None:
                    duration_seconds = round(max(0.0, time.monotonic() - started_mono), 4)
                tname, tinfo = _summarize_codex_tool_item(item, scrub=self._scrub_text)
                su: Dict[str, Any] = {
                    "step_type": "tool",
                    "state": "DONE",
                    "step_index": step_idx,
                    "tool_name": tname,
                    "tool_info": tinfo,
                }
                if duration_seconds is not None:
                    su["duration_seconds"] = duration_seconds
                self.event_q.put({"event": "step_update", "step_update": su})
            return

        if method == "thread/tokenUsage/updated":
            norm_u = _normalize_codex_token_usage(params.get("tokenUsage") or params)
            if norm_u:
                with self._state_lock:
                    self._turn_usage = norm_u
            return

        if method == "error":
            will_retry = bool(params.get("willRetry", False))
            err_msg = self._scrub_text(_extract_error_message(params.get("error") or params))
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                if not will_retry and err_msg:
                    self._turn_error = err_msg
            return

        if method == "turn/failed":
            turn_obj = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            err_src = params.get("error") or turn_obj.get("error")
            err_msg = self._scrub_text(_extract_error_message(err_src)) or self._turn_error or "turn failed"
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                self._emit_turn_result_locked(
                    status="ERROR",
                    response="".join(self._turn_text_parts) or self._turn_last_agent_message,
                    error=err_msg,
                    usage=self._turn_usage,
                    finished_reason="failed",
                )
            return

        if method == "turn/completed":
            turn_obj = params.get("turn") if isinstance(params.get("turn"), dict) else {}
            status_raw = str(turn_obj.get("status") or params.get("status") or "completed").strip().lower()
            turn_err = turn_obj.get("error") or params.get("error")
            items_fallback = ""
            raw_items = turn_obj.get("items")
            if isinstance(raw_items, list):
                for it in reversed(raw_items):
                    if isinstance(it, dict) and it.get("type") == "agentMessage":
                        txt = _extract_agent_message_text(it)
                        if txt:
                            items_fallback = txt
                            break
            with self._state_lock:
                if not self._has_open_turn_locked():
                    return
                response_text = "".join(self._turn_text_parts) or self._turn_last_agent_message or items_fallback
                if status_raw in ("failed", "interrupted") or turn_err is not None:
                    if status_raw == "interrupted" and self._cancelled and self._cancel_reason == "timeout":
                        err_msg = "timeout"
                        fin_reason = "timeout"
                    else:
                        err_msg = self._scrub_text(_extract_error_message(turn_err)) or self._turn_error or self._cancel_reason or status_raw
                        fin_reason = status_raw
                    self._emit_turn_result_locked(
                        status="ERROR",
                        response=response_text,
                        error=err_msg,
                        usage=self._turn_usage,
                        finished_reason=fin_reason,
                    )
                elif self._turn_error:
                    self._emit_turn_result_locked(
                        status="ERROR",
                        response=response_text,
                        error=self._turn_error,
                        usage=self._turn_usage,
                        finished_reason="error",
                    )
                else:
                    self._emit_turn_result_locked(
                        status="SUCCESS",
                        response=response_text,
                        error="",
                        usage=self._turn_usage,
                        finished_reason="completed",
                    )
            return

    def _snapshot_descendants(self, *, force: bool = False) -> None:
        p = self.proc
        if p is None or p.poll() is not None:
            return
        _pid = getattr(p, "pid", None)
        if _pid is None:
            return
        now = time.monotonic()
        with self._state_lock:
            if not force and (now - self._last_desc_scan) < 0.05:
                return
            self._last_desc_scan = now
            known = set(self._observed_descendants.keys())
        new_entries: Dict[int, str] = {}
        try:
            for dpid in agent_driver._collect_descendant_pids(_pid):
                if dpid in known:
                    continue
                dst = agent_driver._read_proc_starttime(dpid)
                if dst is not None:
                    new_entries[dpid] = str(dst)
        except Exception:
            pass
        if new_entries:
            with self._state_lock:
                self._observed_descendants.update(new_entries)

    def _reap_observed_descendants(self, kill_tree: Callable[..., Any], term_timeout: float = 0.3) -> None:
        with self._state_lock:
            items = list(self._observed_descendants.items())
            self._observed_descendants.clear()
        for dpid, dst in items:
            try:
                cur_state, cur_st = agent_driver._read_proc_stat_info(dpid)
                if cur_st is not None and cur_state not in ("Z", "X") and str(cur_st) == str(dst):
                    kill_tree(
                        dpid,
                        term_timeout=term_timeout,
                        expected_root_starttime=dst,
                    )
            except Exception:
                pass

    def _drain_stdout(self) -> None:
        p = self.proc
        stream = p.stdout if p is not None else None
        try:
            if stream is not None:
                while True:
                    # Strictly split on LF (`b"\n"`) only so raw U+2028/U+2029 and
                    # embedded `\r` inside JSON strings never corrupt record framing (CX1).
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
                        self._handle_rpc_message(parsed)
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
                self._snapshot_descendants(force=True)
                try:
                    if p.poll() is None:
                        p.wait(timeout=0.5)
                except Exception:
                    pass
                self._exit_code = p.returncode
            h = agent_driver._resolve_host(self._host)
            kill_tree = (
                getattr(h, "_kill_process_tree", agent_driver._kill_process_tree)
                if h is not None
                else agent_driver._kill_process_tree
            )
            self._reap_observed_descendants(kill_tree, term_timeout=0.3)
            with self._state_lock:
                if self._turn_active and not self._result_emitted_for_turn:
                    rc = self._exit_code
                    stderr_snippet = self.get_stderr_text()[:400]
                    if stderr_snippet:
                        err_msg = f"codex app-server exited unexpectedly (code={rc}): {stderr_snippet}"
                    else:
                        err_msg = f"codex app-server exited unexpectedly (code={rc})"
                    self._emit_turn_result_locked(
                        status="ERROR",
                        response="",
                        error=err_msg,
                        usage=self._turn_usage,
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
                    decoded = chunk.decode("utf-8", errors="replace")
                    self.stderr_tail.append(self._scrub_text(decoded))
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
        raw = "".join(self.stderr_tail)[-_STDERR_TEXT_MAX_CHARS:]
        return self._scrub_text(raw)

    def cancel(self, reason: str = "cancelled") -> None:
        """Send `turn/interrupt` if active, emit idempotent error result, and reap process tree (CX1, CX6)."""
        clean_reason = self._scrub_text(str(reason or "cancelled").strip() or "cancelled")
        with self._state_lock:
            if self._cancelled and self._closed:
                return
            self._cancelled = True
            self._cancel_reason = clean_reason
            cid = self.cid
            turn_id = self._active_turn_id
            turn_open = self._has_open_turn_locked()

        self._wake_all_pending_rpcs(clean_reason)

        # Best-effort graceful JSON-RPC `turn/interrupt` before process-tree reaping.
        p = self.proc
        if p is not None and p.poll() is None and cid:
            try:
                self._write_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": self._next_req_id("turn-interrupt"),
                        "method": "turn/interrupt",
                        "params": {
                            "threadId": cid,
                            "turnId": turn_id or "",
                        },
                    }
                )
            except Exception:
                pass
            if turn_open:
                deadline = time.monotonic() + _CANCEL_INTERRUPT_GRACE_SEC
                while time.monotonic() < deadline:
                    with self._state_lock:
                        if self._result_emitted_for_turn or self._closed:
                            break
                    if p.poll() is not None:
                        break
                    time.sleep(0.02)

        with self._state_lock:
            if self._turn_active and not self._result_emitted_for_turn:
                fin = "timeout" if clean_reason == "timeout" else "cancelled"
                self._emit_turn_result_locked(
                    status="ERROR",
                    response="",
                    error=clean_reason,
                    usage=self._turn_usage,
                    finished_reason=fin,
                )

        self.close(force=True, term_timeout=0.5)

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
            with self._state_lock:
                self._disarm_timeout_locked()
            self._wake_all_pending_rpcs(self._cancel_reason or "closed")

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

                    with self._stdin_lock:
                        try:
                            if p.stdin is not None and not getattr(p.stdin, "closed", False):
                                p.stdin.close()
                        except Exception:
                            pass

                    exited_cleanly = False
                    if not force:
                        graceful_wait = 0.8 if term_timeout is None else min(0.8, max(0.05, float(term_timeout)))
                        try:
                            p.wait(timeout=graceful_wait)
                            exited_cleanly = True
                        except Exception:
                            exited_cleanly = False

                    t_out = (1.0 if force else 1.5) if term_timeout is None else float(term_timeout)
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

                    # Reap any detached `os.setsid()` descendant captured prior to root exit.
                    if pre_descendants:
                        with self._state_lock:
                            for dpid, dst in pre_descendants:
                                if dst is not None:
                                    self._observed_descendants[dpid] = str(dst)
                    self._reap_observed_descendants(kill_tree, term_timeout=min(0.5, max(0.1, t_out)))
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
                        err_out = self._cancel_reason or "closed"
                        fin = "timeout" if err_out == "timeout" else ("cancelled" if self._cancelled else "closed")
                        self._emit_turn_result_locked(
                            status="ERROR",
                            response="",
                            error=err_out,
                            usage=self._turn_usage,
                            finished_reason=fin,
                        )
                self._signal_eof()


class CodexDriver(agent_driver.AgentDriver):
    """Pluggable native AgentDriver for Codex CLI (`codex app-server --stdio`)."""

    name: str = "codex"
    capabilities: agent_driver.DriverCapabilities = CODEX_CAPABILITIES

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
        turn_taint_only: bool = False,
        codex_bin: Optional[str] = None,
        allowed_bins: Optional[Sequence[str]] = None,
        extra_args: Optional[Sequence[str]] = None,
        codex_home: Optional[str] = None,
        profile: Optional[str] = None,
        sandbox: Optional[str] = None,
        secret_ref: str = "",
        env_key: str = "",
        secret_resolver: Optional[Callable[[str], str]] = None,
        timeout_sec: Optional[float] = None,
        rpc_timeout_sec: float = _DEFAULT_RPC_HANDSHAKE_TIMEOUT_SEC,
        host=None,
    ) -> CodexSession:
        return CodexSession(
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
            codex_bin=codex_bin,
            allowed_bins=allowed_bins,
            extra_args=extra_args,
            codex_home=codex_home,
            profile=profile,
            sandbox=sandbox,
            secret_ref=secret_ref,
            env_key=env_key,
            secret_resolver=secret_resolver,
            timeout_sec=timeout_sec,
            rpc_timeout_sec=rpc_timeout_sec,
            host=host,
        )


def register_codex_driver(registry: Optional[agent_driver.DriverRegistry] = None) -> List[str]:
    """Register `"codex"` and alias `"codex_local"` on `registry`."""
    reg = registry if registry is not None else agent_driver.default_registry
    drv = CodexDriver()
    registered: List[str] = []
    for name in ("codex", "codex_local"):
        reg.register_driver(name, drv, overwrite=True)
        registered.append(name)
    return registered

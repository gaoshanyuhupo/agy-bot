#!/usr/bin/env python3
"""Setup & Environment Diagnostics CLI (`agy-bot setup` / `agy-bot doctor`).

Zero-side-effect module: does NOT import `bridge.bridge` or create runtime directories
on import, keeping `python3 bridge/bridge.py` standalone execution 100% compatible.
"""

from __future__ import annotations

import argparse
import dataclasses
import importlib
import importlib.util
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

BRIDGE_PKG_DIR = Path(__file__).resolve().parent
REPO_ROOT_DIR = BRIDGE_PKG_DIR.parent

# Kept in strict parity with `scripts/sync_live.py:MAPPINGS` bridge/*.py entries.
RUNTIME_BRIDGE_FILES: Tuple[str, ...] = (
    "bridge.py",
    "job_queue.py",
    "team_mirrors.py",
    "team_mirror_runtime.py",
    "team_panel.py",
    "agent_driver.py",
    "pi_driver.py",
    "codex_driver.py",
    "external_drivers.py",
    "muse_cli_common.py",
    "muse_cli_runtime.py",
    "muse_ctl.py",
    "muse_cli_driver.py",
    "federation_registry.py",
    "content_pipeline.py",
    "federation_hub.py",
    "federation_oauth.py",
    "federation_mcp_events.py",
    "federation_mcp_stdio.py",
    "federation_tg_bridge.py",
    "live_streamer.py",
    "stream_redaction.py",
    "session_titles_core.py",
    "studio_ipc.py",
    "studio_ipc_handlers.py",
    "tg_transport.py",
    "browser_panel.py",
    "channel_adapter.py",
    "channel_gateway.py",
    "channel_runners.py",
    "channel_manager.py",
    "memory_guard.py",
    "formatting.py",
    "access_control.py",
    "action_approval.py",
    "model_failover.py",
    "provider_reply_gate.py",
    "cost_usage.py",
    "scheduler.py",
    "bot_bus.py",
    "bot_bus_mcp.py",
    "mcp_tool_discovery.py",
    "bot_profiles.py",
    "google_accounts.py",
    "claude_mem_mcp_proxy.py",
    "github_webhook.py",
    "gateway_adapter.py",
)

VALID_AGENT_DRIVERS: Tuple[str, ...] = ("agy", "pi", "codex")
VALID_GOOGLE_POLICIES: Tuple[str, ...] = ("dedicated_only", "persistent_open", "all_open")
VALID_STUDIO_AUTH_MODES: Tuple[str, ...] = ("password", "legacy")
SUPPORTED_CHANNEL_TYPES: Tuple[str, ...] = (
    "telegram",
    "webhook",
    "discord",
    "slack",
    "dingtalk",
    "wecom",
    "weixin",
    "feishu",
    "email",
)
AIOHTTP_CHANNEL_TYPES = frozenset({"discord", "slack", "dingtalk", "wecom"})
PI_MODELS_JSON_MAX_BYTES = 5 * 1024 * 1024  # 5 MiB cap matching bridge/pi_driver.py
CHANNEL_CONFIG_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB cap for channels.json
_ENV_FILE_MAX_BYTES = 2 * 1024 * 1024


def check_bridge_files_compile(bridge_dir: Optional[Path] = None) -> Tuple[bool, str]:
    """Compile-check runtime bridge `.py` files without importing or mutating state."""
    import py_compile

    target = bridge_dir or BRIDGE_PKG_DIR
    checked = 0
    for fname in RUNTIME_BRIDGE_FILES:
        fpath = target / fname
        if not fpath.is_file():
            if fname in ("bridge.py", "memory_guard.py"):
                return False, f"missing required bridge file: {fpath}"
            continue
        try:
            py_compile.compile(str(fpath), doraise=True)
            checked += 1
        except py_compile.PyCompileError as exc:
            return False, f"compile failed ({fname}): {exc}"
    return True, f"compiled {checked} bridge file(s)"


_PLACEHOLDER_MARKERS: Tuple[str, ...] = (
    "REPLACE_WITH",
    "YOUR_",
    "YOUR-",
    "EXAMPLE",
    "PLACEHOLDER",
    "DUMMY",
    "MOCK_",
    "CHANGEME",
    "CHANGE_ME",
    "INSERT_",
    "<RETRIEVE",
    "REDACTED",
)

_BOT_TOKEN_RE = re.compile(r"^\d{6,15}:[A-Za-z0-9_-]{20,}$")
_CONTROL_CHAR_RE = re.compile(r"[\r\n\x00]")
_PI_MODEL_FORBIDDEN_WS_RE = re.compile(r"[\s\x00-\x1f\x7f]")

_FALLBACK_ENV_TEMPLATE = """# Antigravity CLI Telegram Bridge v3 Configuration
# Copy to $HOME/agy-tg-bridge/.env (chmod 0600) — NEVER commit real tokens.

AGY_TG_BOT_TOKEN=1234567890:REPLACE_WITH_TELEGRAM_BOT_TOKEN
AGY_TG_ALLOWED_CHATS=123456789
AGY_AGENT_DRIVER=agy
BROWSER_HUB_GOOGLE_POLICY=dedicated_only
AGY_TG_WORKDIR=$HOME/agy-workspace
AGY_TG_AGY_BIN=$HOME/.local/bin/agy
# Disable silent Antigravity CLI auto-updates by default (set to 0 to re-enable auto-updates)
AGY_CLI_DISABLE_AUTO_UPDATE=1
AGY_TG_STATE_FILE=$HOME/.agy-tg-bridge-state.json
AGY_TG_RELOAD_FILE=/tmp/agy_bridge_reload
AGY_TG_PRINT_TIMEOUT=30m
AGY_TG_IDLE_TTL=2700
# Optional fixed auto-compact threshold override (50000..480000); leave commented for model-aware defaults.
# AGY_TG_AUTO_COMPACT_TOKENS=380000
"""

_PI_MODELS_SKELETON: Dict[str, Any] = {
    "providers": {
        "example-openai": {
            "name": "Example OpenAI-Compatible Provider",
            "baseUrl": "https://api.example.com/v1",
            "apiKey": "EXAMPLE_PROVIDER_API_KEY",
            "api": "openai-completions",
            "models": [
                {
                    "id": "example-model",
                    "name": "Example Model",
                }
            ],
        }
    }
}

# All 9 IM channels env-var schema for doctor detection & placeholder filtering
_CHANNEL_ENV_GROUPS: Tuple[Tuple[str, Tuple[str, ...], Tuple[str, ...]], ...] = (
    # (channel_type, required_any_or_all_keys, optional_keys)
    ("webhook", ("AGY_CHANNEL_WEBHOOK_SECRET",), ("AGY_CHANNEL_WEBHOOK_CALLBACK_URL",)),
    ("discord", ("AGY_CHANNEL_DISCORD_BOT_TOKEN",), ("AGY_CHANNEL_DISCORD_ALLOWED_USERS",)),
    ("slack", ("AGY_CHANNEL_SLACK_APP_TOKEN",), ("AGY_CHANNEL_SLACK_BOT_TOKEN", "AGY_CHANNEL_SLACK_ALLOWED_USERS")),
    (
        "dingtalk",
        ("AGY_CHANNEL_DINGTALK_CLIENT_ID", "AGY_CHANNEL_DINGTALK_CLIENT_SECRET"),
        ("AGY_CHANNEL_DINGTALK_ALLOWED_USERS",),
    ),
    ("wecom", ("AGY_CHANNEL_WECOM_BOT_ID", "AGY_CHANNEL_WECOM_SECRET"), ("AGY_CHANNEL_WECOM_ALLOWED_USERS",)),
    (
        "weixin",
        ("AGY_CHANNEL_WEIXIN_BOT_TOKEN",),
        ("AGY_CHANNEL_WEIXIN_TOKEN_FILE", "AGY_CHANNEL_WEIXIN_ALLOWED_USERS"),
    ),
    (
        "feishu",
        ("AGY_CHANNEL_FEISHU_APP_ID", "AGY_CHANNEL_FEISHU_APP_SECRET"),
        ("AGY_CHANNEL_FEISHU_ENCRYPT_KEY", "AGY_CHANNEL_FEISHU_WEBHOOK_URL"),
    ),
    (
        "email",
        (
            "AGY_CHANNEL_EMAIL_IMAP_HOST",
            "AGY_CHANNEL_EMAIL_SMTP_HOST",
            "AGY_CHANNEL_EMAIL_USERNAME",
            "AGY_CHANNEL_EMAIL_PASSWORD",
        ),
        ("AGY_CHANNEL_EMAIL_ALLOW_FROM",),
    ),
)


@dataclasses.dataclass(frozen=True)
class CheckResult:
    """Single diagnostic check outcome for `agy-bot doctor`."""

    name: str
    status: str  # "PASS" | "WARN" | "FAIL"
    message: str
    hint: str = ""

    def to_dict(self) -> Dict[str, str]:
        return {
            "name": self.name,
            "status": self.status,
            "message": self.message,
            "hint": self.hint,
        }


def _expand_path(raw: str) -> Path:
    expanded = os.path.expandvars(os.path.expanduser(raw.strip()))
    return Path(expanded)


def _validate_no_control_chars(label: str, value: Optional[str]) -> Optional[str]:
    """Reject CR, LF, and NUL in CLI/setup inputs without echoing sensitive values."""
    if value is None:
        return None
    if _CONTROL_CHAR_RE.search(value):
        return f"Invalid control character in {label} (CR/LF/NUL rejected)"
    return None


def _validate_pi_model_value(model: Optional[str]) -> Optional[str]:
    """Validate optional PI_MODEL value against control chars, whitespace, and flag injection."""
    if model is None or not model.strip():
        return None
    if _CONTROL_CHAR_RE.search(model):
        return "Invalid control character in --pi-model (CR/LF/NUL rejected)"
    cleaned = model.strip()
    if _PI_MODEL_FORBIDDEN_WS_RE.search(cleaned):
        return "Invalid whitespace/control character in --pi-model"
    if cleaned.startswith("-"):
        return "Invalid --pi-model: must not start with '-'"
    if ".." in cleaned or "\\" in cleaned:
        return "Invalid --pi-model: forbidden path sequence"
    return None


def _safe_read_regular_file(path: Path, *, max_bytes: int = _ENV_FILE_MAX_BYTES) -> Tuple[Optional[str], Optional[str], int]:
    """Read a regular non-symlink file safely via `dir_fd` + `O_NOFOLLOW` + size bound.

    Returns `(content_or_None, error_reason_or_None, mode_bits)`.
    """
    if os.path.islink(path):
        return None, "refusing symlink file", 0
    if os.path.islink(path.parent):
        return None, "refusing symlink parent directory", 0

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(str(path.parent), dir_flags)
    except OSError as exc:
        return None, f"cannot open parent directory ({type(exc).__name__})", 0

    fd = -1
    try:
        try:
            pre_st = os.lstat(path.name, dir_fd=dir_fd)
        except FileNotFoundError:
            return None, "not found", 0
        except OSError as exc:
            return None, f"stat failed ({type(exc).__name__})", 0

        if stat.S_ISLNK(pre_st.st_mode):
            return None, "refusing symlink file", 0
        if not stat.S_ISREG(pre_st.st_mode):
            return None, "not a regular file", 0

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(path.name, open_flags, dir_fd=dir_fd)
        except OSError as exc:
            return None, f"open failed ({type(exc).__name__})", 0

        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file", 0
        if st.st_size < 0 or st.st_size > max_bytes:
            return None, f"file exceeds size limit ({max_bytes} bytes)", 0

        chunks: List[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None, f"file exceeds size limit ({max_bytes} bytes)", 0

        text = b"".join(chunks).decode("utf-8", errors="replace")
        return text, None, stat.S_IMODE(st.st_mode)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _safe_tighten_file_mode_0600(path: Path) -> Tuple[bool, int, str]:
    """Atomically tighten a non-symlink regular file to `0o600` via `dir_fd` + `O_NOFOLLOW` + `fchmod`."""
    if os.path.islink(path):
        return False, 0, "refusing symlink target"
    if os.path.islink(path.parent):
        return False, 0, "refusing symlink parent directory"

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(str(path.parent), dir_flags)
    except OSError as exc:
        return False, 0, f"cannot open parent directory ({type(exc).__name__})"

    fd = -1
    try:
        try:
            pre_st = os.lstat(path.name, dir_fd=dir_fd)
        except OSError as exc:
            return False, 0, f"stat failed ({type(exc).__name__})"
        if stat.S_ISLNK(pre_st.st_mode):
            return False, 0, "refusing symlink target"
        if not stat.S_ISREG(pre_st.st_mode):
            return False, 0, "refusing non-regular file"

        open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path.name, open_flags, dir_fd=dir_fd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False, 0, "refusing non-regular file"
        os.fchmod(fd, 0o600)
        new_mode = stat.S_IMODE(os.fstat(fd).st_mode)
        ok = not bool(new_mode & (stat.S_IRWXG | stat.S_IRWXO))
        return ok, new_mode, "ok" if ok else f"mode remained {oct(new_mode)}"
    except OSError as exc:
        return False, 0, f"chmod failed ({type(exc).__name__})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _atomic_write_private_file(path: Path, content: str, mode: int = 0o600) -> None:
    """Atomically write `content` to `path` with `mode` and strict anti-symlink protection.

    Uses `dir_fd` (`O_DIRECTORY | O_NOFOLLOW`), exclusive temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`),
    `os.fchmod(fd, mode)` prior to publishing, and `os.replace(..., src_dir_fd, dst_dir_fd)`.
    Rejects both live and dangling symlinks fail-closed without touching external targets.
    """
    if os.path.islink(path):
        raise PermissionError(f"Refusing to write through symlink: {path}")
    if os.path.islink(path.parent):
        raise PermissionError(f"Refusing to write inside symlink directory: {path.parent}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    dir_fd = os.open(str(path.parent), dir_flags)
    tmp_name = f".{path.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
    fd = -1
    replaced = False
    try:
        try:
            existing_st = os.lstat(path.name, dir_fd=dir_fd)
            if stat.S_ISLNK(existing_st.st_mode):
                raise PermissionError(f"Refusing to write through symlink: {path}")
            if not stat.S_ISREG(existing_st.st_mode):
                raise PermissionError(f"Refusing to overwrite non-regular file: {path}")
        except FileNotFoundError:
            pass

        create_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp_name, create_flags, mode, dir_fd=dir_fd)
        os.fchmod(fd, mode)
        raw = content.encode("utf-8")
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while creating private file")
            written += n
        try:
            os.fsync(fd)
        except OSError:
            pass
        os.close(fd)
        fd = -1

        # Re-verify target right before atomic publish (blocks symlink swaps)
        try:
            target_st = os.lstat(path.name, dir_fd=dir_fd)
            if stat.S_ISLNK(target_st.st_mode):
                raise PermissionError(f"Refusing to replace symlink target: {path}")
            if not stat.S_ISREG(target_st.st_mode):
                raise PermissionError(f"Refusing to replace non-regular target: {path}")
        except FileNotFoundError:
            pass

        os.replace(tmp_name, path.name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        replaced = True
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _parse_env_text(text: str) -> Dict[str, str]:
    values: Dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip("'\"")
    return values


def _parse_env_file(path: Path) -> Dict[str, str]:
    text, err, _mode = _safe_read_regular_file(path)
    if err is not None or text is None:
        raise OSError(err or "unreadable env file")
    return _parse_env_text(text)


def _resolve_env_file(explicit_env_file: Optional[Path]) -> Path:
    if explicit_env_file is not None:
        return _expand_path(str(explicit_env_file))
    from_env = os.environ.get("AGY_TG_ENV_FILE", "").strip()
    if from_env:
        return _expand_path(from_env)
    candidates = (
        Path.home() / "agy-tg-bridge" / ".env",
        Path.cwd() / ".env",
        BRIDGE_PKG_DIR / ".env",
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return candidates[0]


def _is_placeholder_value(val: str) -> bool:
    s = (val or "").strip()
    if not s:
        return True
    upper = s.upper()
    if any(marker in upper for marker in _PLACEHOLDER_MARKERS):
        return True
    if s.startswith(("1234567890:REPLACE", "123456789:EXAMPLE", "000000000:")):
        return True
    return False


def _probe_optional_module(module_name: str) -> bool:
    """Return True if `module_name` is discoverable without importing it."""
    try:
        return importlib.util.find_spec(module_name) is not None
    except Exception:
        return False


def _dir_writable_readonly(target_dir: Path) -> Tuple[bool, Path, str]:
    """Check whether `target_dir` (or its nearest existing ancestor) is writable without mutating disk."""
    probe = target_dir
    while not probe.exists():
        parent = probe.parent
        if parent == probe:
            return False, probe, "filesystem root unreachable"
        probe = parent
    if not probe.is_dir():
        return False, probe, f"expected directory, found non-directory: {probe}"
    if not os.access(probe, os.W_OK | os.X_OK):
        return False, probe, f"missing write/execute permission on {probe}"
    return True, probe, "writable"


def _check_python_version() -> CheckResult:
    ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    if sys.version_info >= (3, 11):
        return CheckResult("python_version", "PASS", f"Python {ver} (>= 3.11)")
    return CheckResult(
        "python_version",
        "FAIL",
        f"Python {ver} is older than required >= 3.11",
        "Upgrade to Python 3.11+ before running agy-bot.",
    )


def _check_dependencies() -> CheckResult:
    required = ("requests", "fcntl", "sqlite3", "zoneinfo")
    missing: List[str] = []
    for mod in required:
        try:
            importlib.import_module(mod)
        except Exception:
            missing.append(mod)
    if missing:
        return CheckResult(
            "dependencies",
            "FAIL",
            f"Missing required Python module(s): {', '.join(missing)}",
            "Install dependencies via: pip install -r bridge/requirements.txt (or pip install .)",
        )
    return CheckResult("dependencies", "PASS", "Required modules importable (requests, fcntl, sqlite3, zoneinfo)")


def _check_agent_driver(cfg: Dict[str, str]) -> Tuple[CheckResult, Optional[str]]:
    """Validate `AGY_AGENT_DRIVER` (defaults to `agy`; fail-closed on unknown/whitespace values)."""
    if "AGY_AGENT_DRIVER" in cfg:
        raw = cfg["AGY_AGENT_DRIVER"]
    elif "AGY_AGENT_DRIVER" in os.environ:
        raw = os.environ["AGY_AGENT_DRIVER"]
    else:
        raw = ""

    if raw == "":
        return CheckResult("agent_driver", "PASS", "Active agent driver: agy (default)"), "agy"

    norm = raw.strip().lower()
    if not norm:
        return (
            CheckResult(
                "agent_driver",
                "FAIL",
                "AGY_AGENT_DRIVER is whitespace-only (fail-closed)",
                f"Set AGY_AGENT_DRIVER to one of: {', '.join(VALID_AGENT_DRIVERS)}",
            ),
            None,
        )
    if norm not in VALID_AGENT_DRIVERS:
        safe_val = re.sub(r"[^A-Za-z0-9_.-]", "?", norm)[:32]
        return (
            CheckResult(
                "agent_driver",
                "FAIL",
                f"Unknown AGY_AGENT_DRIVER '{safe_val}' (fail-closed)",
                f"Set AGY_AGENT_DRIVER to one of: {', '.join(VALID_AGENT_DRIVERS)}",
            ),
            None,
        )
    return CheckResult("agent_driver", "PASS", f"Active agent driver: {norm}"), norm


def _check_agy_cli(cfg: Dict[str, str]) -> CheckResult:
    raw_bin = (cfg.get("AGY_TG_AGY_BIN") or os.environ.get("AGY_TG_AGY_BIN") or "").strip()
    if raw_bin:
        candidate = _expand_path(raw_bin)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return CheckResult("agy_cli", "PASS", f"Found configured AGY_TG_AGY_BIN: {candidate}")
    found_path = shutil.which("agy")
    if found_path:
        return CheckResult("agy_cli", "PASS", f"Found `agy` CLI in $PATH: {found_path}")
    if not raw_bin:
        standard_paths = (
            Path.home() / ".local" / "bin" / "agy",
            Path.home() / "bin" / "agy",
            Path("/usr/local/bin/agy"),
            Path("/usr/bin/agy"),
        )
        for std_bin in standard_paths:
            if std_bin.is_file() and os.access(std_bin, os.X_OK):
                return CheckResult("agy_cli", "PASS", f"Found `agy` CLI at standard path: {std_bin}")
    if raw_bin:
        return CheckResult(
            "agy_cli",
            "WARN",
            f"Configured AGY_TG_AGY_BIN not executable ({raw_bin}) and `agy` not in $PATH",
            "Install Google Antigravity CLI (`agy`) or set AGY_TG_AGY_BIN to a valid binary path.",
        )
    return CheckResult(
        "agy_cli",
        "WARN",
        "`agy` CLI not found in $PATH and AGY_TG_AGY_BIN not configured",
        "Install Google Antigravity CLI (`agy`) or set AGY_TG_AGY_BIN in your .env file.",
    )


def _check_pi_cli(cfg: Dict[str, str]) -> CheckResult:
    raw_bin = (cfg.get("AGY_PI_BIN") or os.environ.get("AGY_PI_BIN") or "").strip()
    if raw_bin:
        candidate = _expand_path(raw_bin)
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return CheckResult("pi_cli", "PASS", f"Found configured AGY_PI_BIN: {candidate}")
        return CheckResult(
            "pi_cli",
            "FAIL",
            f"Configured AGY_PI_BIN is not an executable file: {candidate}",
            "Install Pi CLI (`pi`) or set AGY_PI_BIN to a valid executable path.",
        )
    found_path = shutil.which("pi")
    if found_path:
        return CheckResult("pi_cli", "PASS", f"Found `pi` CLI in $PATH: {found_path}")
    standard_paths = (
        Path.home() / ".local" / "bin" / "pi",
        Path("/usr/local/bin/pi"),
        Path("/usr/bin/pi"),
    )
    for std_bin in standard_paths:
        if std_bin.is_file() and os.access(std_bin, os.X_OK):
            return CheckResult("pi_cli", "PASS", f"Found `pi` CLI at standard path: {std_bin}")
    return CheckResult(
        "pi_cli",
        "FAIL",
        "`pi` CLI not found in $PATH or standard locations (required for AGY_AGENT_DRIVER=pi)",
        "Install Pi CLI (`pi`) or set AGY_PI_BIN in your .env file.",
    )


def _check_codex_cli(cfg: Dict[str, str]) -> CheckResult:
    if __package__:
        from . import codex_driver as _codex_driver  # type: ignore
    else:
        import codex_driver as _codex_driver  # type: ignore

    raw_home = (cfg.get("CODEX_HOME") or os.environ.get("CODEX_HOME") or "").strip()
    home_note = ""
    if raw_home:
        try:
            validated_home = _codex_driver.validate_codex_home(raw_home, label="CODEX_HOME")
        except ValueError as exc:
            return CheckResult(
                "codex_cli",
                "FAIL",
                f"Configured CODEX_HOME rejected by security policy: {exc}",
                "Set CODEX_HOME to an absolute, non-symlink directory path without '..' or symlink ancestors.",
            )
        home_note = f", CODEX_HOME={validated_home}"

    check_env = dict(os.environ)
    for k in (
        "AGY_CODEX_ALLOWED_BINS",
        "AGY_TRUST_LEVEL",
        "AGY_RBAC_ROLE",
        "AGY_UNTRUSTED_SESSION",
        "AGY_MEMORY_READONLY",
    ):
        v = cfg.get(k)
        if v is not None and str(v).strip() != "":
            check_env[k] = str(v).strip()

    raw_bin = (cfg.get("AGY_CODEX_BIN") or os.environ.get("AGY_CODEX_BIN") or "").strip()
    if raw_bin:
        try:
            resolved_bin = _codex_driver.validate_codex_binary(raw_bin, env=check_env)
        except ValueError as exc:
            return CheckResult(
                "codex_cli",
                "FAIL",
                f"Configured AGY_CODEX_BIN rejected by security policy: {exc}",
                "Use a whitelisted absolute Codex CLI binary path (e.g. ~/.local/bin/codex, /usr/local/bin/codex, /usr/bin/codex) or configure AGY_CODEX_ALLOWED_BINS in a clean local_admin environment.",
            )
        return CheckResult("codex_cli", "PASS", f"Found configured AGY_CODEX_BIN: {resolved_bin}{home_note}")

    path_err: Optional[str] = None
    found_path = shutil.which("codex")
    if found_path:
        try:
            resolved_found = _codex_driver.validate_codex_binary(found_path, env=check_env)
            return CheckResult("codex_cli", "PASS", f"Found `codex` CLI in $PATH: {resolved_found}{home_note}")
        except ValueError as exc:
            path_err = str(exc)

    standard_paths = (
        Path.home() / ".local" / "bin" / "codex",
        Path("/usr/local/bin/codex"),
        Path("/usr/bin/codex"),
    )
    for std_bin in standard_paths:
        if std_bin.is_file() and os.access(std_bin, os.X_OK):
            try:
                resolved_std = _codex_driver.validate_codex_binary(str(std_bin), env=check_env)
                return CheckResult("codex_cli", "PASS", f"Found `codex` CLI at standard path: {resolved_std}{home_note}")
            except ValueError as exc:
                path_err = path_err or str(exc)

    if path_err:
        return CheckResult(
            "codex_cli",
            "FAIL",
            f"Discovered `codex` CLI rejected by security policy: {path_err}",
            "Install Codex CLI into a whitelisted path (~/.local/bin/codex, /usr/local/bin/codex, /usr/bin/codex) or set AGY_CODEX_BIN.",
        )
    return CheckResult(
        "codex_cli",
        "FAIL",
        "`codex` CLI not found in $PATH or standard locations (required for AGY_AGENT_DRIVER=codex)",
        "Install Codex CLI (`codex`) or set AGY_CODEX_BIN in your .env file.",
    )


def _resolve_pi_models_path(cfg: Dict[str, str]) -> Path:
    raw_ca = (cfg.get("PI_CODING_AGENT_DIR") or os.environ.get("PI_CODING_AGENT_DIR") or "").strip()
    if raw_ca:
        return _expand_path(raw_ca) / "models.json"
    raw_ad = (cfg.get("PI_AGENT_DIR") or os.environ.get("PI_AGENT_DIR") or "").strip()
    if raw_ad:
        return _expand_path(raw_ad) / "models.json"
    return Path.home() / ".pi" / "agent" / "models.json"


def _check_pi_models(cfg: Dict[str, str]) -> CheckResult:
    """Validate Pi `models.json` and optional `PI_MODEL` fail-closed without leaking secrets."""
    raw_model = (cfg.get("PI_MODEL") or os.environ.get("PI_MODEL") or "").strip()
    model_err = _validate_pi_model_value(raw_model) if raw_model else None
    if model_err:
        return CheckResult(
            "pi_models",
            "FAIL",
            f"Invalid PI_MODEL setting: {model_err}",
            "Use `<provider>/<model_id>` without whitespace, leading '-', or control characters.",
        )

    models_path = _resolve_pi_models_path(cfg)
    text, err, _mode = _safe_read_regular_file(models_path, max_bytes=PI_MODELS_JSON_MAX_BYTES)
    if err is not None or text is None:
        return CheckResult(
            "pi_models",
            "FAIL",
            f"Pi models.json unusable at {models_path}: {err}",
            "Create a valid non-symlink models.json under $HOME/.pi/agent/ (or set PI_CODING_AGENT_DIR).",
        )

    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        # Never embed raw file lines, tokens, or apiKey values in diagnostic output.
        return CheckResult(
            "pi_models",
            "FAIL",
            f"Pi models.json has invalid JSON syntax (line {exc.lineno}, column {exc.colno})",
            "Fix JSON syntax in models.json; keep credentials as env-var names or vault commands.",
        )

    if not isinstance(doc, dict):
        return CheckResult(
            "pi_models",
            "FAIL",
            "Pi models.json root must be a JSON object",
            "Expected top-level {\"providers\": {...}} structure.",
        )
    providers = doc.get("providers")
    if not isinstance(providers, dict):
        return CheckResult(
            "pi_models",
            "FAIL",
            "Pi models.json missing valid 'providers' object",
            "Define at least one provider object under \"providers\" with a \"models\" list.",
        )

    valid_providers = 0
    total_models = 0
    for _pid, pobj in providers.items():
        if not isinstance(pobj, dict):
            return CheckResult(
                "pi_models",
                "FAIL",
                "Pi models.json contains a non-object provider entry",
                "Each entry under \"providers\" must be a JSON object with a \"models\" array.",
            )
        models_list = pobj.get("models")
        if not isinstance(models_list, list):
            return CheckResult(
                "pi_models",
                "FAIL",
                "Pi models.json contains a provider missing a 'models' array",
                "Each provider under \"providers\" must specify \"models\": [...].",
            )
        valid_providers += 1
        total_models += sum(1 for m in models_list if isinstance(m, dict) and str(m.get("id") or "").strip())

    if valid_providers == 0 or total_models == 0:
        return CheckResult(
            "pi_models",
            "FAIL",
            f"Pi models.json has no valid models configured ({valid_providers} provider(s), 0 models)",
            "Add at least one provider with a model entry containing a non-empty \"id\".",
        )

    model_note = f", PI_MODEL={raw_model}" if raw_model else ""
    return CheckResult(
        "pi_models",
        "PASS",
        f"Pi models.json valid ({valid_providers} provider(s), {total_models} model(s){model_note})",
    )


def _check_env_file(env_path: Path, fix: bool = False) -> Tuple[CheckResult, Dict[str, str]]:
    if os.path.islink(env_path):
        return (
            CheckResult(
                "env_file",
                "FAIL",
                f"Refusing symlink environment file: {env_path}",
                "Replace symlink with a regular 0600 file owned by the service user.",
            ),
            {},
        )
    if not env_path.is_file():
        return (
            CheckResult(
                "env_file",
                "FAIL",
                f"Environment file not found: {env_path}",
                "Run `agy-bot setup` or pass `--env-file /path/to/.env`.",
            ),
            {},
        )
    text, err, mode = _safe_read_regular_file(env_path)
    if err is not None or text is None:
        return (
            CheckResult(
                "env_file",
                "FAIL",
                f"Cannot read environment file {env_path}: {err}",
                "Check file ownership, symlink status, and read permissions.",
            ),
            {},
        )
    cfg = _parse_env_text(text)
    if mode & (stat.S_IRWXG | stat.S_IRWXO):
        if fix:
            ok, new_mode, reason = _safe_tighten_file_mode_0600(env_path)
            if ok:
                return (
                    CheckResult(
                        "env_file",
                        "PASS",
                        f"Readable .env at {env_path} (auto-fixed permission -> 0o600, was {oct(mode)})",
                    ),
                    cfg,
                )
            return (
                CheckResult(
                    "env_file",
                    "FAIL" if "symlink" in reason else "WARN",
                    f"Found {env_path} with permissions {oct(mode)}, auto-fix chmod 0o600 failed: {reason}",
                    f"Restrict permissions on a regular file with: chmod 600 {env_path}",
                ),
                cfg,
            )
        return (
            CheckResult(
                "env_file",
                "WARN",
                f"Found {env_path}, but permissions {oct(mode)} are group/world accessible",
                f"Restrict permissions with: chmod 600 {env_path}",
            ),
            cfg,
        )
    return CheckResult("env_file", "PASS", f"Readable .env at {env_path} (mode {oct(mode)})"), cfg


def _check_bot_token(cfg: Dict[str, str], env_present: bool) -> Tuple[CheckResult, str]:
    token = (cfg.get("AGY_TG_BOT_TOKEN") or os.environ.get("AGY_TG_BOT_TOKEN") or "").strip()
    if not token:
        return (
            CheckResult(
                "bot_token",
                "FAIL",
                "AGY_TG_BOT_TOKEN is empty or missing",
                "Set AGY_TG_BOT_TOKEN from Telegram BotFather in your .env file.",
            ),
            "",
        )
    if _is_placeholder_value(token):
        return (
            CheckResult(
                "bot_token",
                "FAIL",
                "AGY_TG_BOT_TOKEN is still a placeholder value",
                "Replace AGY_TG_BOT_TOKEN with a real Telegram bot token from Telegram BotFather.",
            ),
            "",
        )
    if not _BOT_TOKEN_RE.match(token):
        return (
            CheckResult(
                "bot_token",
                "FAIL",
                f"AGY_TG_BOT_TOKEN format looks invalid (len={len(token)})",
                "Expected BotFather format `<digits>:<secret>`.",
            ),
            "",
        )
    src = "env-file" if env_present and cfg.get("AGY_TG_BOT_TOKEN") else "environment"
    return CheckResult("bot_token", "PASS", f"AGY_TG_BOT_TOKEN configured via {src} (len={len(token)})"), token


def _check_allowed_chats(cfg: Dict[str, str]) -> CheckResult:
    raw = (cfg.get("AGY_TG_ALLOWED_CHATS") or os.environ.get("AGY_TG_ALLOWED_CHATS") or "").strip()
    if not raw:
        return CheckResult(
            "allowed_chats",
            "FAIL",
            "AGY_TG_ALLOWED_CHATS is empty (fail-closed auth would reject all chats)",
            "Set AGY_TG_ALLOWED_CHATS to one or more comma-separated Telegram chat/user IDs.",
        )
    items = [part.strip() for part in raw.split(",") if part.strip()]
    if not items:
        return CheckResult(
            "allowed_chats",
            "FAIL",
            "AGY_TG_ALLOWED_CHATS contains no valid entries",
            "Provide comma-separated integer Telegram chat IDs.",
        )
    parsed: List[int] = []
    for item in items:
        try:
            parsed.append(int(item))
        except ValueError:
            return CheckResult(
                "allowed_chats",
                "FAIL",
                f"AGY_TG_ALLOWED_CHATS contains non-integer value: {item!r}",
                "Use numeric Telegram chat/user IDs (e.g. -1001234567890 or 123456789).",
            )
    if parsed == [123456789]:
        return CheckResult(
            "allowed_chats",
            "WARN",
            "AGY_TG_ALLOWED_CHATS is still set to template example ID `123456789`",
            "Update AGY_TG_ALLOWED_CHATS with your real Telegram user or group chat ID.",
        )
    return CheckResult("allowed_chats", "PASS", f"AGY_TG_ALLOWED_CHATS configured ({len(parsed)} chat ID(s))")


def _check_dir_permissions(cfg: Dict[str, str], fix: bool = False) -> CheckResult:
    raw_workdir = (cfg.get("AGY_TG_WORKDIR") or os.environ.get("AGY_TG_WORKDIR") or "$HOME/agy-workspace").strip()
    raw_state = (
        cfg.get("AGY_TG_STATE_FILE") or os.environ.get("AGY_TG_STATE_FILE") or "$HOME/.agy-tg-bridge-state.json"
    ).strip()
    raw_lock = (cfg.get("AGY_TG_LOCK_DIR") or os.environ.get("AGY_TG_LOCK_DIR") or tempfile.gettempdir()).strip()

    targets = (
        ("workdir", _expand_path(raw_workdir)),
        ("state_dir", _expand_path(raw_state).parent),
        ("lock_dir", _expand_path(raw_lock)),
    )
    failures: List[str] = []
    checked: List[str] = []
    created: List[str] = []
    for label, path in targets:
        ok, _probe, reason = _dir_writable_readonly(path)
        if ok and fix and not path.exists():
            try:
                path.mkdir(parents=True, exist_ok=True)
                ok, _probe, reason = _dir_writable_readonly(path)
                if ok:
                    created.append(f"{label}={path}")
            except OSError as exc:
                ok = False
                reason = f"auto-create failed: {type(exc).__name__}"
        if not ok:
            failures.append(f"{label}={path} ({reason})")
        else:
            checked.append(f"{label}={path}")
    if failures:
        return CheckResult(
            "dir_permissions",
            "FAIL",
            f"Directory permission check failed: {'; '.join(failures)}",
            "Ensure target directories (or their parent directories) exist and are writable.",
        )
    if created:
        return CheckResult(
            "dir_permissions",
            "PASS",
            f"Writable runtime paths verified ({', '.join(checked)}; auto-created {', '.join(created)})",
        )
    return CheckResult("dir_permissions", "PASS", f"Writable runtime paths verified ({', '.join(checked)})")


def _check_telegram_online(
    token: str,
    http_get: Optional[Callable[..., Any]] = None,
) -> CheckResult:
    if not token:
        return CheckResult(
            "telegram_online",
            "FAIL",
            "Skipped Telegram getMe check because AGY_TG_BOT_TOKEN is missing or invalid",
            "Configure a valid AGY_TG_BOT_TOKEN first.",
        )
    try:
        getter = http_get
        if getter is None:
            import requests

            getter = requests.get
        resp = getter(f"https://api.telegram.org/bot{token}/getMe", timeout=8)
        status_code = getattr(resp, "status_code", 0)
        payload = resp.json() if hasattr(resp, "json") else {}
        if status_code == 200 and isinstance(payload, dict) and payload.get("ok"):
            bot_info = payload.get("result") or {}
            username = bot_info.get("username") or "unknown"
            bot_id = bot_info.get("id") or "?"
            return CheckResult(
                "telegram_online",
                "PASS",
                f"Telegram getMe succeeded: @{username} (id={bot_id})",
            )
        desc = payload.get("description") if isinstance(payload, dict) else ""
        return CheckResult(
            "telegram_online",
            "FAIL",
            f"Telegram getMe failed (HTTP {status_code}{': ' + desc if desc else ''})",
            "Verify AGY_TG_BOT_TOKEN and outbound HTTPS connectivity to api.telegram.org.",
        )
    except Exception as exc:
        # Never embed URL (which contains token) in error message
        return CheckResult(
            "telegram_online",
            "FAIL",
            f"Telegram getMe request error: {type(exc).__name__}",
            "Verify network connectivity to api.telegram.org.",
        )


def _check_gateways(cfg: Dict[str, str]) -> CheckResult:
    """Validate optional multi-gateway configuration without leaking credentials."""
    gw_file = (cfg.get("AGY_TG_GATEWAYS_FILE") or os.environ.get("AGY_TG_GATEWAYS_FILE") or "").strip()
    gw_json = (cfg.get("AGY_TG_GATEWAYS_JSON") or os.environ.get("AGY_TG_GATEWAYS_JSON") or "").strip()

    try:
        try:
            import gateway_adapter
        except ImportError:
            from bridge import gateway_adapter
    except Exception as exc:
        return CheckResult(
            "gateways",
            "WARN",
            f"gateway_adapter unavailable ({type(exc).__name__})",
            "Ensure bridge/gateway_adapter.py is present.",
        )

    default_file = gateway_adapter.default_gateways_file_path()
    if not gw_file and not gw_json and not default_file.is_file():
        return CheckResult("gateways", "PASS", "No external gateways configured (Google native mode)")

    if gw_file and not gw_json:
        expanded = _expand_path(gw_file)
        if not expanded.is_file():
            return CheckResult(
                "gateways",
                "WARN",
                f"AGY_TG_GATEWAYS_FILE does not exist: {expanded}",
                "Create the gateways JSON file or unset AGY_TG_GATEWAYS_FILE.",
            )

    ok, gw_map, errors, src_desc = gateway_adapter.validate_gateways_config(
        gateways_file=gw_file or None,
        gateways_json=gw_json or None,
    )
    if not ok:
        return CheckResult(
            "gateways",
            "FAIL",
            f"Gateway configuration invalid ({src_desc or 'config'}): {'; '.join(errors)}",
            "Fix JSON syntax and required gateway fields (id, base_url, dialect).",
        )

    enabled = [gw for gw in gw_map.values() if gw.enabled]
    if not gw_map:
        return CheckResult("gateways", "PASS", f"Gateways config readable ({src_desc}); 0 gateways defined")

    placeholder_gws = [
        gw.id for gw in enabled if gw.api_key and _is_placeholder_value(gw.api_key)
    ]
    if placeholder_gws:
        return CheckResult(
            "gateways",
            "WARN",
            f"Gateways config loaded ({len(enabled)}/{len(gw_map)} enabled), placeholder api_key on: {', '.join(placeholder_gws)}",
            "Replace placeholder api_key with api_key_env or api_key_cmd.",
        )

    summary_items = [f"{gw.id}({gw.dialect})" for gw in enabled]
    return CheckResult(
        "gateways",
        "PASS",
        f"Gateways config valid ({len(enabled)}/{len(gw_map)} enabled: {', '.join(summary_items) or 'none'})",
    )


def _check_studio(cfg: Dict[str, str]) -> CheckResult:
    """Inspect AGY Studio sidecar dependency (`aiohttp`), auth mode, and WebUI dist readiness."""
    aiohttp_ok = _probe_optional_module("aiohttp")
    raw_auth_mode = (cfg.get("AGY_STUDIO_AUTH_MODE") or os.environ.get("AGY_STUDIO_AUTH_MODE") or "").strip().lower()
    raw_port = (cfg.get("AGY_STUDIO_PORT") or os.environ.get("AGY_STUDIO_PORT") or "").strip()
    raw_dist = (cfg.get("AGY_STUDIO_DIST_DIR") or os.environ.get("AGY_STUDIO_DIST_DIR") or "").strip()
    raw_pub = (cfg.get("AGY_STUDIO_PUBLIC_URL") or os.environ.get("AGY_STUDIO_PUBLIC_URL") or "").strip()
    studio_configured = bool(raw_auth_mode or raw_port or raw_dist or (raw_pub and not _is_placeholder_value(raw_pub)))

    if raw_auth_mode and raw_auth_mode not in VALID_STUDIO_AUTH_MODES:
        safe_mode = re.sub(r"[^A-Za-z0-9_.-]", "?", raw_auth_mode)[:32]
        return CheckResult(
            "studio",
            "FAIL",
            f"Invalid AGY_STUDIO_AUTH_MODE '{safe_mode}' (expected password|legacy)",
            "Set AGY_STUDIO_AUTH_MODE=password (recommended) or legacy.",
        )

    dist_dir = _expand_path(raw_dist) if raw_dist else (REPO_ROOT_DIR / "webui" / "dist")
    dist_ready = (dist_dir / "index.html").is_file()
    aio_str = "installed" if aiohttp_ok else "missing"
    dist_str = "ready" if dist_ready else "not built"

    if studio_configured:
        if not aiohttp_ok:
            return CheckResult(
                "studio",
                "FAIL",
                f"Studio configured but aiohttp is missing (aiohttp={aio_str}, webui_dist={dist_str})",
                "Install Studio dependencies via: pip install '.[studio]' (or pip install 'aiohttp>=3.9,<4.0').",
            )
        if not dist_ready:
            return CheckResult(
                "studio",
                "WARN",
                f"Studio configured with aiohttp={aio_str}, but WebUI dist missing at {dist_dir}",
                "Build WebUI via: cd webui && npm ci && npm run build",
            )
        return CheckResult(
            "studio",
            "PASS",
            f"Studio ready (aiohttp={aio_str}, webui_dist={dist_str}, auth_mode={raw_auth_mode or 'password'})",
        )

    return CheckResult(
        "studio",
        "PASS",
        f"Studio optional (not explicitly configured; aiohttp={aio_str}, webui_dist={dist_str})",
    )


def _check_browser_hub(cfg: Dict[str, str]) -> CheckResult:
    """Validate `BROWSER_HUB_GOOGLE_POLICY` fail-closed without importing browser automation libraries."""
    if "BROWSER_HUB_GOOGLE_POLICY" in cfg:
        raw_policy = cfg["BROWSER_HUB_GOOGLE_POLICY"]
    elif "BROWSER_HUB_GOOGLE_POLICY" in os.environ:
        raw_policy = os.environ["BROWSER_HUB_GOOGLE_POLICY"]
    elif "AGY_LIVE_BROWSER_GOOGLE_POLICY" in cfg:
        raw_policy = cfg["AGY_LIVE_BROWSER_GOOGLE_POLICY"]
    elif "AGY_LIVE_BROWSER_GOOGLE_POLICY" in os.environ:
        raw_policy = os.environ["AGY_LIVE_BROWSER_GOOGLE_POLICY"]
    else:
        raw_policy = ""

    if raw_policy == "":
        effective_policy = "dedicated_only"
        src = "default"
    else:
        norm = raw_policy.strip().lower()
        if norm not in VALID_GOOGLE_POLICIES:
            safe_val = re.sub(r"[^A-Za-z0-9_.-]", "?", norm or "<blank>")[:32]
            return CheckResult(
                "browser_hub",
                "FAIL",
                f"Invalid BROWSER_HUB_GOOGLE_POLICY '{safe_val}' (fail-closed)",
                f"Set BROWSER_HUB_GOOGLE_POLICY to one of: {', '.join(VALID_GOOGLE_POLICIES)}",
            )
        effective_policy = norm
        src = "configured"

    pkg_present = (REPO_ROOT_DIR / "browser_hub" / "__init__.py").is_file() or _probe_optional_module("browser_hub")
    return CheckResult(
        "browser_hub",
        "PASS",
        f"google_policy={effective_policy} ({src}; browser_hub={'available' if pkg_present else 'external'})",
    )


def _cfg_or_env(cfg: Dict[str, str], key: str) -> str:
    if key in cfg:
        return (cfg.get(key) or "").strip()
    return (os.environ.get(key) or "").strip()


def _check_channels(cfg: Dict[str, str]) -> CheckResult:
    """Report optional IM deps (`aiohttp`, `lark-oapi`) and validate configured channels without leaking secrets."""
    aiohttp_ok = _probe_optional_module("aiohttp")
    lark_ok = _probe_optional_module("lark_oapi")
    aio_str = "installed" if aiohttp_ok else "missing"
    lark_str = "installed" if lark_ok else "missing"
    dep_summary = f"deps: aiohttp={aio_str}, lark-oapi={lark_str}"

    configured_channels: List[str] = []
    missing_aiohttp_for: List[str] = []
    warnings: List[str] = []
    failures: List[str] = []

    # 1. Inspect optional AGY_CHANNEL_MANAGER_CONFIG JSON file (anti-symlink, zero secret leakage)
    raw_cfg_path = _cfg_or_env(cfg, "AGY_CHANNEL_MANAGER_CONFIG")
    if raw_cfg_path and not _is_placeholder_value(raw_cfg_path):
        cfg_path = _expand_path(raw_cfg_path)
        text, err, _mode = _safe_read_regular_file(cfg_path, max_bytes=CHANNEL_CONFIG_MAX_BYTES)
        if err is not None or text is None:
            failures.append(f"AGY_CHANNEL_MANAGER_CONFIG unreadable ({err})")
        else:
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError as exc:
                failures.append(f"channel config JSON invalid (line {exc.lineno}, column {exc.colno})")
                parsed = None
            if parsed is not None:
                if not isinstance(parsed, dict) or not isinstance(parsed.get("channels"), dict):
                    failures.append("channel config must define a JSON object with a 'channels' object")
                else:
                    for ch_id, entry in parsed["channels"].items():
                        if not isinstance(entry, dict):
                            failures.append(f"channel '{ch_id}' entry must be an object")
                            continue
                        if entry.get("enabled", True) is False:
                            continue
                        ctype = str(entry.get("type") or "").strip().lower()
                        if ctype not in SUPPORTED_CHANNEL_TYPES:
                            safe_ct = re.sub(r"[^A-Za-z0-9_.-]", "?", ctype)[:24]
                            failures.append(f"channel '{ch_id}' has unsupported type '{safe_ct}'")
                            continue
                        configured_channels.append(f"{ch_id}({ctype})")
                        if ctype in AIOHTTP_CHANNEL_TYPES and not aiohttp_ok:
                            missing_aiohttp_for.append(ctype)
                        if ctype == "feishu" and not lark_ok:
                            fmode = str(entry.get("mode") or "auto").strip().lower()
                            if fmode == "ws":
                                failures.append("feishu ws channel requires lark-oapi")
                            else:
                                warnings.append("feishu configured without lark-oapi (webhook fallback only)")

    # 2. Inspect env-var based channel declarations (ignoring placeholder values from .env.example)
    for ctype, req_keys, opt_keys in _CHANNEL_ENV_GROUPS:
        req_set = [k for k in req_keys if not _is_placeholder_value(_cfg_or_env(cfg, k))]
        opt_set = [k for k in opt_keys if not _is_placeholder_value(_cfg_or_env(cfg, k))]
        if not req_set and not opt_set:
            continue

        # Channel has at least one non-placeholder value set -> validate completeness
        if ctype == "weixin":
            has_tok = "AGY_CHANNEL_WEIXIN_BOT_TOKEN" in req_set
            has_file = "AGY_CHANNEL_WEIXIN_TOKEN_FILE" in opt_set
            if not (has_tok or has_file):
                failures.append("weixin configured without bot_token or token_file")
                continue
        elif ctype == "feishu":
            has_app_pair = len(req_set) == len(req_keys)
            has_enc = "AGY_CHANNEL_FEISHU_ENCRYPT_KEY" in opt_set
            has_hook = "AGY_CHANNEL_FEISHU_WEBHOOK_URL" in opt_set
            if req_set and not has_app_pair:
                failures.append("feishu requires both AGY_CHANNEL_FEISHU_APP_ID and AGY_CHANNEL_FEISHU_APP_SECRET")
                continue
            if not (has_app_pair or has_enc or has_hook):
                failures.append("feishu configured without app_id/app_secret, encrypt_key, or webhook_url")
                continue
        else:
            missing_req = [k for k in req_keys if k not in req_set]
            if missing_req:
                failures.append(f"{ctype} missing required env var(s): {', '.join(missing_req)}")
                continue

        configured_channels.append(ctype)
        if ctype in AIOHTTP_CHANNEL_TYPES and not aiohttp_ok:
            missing_aiohttp_for.append(ctype)
        if ctype == "feishu" and not lark_ok:
            fmode = _cfg_or_env(cfg, "AGY_CHANNEL_FEISHU_MODE").lower()
            if fmode == "ws":
                failures.append("feishu mode=ws requires lark-oapi")
            else:
                warnings.append("feishu configured without lark-oapi (webhook fallback only)")

    if missing_aiohttp_for:
        unique_ws = sorted(set(missing_aiohttp_for))
        failures.append(f"WS channel(s) ({', '.join(unique_ws)}) require aiohttp")

    if failures:
        return CheckResult(
            "channels",
            "FAIL",
            f"Channel validation failed ({'; '.join(failures)}; {dep_summary})",
            "Install optional extras via `pip install '.[channels]'` / `pip install '.[feishu]'` and fix channel config.",
        )

    if warnings:
        return CheckResult(
            "channels",
            "WARN",
            f"Channels configured ({', '.join(configured_channels)}); {'; '.join(warnings)} ({dep_summary})",
            "Install `pip install '.[feishu]'` for native Feishu WebSocket mode.",
        )

    if configured_channels:
        return CheckResult(
            "channels",
            "PASS",
            f"Configured IM channel(s) valid: {', '.join(configured_channels)} ({dep_summary})",
        )

    return CheckResult(
        "channels",
        "PASS",
        f"No extra IM channels configured ({dep_summary})",
    )


def run_doctor(
    *,
    env_file: Optional[Path] = None,
    online: bool = False,
    fix: bool = False,
    http_get: Optional[Callable[..., Any]] = None,
) -> Tuple[int, Dict[str, Any]]:
    """Run all diagnostic checks and return `(exit_code, report_dict)`."""
    resolved_env = _resolve_env_file(env_file)
    checks: List[CheckResult] = [
        _check_python_version(),
        _check_dependencies(),
    ]
    env_res, cfg = _check_env_file(resolved_env, fix=fix)
    checks.append(env_res)

    driver_res, active_driver = _check_agent_driver(cfg)
    checks.append(driver_res)
    if active_driver == "pi":
        checks.append(_check_pi_cli(cfg))
        checks.append(_check_pi_models(cfg))
    elif active_driver == "codex":
        checks.append(_check_codex_cli(cfg))
    elif active_driver == "agy":
        checks.append(_check_agy_cli(cfg))

    tok_res, valid_token = _check_bot_token(cfg, env_present=resolved_env.is_file() and not os.path.islink(resolved_env))
    checks.append(tok_res)
    checks.append(_check_allowed_chats(cfg))
    checks.append(_check_dir_permissions(cfg, fix=fix))
    checks.append(_check_gateways(cfg))
    checks.append(_check_studio(cfg))
    checks.append(_check_browser_hub(cfg))
    checks.append(_check_channels(cfg))
    if online:
        checks.append(_check_telegram_online(valid_token, http_get=http_get))

    pass_cnt = sum(1 for c in checks if c.status == "PASS")
    warn_cnt = sum(1 for c in checks if c.status == "WARN")
    fail_cnt = sum(1 for c in checks if c.status == "FAIL")
    overall = "fail" if fail_cnt > 0 else ("warn" if warn_cnt > 0 else "ok")
    report: Dict[str, Any] = {
        "status": overall,
        "env_file": str(resolved_env),
        "driver": active_driver or "invalid",
        "online_checked": bool(online),
        "fix_mode": bool(fix),
        "summary": {
            "pass": pass_cnt,
            "warn": warn_cnt,
            "fail": fail_cnt,
            "total": len(checks),
        },
        "checks": [c.to_dict() for c in checks],
    }
    return (1 if fail_cnt > 0 else 0), report


def _render_doctor_text(report: Dict[str, Any]) -> str:
    lines = [
        f"agy-bot doctor (env: {report['env_file']}, driver: {report.get('driver', 'agy')}, online: {'yes' if report['online_checked'] else 'no'})",
        "-" * 60,
    ]
    for chk in report["checks"]:
        lines.append(f"[{chk['status']}] {chk['name']}: {chk['message']}")
        if chk["hint"] and chk["status"] != "PASS":
            lines.append(f"       hint: {chk['hint']}")
    s = report["summary"]
    lines.append("-" * 60)
    lines.append(f"Summary: {s['pass']} PASS, {s['warn']} WARN, {s['fail']} FAIL (overall={report['status']})")
    return "\n".join(lines)


def _load_env_template() -> str:
    tmpl_path = BRIDGE_PKG_DIR / ".env.example"
    if tmpl_path.is_file():
        return tmpl_path.read_text(encoding="utf-8")
    return _FALLBACK_ENV_TEMPLATE


def _render_env_content(
    template: str,
    *,
    bot_token: Optional[str] = None,
    allowed_chats: Optional[str] = None,
    workdir: Optional[str] = None,
    extra_overrides: Optional[Dict[str, str]] = None,
) -> str:
    overrides: Dict[str, str] = {}
    if bot_token is not None and bot_token.strip():
        overrides["AGY_TG_BOT_TOKEN"] = bot_token.strip()
    if allowed_chats is not None and allowed_chats.strip():
        overrides["AGY_TG_ALLOWED_CHATS"] = allowed_chats.strip()
    if workdir is not None and workdir.strip():
        overrides["AGY_TG_WORKDIR"] = workdir.strip()
    if extra_overrides:
        for k, v in extra_overrides.items():
            if v is not None and str(v).strip():
                overrides[k] = str(v).strip()

    for key, val in overrides.items():
        if _CONTROL_CHAR_RE.search(key) or _CONTROL_CHAR_RE.search(val):
            raise ValueError(f"Control character rejected in env assignment for {key}")

    if not overrides:
        return template

    lines = template.splitlines()
    seen: set[str] = set()
    out_lines: List[str] = []
    for line in lines:
        stripped = line.strip()
        if stripped and not stripped.startswith("#") and "=" in stripped:
            key = stripped.split("=", 1)[0].strip()
            if key in overrides:
                out_lines.append(f"{key}={overrides[key]}")
                seen.add(key)
                continue
        out_lines.append(line)
    for key, val in overrides.items():
        if key not in seen:
            out_lines.append(f"{key}={val}")
    return "\n".join(out_lines) + "\n"


_BOT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
_VALID_BOT_ROLES = ("coordinator", "worker", "peer")


def _parse_bot_team_spec(
    *,
    bots: Optional[str],
    team: bool,
    roles: Optional[str],
) -> Tuple[bool, List[Tuple[str, str]], Optional[str]]:
    """Parse `--bots` / `--team` / `--roles` into `(is_team, [(name, role), ...], err)`."""
    raw_bots = (bots or "").strip()
    is_team = bool(raw_bots or team)
    if not is_team:
        if roles and roles.strip():
            role_val = roles.strip().lower()
            if role_val not in _VALID_BOT_ROLES:
                return False, [], f"Invalid role {role_val!r}; expected one of {', '.join(_VALID_BOT_ROLES)}"
            return False, [("main", role_val)], None
        return False, [("main", "")], None

    names = [part.strip() for part in raw_bots.split(",") if part.strip()] if raw_bots else ["main", "dev", "qa"]
    if not names:
        return True, [], "Bot list in --bots must not be empty"

    seen_names: set[str] = set()
    for n in names:
        if not _BOT_NAME_RE.match(n):
            return True, [], f"Invalid bot name {n!r}; use 1-32 chars of [A-Za-z0-9_-]"
        low = n.lower()
        if low in seen_names:
            return True, [], f"Duplicate bot name {n!r} in --bots"
        seen_names.add(low)

    parsed_roles: List[str] = []
    if roles and roles.strip():
        parsed_roles = [r.strip().lower() for r in roles.split(",") if r.strip()]
        for r in parsed_roles:
            if r not in _VALID_BOT_ROLES:
                return True, [], f"Invalid role {r!r}; expected one of {', '.join(_VALID_BOT_ROLES)}"
        if len(parsed_roles) not in (1, len(names)):
            return True, [], f"--roles count ({len(parsed_roles)}) must be 1 or match --bots count ({len(names)})"

    specs: List[Tuple[str, str]] = []
    for idx, n in enumerate(names):
        if parsed_roles:
            role_val = parsed_roles[0] if len(parsed_roles) == 1 else parsed_roles[idx]
        else:
            role_val = "coordinator" if idx == 0 else "worker"
        specs.append((n, role_val))
    return True, specs, None


def _parse_channels_list(raw_channels: Optional[str]) -> Tuple[List[str], Optional[str]]:
    if raw_channels is None or not raw_channels.strip():
        return [], None
    items = [part.strip().lower() for part in raw_channels.split(",") if part.strip()]
    if not items:
        return [], "Channel list in --channels must not be empty"
    out: List[str] = []
    seen: set[str] = set()
    for ch in items:
        if ch not in SUPPORTED_CHANNEL_TYPES:
            return [], f"Invalid channel {ch!r}; expected one of {', '.join(SUPPORTED_CHANNEL_TYPES)}"
        if ch not in seen:
            seen.add(ch)
            out.append(ch)
    return out, None


def _render_systemd_unit(
    *,
    unit_desc: str,
    dest_dir: Path,
    env_path: Path,
    python_bin: Path,
) -> str:
    bridge_script = dest_dir / "bridge.py"
    return (
        "[Unit]\n"
        f"Description=Antigravity CLI Telegram Bridge ({unit_desc})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=simple\n"
        f"Environment=AGY_TG_ENV_FILE={env_path}\n"
        "Environment=AGY_CLI_DISABLE_AUTO_UPDATE=1\n"
        f"EnvironmentFile={env_path}\n"
        f"WorkingDirectory={dest_dir}\n"
        f"ExecStart={python_bin} {bridge_script}\n"
        "Restart=on-failure\n"
        "RestartSec=5\n"
        "KillMode=mixed\n"
        "TimeoutStopSec=90\n"
        "NoNewPrivileges=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def _copy_if_needed(src: Path, dst: Path) -> str:
    if os.path.islink(dst):
        raise PermissionError(f"Refusing to overwrite symlink runtime file: {dst}")
    if src.resolve() == dst.resolve():
        return "skipped_same"
    existed = dst.is_file()
    shutil.copy2(src, dst)
    if src.stat().st_mode & stat.S_IXUSR:
        dst.chmod(dst.stat().st_mode | stat.S_IXUSR)
    return "updated" if existed else "copied"


def run_setup(
    *,
    target_dir: Optional[Path] = None,
    non_interactive: bool = False,
    force: bool = False,
    check_only: bool = False,
    bot_token: Optional[str] = None,
    allowed_chats: Optional[str] = None,
    workdir: Optional[str] = None,
    bots: Optional[str] = None,
    team: bool = False,
    roles: Optional[str] = None,
    fallback_models: Optional[str] = None,
    bus_dir: Optional[str] = None,
    systemd_out: Optional[Path] = None,
    driver: Optional[str] = None,
    pi_model: Optional[str] = None,
    pi_agent_dir: Optional[str] = None,
    google_policy: Optional[str] = None,
    channels: Optional[str] = None,
    channel_config: Optional[str] = None,
    input_fn: Callable[[str], str] = input,
) -> Tuple[int, Dict[str, Any]]:
    """Bootstrap runtime directory with `bridge/*.py`, single/multi-bot `.env*`, and optional systemd units."""
    # Validate all string inputs against CR/LF/NUL control-character injection up front
    input_checks: Tuple[Tuple[str, Optional[str]], ...] = (
        ("--target-dir", str(target_dir) if target_dir is not None else None),
        ("--bot-token", bot_token),
        ("--allowed-chats", allowed_chats),
        ("--workdir", workdir),
        ("--bots", bots),
        ("--roles", roles),
        ("--fallback-models", fallback_models),
        ("--bus-dir", bus_dir),
        ("--systemd-out", str(systemd_out) if systemd_out is not None else None),
        ("--driver", driver),
        ("--pi-model", pi_model),
        ("--pi-agent-dir", pi_agent_dir),
        ("--google-policy", google_policy),
        ("--channels", channels),
        ("--channel-config", channel_config),
    )
    dest_dir = _expand_path(str(target_dir)) if target_dir is not None else (Path.home() / "agy-tg-bridge")

    for label, val in input_checks:
        ctrl_err = _validate_no_control_chars(label, val)
        if ctrl_err:
            return 1, {"status": "error", "target_dir": str(dest_dir), "error": ctrl_err}

    # Strict --driver agy|pi whitelist
    effective_driver = "agy"
    if driver is not None:
        norm_driver = driver.strip().lower()
        if norm_driver not in VALID_AGENT_DRIVERS:
            return 1, {
                "status": "error",
                "target_dir": str(dest_dir),
                "error": f"Invalid --driver {driver!r}; expected one of {', '.join(VALID_AGENT_DRIVERS)}",
            }
        effective_driver = norm_driver

    pi_model_err = _validate_pi_model_value(pi_model)
    if pi_model_err:
        return 1, {"status": "error", "target_dir": str(dest_dir), "error": pi_model_err}

    effective_google_policy: Optional[str] = None
    if google_policy is not None and google_policy.strip():
        norm_gp = google_policy.strip().lower()
        if norm_gp not in VALID_GOOGLE_POLICIES:
            return 1, {
                "status": "error",
                "target_dir": str(dest_dir),
                "error": f"Invalid --google-policy {google_policy!r}; expected one of {', '.join(VALID_GOOGLE_POLICIES)}",
            }
        effective_google_policy = norm_gp

    parsed_channels, ch_err = _parse_channels_list(channels)
    if ch_err:
        return 1, {"status": "error", "target_dir": str(dest_dir), "error": ch_err}

    is_team, bot_specs, spec_err = _parse_bot_team_spec(bots=bots, team=team, roles=roles)
    if spec_err:
        return 1, {
            "status": "error",
            "target_dir": str(dest_dir),
            "error": spec_err,
        }

    missing_sources = [name for name in RUNTIME_BRIDGE_FILES if not (BRIDGE_PKG_DIR / name).is_file()]
    if missing_sources:
        return 1, {
            "status": "error",
            "target_dir": str(dest_dir),
            "error": f"Missing source bridge file(s) in {BRIDGE_PKG_DIR}: {', '.join(missing_sources)}",
        }

    primary_is_default_env = (not is_team) or (bot_specs[0][0].lower() == "main")
    primary_env_name = ".env" if primary_is_default_env else f".env.{bot_specs[0][0]}"
    primary_env_path = dest_dir / primary_env_name
    primary_env_exists = primary_env_path.is_file() and not os.path.islink(primary_env_path)
    will_write_primary = (not primary_env_exists) or force

    if will_write_primary and not non_interactive and not check_only and sys.stdin.isatty():
        if not bot_token:
            entered = input_fn("Telegram BOT_TOKEN (leave blank to keep placeholder): ").strip()
            if entered:
                ctrl_err = _validate_no_control_chars("BOT_TOKEN", entered)
                if ctrl_err:
                    return 1, {"status": "error", "target_dir": str(dest_dir), "error": ctrl_err}
                bot_token = entered
        if not allowed_chats:
            entered = input_fn("Allowed Telegram chat IDs (comma-separated, blank for placeholder): ").strip()
            if entered:
                ctrl_err = _validate_no_control_chars("ALLOWED_CHATS", entered)
                if ctrl_err:
                    return 1, {"status": "error", "target_dir": str(dest_dir), "error": ctrl_err}
                allowed_chats = entered
        if not workdir:
            entered = input_fn("Workspace directory [default: $HOME/agy-workspace]: ").strip()
            if entered:
                ctrl_err = _validate_no_control_chars("WORKDIR", entered)
                if ctrl_err:
                    return 1, {"status": "error", "target_dir": str(dest_dir), "error": ctrl_err}
                workdir = entered

    resolved_bus_dir = (bus_dir or "").strip() or (
        "$HOME/.gemini/antigravity-cli/bot-bus" if is_team else ""
    )
    resolved_fb = (fallback_models or "").strip()
    systemd_dir = _expand_path(str(systemd_out)) if systemd_out is not None else None
    python_bin = dest_dir / "venv" / "bin" / "python"

    pi_models_dir: Optional[Path] = None
    pi_models_path: Optional[Path] = None
    if effective_driver == "pi":
        pi_models_dir = _expand_path(pi_agent_dir) if (pi_agent_dir and pi_agent_dir.strip()) else (Path.home() / ".pi" / "agent")
        pi_models_path = pi_models_dir / "models.json"

    # Build per-bot target plan
    bot_plan: List[Dict[str, Any]] = []
    for idx, (bname, brole) in enumerate(bot_specs):
        use_root_env = (idx == 0 and primary_is_default_env)
        env_filename = ".env" if use_root_env else f".env.{bname}"
        epath = dest_dir / env_filename
        unit_name = "agy-tg-bridge.service" if use_root_env else f"agy-tg-bridge-{bname}.service"
        upath = (systemd_dir / unit_name) if systemd_dir is not None else None

        overrides: Dict[str, str] = {}
        if driver is not None:
            overrides["AGY_AGENT_DRIVER"] = effective_driver
        if effective_driver == "pi":
            overrides["AGY_AGENT_DRIVER"] = "pi"
            if pi_model and pi_model.strip():
                overrides["PI_MODEL"] = pi_model.strip()
            if pi_agent_dir and pi_agent_dir.strip():
                overrides["PI_CODING_AGENT_DIR"] = pi_agent_dir.strip()
        if effective_google_policy is not None:
            overrides["BROWSER_HUB_GOOGLE_POLICY"] = effective_google_policy
        if channel_config and channel_config.strip():
            overrides["AGY_CHANNEL_MANAGER_CONFIG"] = channel_config.strip()
        if is_team or brole:
            overrides["AGY_TG_BOT_ROLE"] = brole or "coordinator"
            overrides["AGY_TG_BOT_HANDLE"] = f"@{bname}_bot"
        if is_team:
            overrides["AGY_TG_STATE_FILE"] = (
                "$HOME/.agy-tg-bridge-state.json"
                if use_root_env
                else f"$HOME/.agy-tg-bridge-{bname}-state.json"
            )
            overrides["AGY_TG_RELOAD_FILE"] = (
                "/tmp/agy_bridge_reload" if use_root_env else f"/tmp/agy_bridge_{bname}_reload"
            )
        if resolved_bus_dir:
            overrides["AGY_BOT_BUS_DIR"] = resolved_bus_dir
        if resolved_fb:
            overrides["AGY_TG_FALLBACK_MODELS"] = resolved_fb

        tok_for_bot = (
            bot_token
            if idx == 0
            else f"1234567890:REPLACE_WITH_{bname.upper()}_BOT_TOKEN"
        )
        bot_plan.append(
            {
                "name": bname,
                "role": brole or "standalone",
                "env_path": epath,
                "unit_path": upath,
                "token": tok_for_bot,
                "overrides": overrides,
            }
        )

    # Pre-flight symlink checks (catches both live and dangling symlinks fail-closed)
    if os.path.islink(dest_dir):
        return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink target directory: {dest_dir}"}
    if systemd_dir is not None and os.path.islink(systemd_dir):
        return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink systemd directory: {systemd_dir}"}
    if pi_models_dir is not None and os.path.islink(pi_models_dir):
        return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink Pi agent directory: {pi_models_dir}"}
    if pi_models_path is not None and os.path.islink(pi_models_path):
        return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink Pi models.json: {pi_models_path}"}
    for item in bot_plan:
        ep_chk: Path = item["env_path"]
        if os.path.islink(ep_chk):
            return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink .env target: {ep_chk}"}
        up_chk: Optional[Path] = item["unit_path"]
        if up_chk is not None and os.path.islink(up_chk):
            return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink systemd unit target: {up_chk}"}

    file_actions: Dict[str, str] = {}
    if check_only:
        for fname in RUNTIME_BRIDGE_FILES:
            dst = dest_dir / fname
            file_actions[fname] = "would_update" if dst.exists() else "would_copy"

        env_actions: Dict[str, str] = {}
        for item in bot_plan:
            ep = item["env_path"]
            existed = ep.is_file()
            env_actions[str(ep)] = (
                "would_overwrite" if (existed and force) else ("would_preserve" if existed else "would_create")
            )

        systemd_actions: Dict[str, str] = {}
        for item in bot_plan:
            up = item["unit_path"]
            if up is not None:
                existed = up.is_file()
                systemd_actions[str(up)] = (
                    "would_overwrite" if (existed and force) else ("would_preserve" if existed else "would_create")
                )

        res_payload: Dict[str, Any] = {
            "status": "check_only",
            "target_dir": str(dest_dir),
            "driver": effective_driver,
            "env_file": str(primary_env_path),
            "env_action": env_actions[str(primary_env_path)],
            "env_files": env_actions,
            "files": file_actions,
            "team_mode": is_team,
        }
        if pi_models_path is not None:
            res_payload["pi_models_json"] = str(pi_models_path)
            res_payload["pi_models_action"] = "would_preserve" if pi_models_path.is_file() else "would_create"
        if parsed_channels:
            res_payload["channels"] = parsed_channels
        if systemd_actions:
            res_payload["systemd_files"] = systemd_actions
        return 0, res_payload

    dest_dir.mkdir(parents=True, exist_ok=True)
    for fname in RUNTIME_BRIDGE_FILES:
        try:
            file_actions[fname] = _copy_if_needed(BRIDGE_PKG_DIR / fname, dest_dir / fname)
        except OSError as exc:
            return 1, {"status": "error", "target_dir": str(dest_dir), "error": str(exc)}

    template = _load_env_template()
    env_actions = {}
    for item in bot_plan:
        ep = item["env_path"]
        if os.path.islink(ep):
            return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink .env target: {ep}"}
        existed = ep.is_file()
        if (not existed) or force:
            try:
                content = _render_env_content(
                    template,
                    bot_token=item["token"],
                    allowed_chats=allowed_chats,
                    workdir=workdir,
                    extra_overrides=item["overrides"],
                )
                _atomic_write_private_file(ep, content, mode=0o600)
            except (OSError, ValueError) as exc:
                return 1, {"status": "error", "target_dir": str(dest_dir), "error": str(exc)}
            env_actions[str(ep)] = "overwritten" if existed else "created"
        else:
            env_actions[str(ep)] = "preserved"
            try:
                st = os.lstat(ep)
            except OSError as exc:
                return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Cannot stat {ep}: {type(exc).__name__}"}
            if stat.S_ISLNK(st.st_mode):
                return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink .env target: {ep}"}
            if stat.S_IMODE(st.st_mode) & (stat.S_IRWXG | stat.S_IRWXO):
                ok_fix, _new_mode, reason = _safe_tighten_file_mode_0600(ep)
                if not ok_fix:
                    return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Failed to secure {ep}: {reason}"}

    pi_models_action = ""
    if pi_models_path is not None and pi_models_dir is not None:
        if os.path.islink(pi_models_path):
            return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink Pi models.json: {pi_models_path}"}
        if pi_models_path.is_file():
            pi_models_action = "preserved"
        else:
            pi_models_dir.mkdir(parents=True, exist_ok=True)
            skeleton_text = json.dumps(_PI_MODELS_SKELETON, ensure_ascii=False, indent=2) + "\n"
            try:
                _atomic_write_private_file(pi_models_path, skeleton_text, mode=0o600)
            except OSError as exc:
                return 1, {"status": "error", "target_dir": str(dest_dir), "error": str(exc)}
            pi_models_action = "created"

    systemd_actions = {}
    if systemd_dir is not None:
        systemd_dir.mkdir(parents=True, exist_ok=True)
        for item in bot_plan:
            up = item["unit_path"]
            if up is None:
                continue
            if os.path.islink(up):
                return 1, {"status": "error", "target_dir": str(dest_dir), "error": f"Refusing symlink systemd unit target: {up}"}
            existed = up.is_file()
            if (not existed) or force:
                desc = f"{item['name']} · {item['role']}" if is_team else item["name"]
                unit_txt = _render_systemd_unit(
                    unit_desc=desc,
                    dest_dir=dest_dir,
                    env_path=item["env_path"],
                    python_bin=python_bin,
                )
                try:
                    _atomic_write_private_file(up, unit_txt, mode=0o644)
                except OSError as exc:
                    return 1, {"status": "error", "target_dir": str(dest_dir), "error": str(exc)}
                systemd_actions[str(up)] = "overwritten" if existed else "created"
            else:
                systemd_actions[str(up)] = "preserved"

    res_out: Dict[str, Any] = {
        "status": "ok",
        "target_dir": str(dest_dir),
        "driver": effective_driver,
        "env_file": str(primary_env_path),
        "env_action": env_actions[str(primary_env_path)],
        "env_files": env_actions,
        "files": file_actions,
        "team_mode": is_team,
    }
    if pi_models_path is not None:
        res_out["pi_models_json"] = str(pi_models_path)
        res_out["pi_models_action"] = pi_models_action
    if parsed_channels:
        res_out["channels"] = parsed_channels
    if systemd_actions:
        res_out["systemd_files"] = systemd_actions
    return 0, res_out


def _render_setup_text(result: Dict[str, Any]) -> str:
    if result.get("status") == "error":
        return f"[FAIL] setup error: {result.get('error')}"
    prefix = "[CHECK-ONLY] " if result.get("status") == "check_only" else "[OK] "
    driver_name = result.get("driver", "agy")
    lines = [
        f"{prefix}agy-bot setup (driver={driver_name}) -> {result['target_dir']}",
    ]
    env_files = result.get("env_files") or {result["env_file"]: result["env_action"]}
    for epath, act in env_files.items():
        lines.append(f"  .env ({epath}): {act}")
    if result.get("pi_models_json"):
        lines.append(
            f"  pi models.json ({result['pi_models_json']}): {result.get('pi_models_action', 'guided')} "
            "(configure provider env-var / vault command, never plaintext API keys)"
        )
    if result.get("channels"):
        lines.append(f"  channels: {', '.join(result['channels'])}")
    for upath, act in (result.get("systemd_files") or {}).items():
        lines.append(f"  systemd ({upath}): {act}")
    for fname, act in result["files"].items():
        lines.append(f"  {fname}: {act}")
    if result.get("status") == "ok":
        lines.append(f"\nNext: agy-bot doctor --env-file {result['env_file']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agy-bot",
        description="Setup and environment diagnostics CLI for agy-bot Telegram bridge",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    doc_p = sub.add_parser("doctor", help="Run read-only environment & configuration health checks")
    doc_p.add_argument("--env-file", type=Path, default=None, help="Path to .env configuration file")
    doc_p.add_argument("--json", action="store_true", help="Print diagnostic report as JSON")
    doc_p.add_argument(
        "--online",
        action="store_true",
        help="Also verify Telegram BOT_TOKEN connectivity via getMe (disabled by default)",
    )
    doc_p.add_argument(
        "--fix",
        action="store_true",
        help="Auto-fix safe local issues (tighten .env permissions to 0600, create missing writable dirs)",
    )

    set_p = sub.add_parser("setup", help="Initialize runtime bridge directory and .env template")
    set_p.add_argument(
        "--target-dir",
        type=Path,
        default=None,
        help="Target bridge runtime directory (default: $HOME/agy-tg-bridge)",
    )
    set_p.add_argument(
        "--non-interactive",
        action="store_true",
        help="Do not prompt on stdin; use flags or template defaults",
    )
    set_p.add_argument("--force", action="store_true", help="Overwrite an existing .env file")
    set_p.add_argument("--check-only", action="store_true", help="Preview setup actions without writing files")
    set_p.add_argument("--bot-token", default=None, help="Optional AGY_TG_BOT_TOKEN value")
    set_p.add_argument("--allowed-chats", default=None, help="Optional AGY_TG_ALLOWED_CHATS value")
    set_p.add_argument("--workdir", default=None, help="Optional AGY_TG_WORKDIR value")
    set_p.add_argument(
        "--driver",
        default=None,
        help="Agent backend driver: agy (default), pi, or codex",
    )
    set_p.add_argument(
        "--pi-model",
        default=None,
        help="Optional default PI_MODEL (<provider>/<model_id>) when --driver pi is used",
    )
    set_p.add_argument(
        "--pi-agent-dir",
        default=None,
        help="Optional PI_CODING_AGENT_DIR (default: $HOME/.pi/agent) for Pi models.json",
    )
    set_p.add_argument(
        "--google-policy",
        default=None,
        help="Optional BROWSER_HUB_GOOGLE_POLICY (dedicated_only|persistent_open|all_open)",
    )
    set_p.add_argument(
        "--channels",
        default=None,
        help="Optional comma-separated IM channel types to guide (telegram,webhook,discord,slack,dingtalk,wecom,weixin,feishu,email)",
    )
    set_p.add_argument(
        "--channel-config",
        default=None,
        help="Optional AGY_CHANNEL_MANAGER_CONFIG JSON path",
    )
    set_p.add_argument(
        "--bots",
        default=None,
        help="Comma-separated bot names for multi-bot team setup (e.g. main,dev,qa)",
    )
    set_p.add_argument(
        "--team",
        action="store_true",
        help="Enable multi-bot team setup (defaults to main,dev,qa if --bots omitted)",
    )
    set_p.add_argument(
        "--roles",
        default=None,
        help="Comma-separated roles matching --bots (coordinator,worker,peer)",
    )
    set_p.add_argument(
        "--fallback-models",
        default=None,
        help="Optional AGY_TG_FALLBACK_MODELS value (comma-separated model slugs)",
    )
    set_p.add_argument(
        "--bus-dir",
        default=None,
        help="Optional shared AGY_BOT_BUS_DIR path for multi-bot team coordination",
    )
    set_p.add_argument(
        "--systemd-out",
        type=Path,
        default=None,
        help="Optional directory to render systemd .service unit file(s)",
    )
    return parser


def _normalize_cli_argv(argv: Sequence[str]) -> list[str]:
    """Bind negative Telegram chat IDs (e.g. ``-100...``) to ``--allowed-chats=`` for Python <3.14 argparse."""
    items = list(argv)
    out: list[str] = []
    i = 0
    while i < len(items):
        tok = items[i]
        if tok == "--allowed-chats" and i + 1 < len(items) and items[i + 1].startswith("-"):
            out.append(f"{tok}={items[i + 1]}")
            i += 2
            continue
        out.append(tok)
        i += 1
    return out


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    raw_argv = sys.argv[1:] if argv is None else argv
    args = parser.parse_args(_normalize_cli_argv(raw_argv))
    if args.command == "doctor":
        rc, report = run_doctor(env_file=args.env_file, online=args.online, fix=args.fix)
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(_render_doctor_text(report))
        return rc
    if args.command == "setup":
        rc, res = run_setup(
            target_dir=args.target_dir,
            non_interactive=args.non_interactive,
            force=args.force,
            check_only=args.check_only,
            bot_token=args.bot_token,
            allowed_chats=args.allowed_chats,
            workdir=args.workdir,
            driver=args.driver,
            pi_model=args.pi_model,
            pi_agent_dir=args.pi_agent_dir,
            google_policy=args.google_policy,
            channels=args.channels,
            channel_config=args.channel_config,
            bots=args.bots,
            team=args.team,
            roles=args.roles,
            fallback_models=args.fallback_models,
            bus_dir=args.bus_dir,
            systemd_out=args.systemd_out,
        )
        print(_render_setup_text(res), file=sys.stderr if rc != 0 else sys.stdout)
        return rc
    return 2


if __name__ == "__main__":
    sys.exit(main())

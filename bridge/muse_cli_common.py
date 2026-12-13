#!/usr/bin/env python3
"""Shared security, isolation, locking, download-boundary, and redaction primitives for `muse-cli`.

Flat standalone module (no top-level `import bridge`) shared by:
- `.agents/skills/muse-cli/scripts/muse_ctl.py` (Wave A restricted skill wrapper)
- `bridge/external_drivers.py` (`MuseCliDriver`, Wave B native driver)

Security invariants enforced fail-closed (MC1–MC6):
- Strict profile identifier validation (`^[a-z0-9][a-z0-9_-]{0,63}$`, zero traversal)
  before touching the filesystem; isolated per-profile layout under
  `~/.config/agy-muse-cli/profiles/<profile>/` (`0700` dirs, `0600` credentials).
- Strict `muse-cli` executable whitelist + fixed-argv builder (`shell=False`, `--`
  before positional message/ref data) rejecting `raw`, `export-data`, `email*`,
  `connectors*`, `session-delete`, `delete-*`, `peers*`, `update`, etc. before `Popen`.
- Minimal subprocess environment (`HOME` + `XDG_CONFIG_HOME` isolated to profile home,
  whitelisted locale/TZ/PATH/TLS vars only; zero parent secrets inherited, parent
  `os.environ` never mutated).
- Readonly guard (`readonly=True`, `AGY_MEMORY_READONLY=1`, or `AGY_RBAC_ROLE=readonly`)
  blocking all mutating / state-changing commands before any lock or process spawn.
- Single-layer cross-process exclusive `fcntl.flock` (`profile.lock`) with timeout
  and verified process-group/tree teardown on timeout or cancellation.
- Download containment (`realpath` inside task directory, zero symlinks, zero leftover
  files, max file count & total byte quota) and fail-closed secret scrubbing.
"""

from __future__ import annotations

import contextlib
import dataclasses
import fcntl
import hashlib
import json
import os
import re
import signal
import stat
import subprocess
import tempfile
import threading
import time
from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, Union


PROFILE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_THREAD_OR_REF_CONTROL_RE = re.compile(r"[\x00\r\n]")
_EMAIL_BASIC_RE = re.compile(r"^[^\s@/\x00\r\n]+@[^\s@/\x00\r\n]+\.[^\s@/\x00\r\n]+$")

DEFAULT_MUSE_BASE_DIR = os.path.join(os.path.expanduser("~"), ".config", "agy-muse-cli")

DEFAULT_MUSE_ALLOWED_BINS: Tuple[str, ...] = (
    os.path.join(os.path.expanduser("~"), ".local", "bin", "muse-cli"),
    "/usr/local/bin/muse-cli",
    "/usr/bin/muse-cli",
)

MUSE_ALLOWED_SUBCOMMANDS: FrozenSet[str] = frozenset(
    {
        "status",
        "threads",
        "session-start",
        "send",
        "files",
        "download",
        "history",
        "wake",
    }
)

MUSE_CTL_ALLOWED_SUBCOMMANDS: FrozenSet[str] = MUSE_ALLOWED_SUBCOMMANDS | frozenset({"relogin"})

MUSE_READONLY_SUBCOMMANDS: FrozenSet[str] = frozenset({"status", "threads", "files", "history"})

MUSE_MUTATING_SUBCOMMANDS: FrozenSet[str] = frozenset(
    {"send", "session-start", "wake", "download", "relogin"}
)

DEFAULT_MAX_DOWNLOAD_FILES = 16
DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES = 200 * 1024 * 1024  # 200 MiB

MINIMAL_ENV_WHITELIST: Tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
    "TERM",
)

SAFE_MUSE_EXTRA_ENV_KEYS: FrozenSet[str] = frozenset({"MUSE_VM_ID", "MUSE_NODE_ID"})

FORBIDDEN_PROFILE_META_KEYS: FrozenSet[str] = frozenset(
    {
        "cookie",
        "cookies",
        "cookies_txt",
        "hatch_sess",
        "hatch_token",
        "access_token",
        "refresh_token",
        "token",
        "tokens",
        "password",
        "passwd",
        "pwd",
        "secret",
        "api_key",
        "otp",
    }
)

PROTECTED_BROWSER_PROFILES: FrozenSet[str] = frozenset({"default", "pinned"})

CAPTCHA_CHALLENGE_KEYWORDS: Tuple[str, ...] = (
    "captcha",
    "turnstile",
    "recaptcha",
    "hcaptcha",
    "cf-challenge",
    "cloudflare challenge",
    "verify you are human",
    "human verification",
    "are you human",
    "bot check",
    "arkose",
    "funcaptcha",
)

_DIR_OPEN_FLAGS = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
_LOCK_OPEN_FLAGS = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)

_SCRUB_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(hatch_sess\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(hatch_token\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(access_token\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(refresh_token\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"""(?i)("?(?:hatch_sess|hatch_token|access_token|refresh_token|cookies?|authorization|otp|passcode|verification_code)"?\s*:\s*)"[^"]*" """.strip()
        ),
        r'\1"[REDACTED]"',
    ),
    (
        re.compile(
            r"""(?i)\b(?:otp|passcode|verification_code|verify_code)\s*[:=]\s*["']?[A-Za-z0-9_-]{4,16}["']?"""
        ),
        "otp=[REDACTED]",
    ),
    (re.compile(r"(?im)^(\s*(?:cookie|set-cookie|authorization)\s*:\s*).+$"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(cookie|set-cookie|authorization)\s*[:=]\s*[^\r\n]+"), r"\1=[REDACTED]"),
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}"), r"\1 [REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{10,}"), "[REDACTED_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})\b"), "[REDACTED_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])hvs\.[A-Za-z0-9_-]{10,}\b"), "[REDACTED_KEY]"),
    (re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{16,}\b"), "[REDACTED_KEY]"),
)


class MuseSecurityError(ValueError):
    """Raised fail-closed when a muse-cli security invariant is violated."""


class MuseReadonlyError(PermissionError):
    """Raised fail-closed when a mutating operation is attempted in readonly mode."""


class DownloadSecurityError(MuseSecurityError):
    """Raised fail-closed when download directory containment or quota fails."""


class MuseExecutionError(RuntimeError):
    """Raised when `muse-cli` execution fails, times out, or is cancelled."""

    def __init__(self, message: str, *, returncode: Optional[int] = None, timed_out: bool = False) -> None:
        super().__init__(message)
        self.returncode = returncode
        self.timed_out = timed_out


@dataclasses.dataclass(frozen=True)
class MuseProfilePaths:
    """Resolved filesystem paths for a single isolated `muse-cli` profile."""

    profile: str
    base_dir: str
    profiles_dir: str
    profile_dir: str
    home_dir: str
    xdg_config_dir: str
    muse_config_dir: str
    cookies_file: str
    tokens_file: str
    config_file: str
    profile_meta_file: str
    lock_file: str


def validate_profile_name(profile: Any) -> str:
    """Strictly validate a `muse-cli` profile name against traversal and control chars."""
    if not isinstance(profile, str):
        raise ValueError(f"INVALID_PROFILE: expected str, got {type(profile).__name__}")
    if not profile or any(ch in profile for ch in (".", "/", "\\", "\x00")) or any(ord(ch) < 32 for ch in profile):
        raise ValueError(f"INVALID_PROFILE: unsafe profile identifier {profile!r}")
    if not PROFILE_NAME_RE.fullmatch(profile):
        raise ValueError(
            f"INVALID_PROFILE: {profile!r} must match ^[a-z0-9][a-z0-9_-]{{0,63}}$"
        )
    return profile


def _reject_if_symlink(path: str, label: str) -> None:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise MuseSecurityError(f"SYMLINK_DENIED: {label} cannot be a symlink ({path!r})")


def _ensure_no_symlink_ancestors(target: str, root: str, label: str) -> None:
    """Verify `target` and every component down from `root` is not a symlink and stays under `root`."""
    abs_root = os.path.abspath(root)
    abs_target = os.path.abspath(target)
    _reject_if_symlink(abs_root, f"{label} root")
    real_root = os.path.realpath(abs_root)
    rel = os.path.relpath(abs_target, abs_root)
    if rel == ".." or rel.startswith(".." + os.sep):
        raise MuseSecurityError(f"PATH_ESCAPE_DENIED: {label} escapes root ({abs_target!r} vs {abs_root!r})")
    cur = abs_root
    if rel != ".":
        for part in rel.split(os.sep):
            cur = os.path.join(cur, part)
            _reject_if_symlink(cur, label)
    real_target = os.path.realpath(abs_target)
    if os.path.commonpath([real_root, real_target]) != real_root:
        raise MuseSecurityError(f"PATH_ESCAPE_DENIED: resolved {label} escapes root")


def ensure_dir_0700(path: str, *, label: str = "directory") -> str:
    """Create `path` if absent, verify it is a real non-symlink directory, and enforce mode `0700`."""
    _reject_if_symlink(path, label)
    if os.path.exists(path):
        if not os.path.isdir(path):
            raise MuseSecurityError(f"NOT_A_DIRECTORY: {label} exists and is not a directory: {path!r}")
        os.chmod(path, 0o700)
        return os.path.realpath(path)
    parent = os.path.dirname(os.path.abspath(path))
    if parent and parent != path and not os.path.exists(parent):
        ensure_dir_0700(parent, label=f"{label} parent")
    _reject_if_symlink(parent, f"{label} parent")
    try:
        os.mkdir(path, 0o700)
    except FileExistsError:
        _reject_if_symlink(path, label)
        if not os.path.isdir(path):
            raise MuseSecurityError(f"NOT_A_DIRECTORY: {label} exists and is not a directory: {path!r}")
    os.chmod(path, 0o700)
    return os.path.realpath(path)


def ensure_file_0600(path: str, *, label: str = "file") -> None:
    """Verify existing `path` is a non-symlink regular file and enforce mode `0600`."""
    _reject_if_symlink(path, label)
    if not os.path.exists(path):
        return
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise MuseSecurityError(f"NOT_REGULAR_FILE: {label} must be a regular file ({path!r})")
    os.chmod(path, 0o600)


def atomic_write_0600(path: str, content: str) -> None:
    """Atomically write `content` to `path` via temp file (`0600`) + `os.replace`."""
    if "\x00" in path:
        raise ValueError("Invalid NUL byte in target path")
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    ensure_dir_0700(parent, label="parent directory")
    _reject_if_symlink(abs_path, "target file")

    fd, tmp_path = tempfile.mkstemp(prefix=".muse_tmp_", suffix=".tmp", dir=parent)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, abs_path)
        os.chmod(abs_path, 0o600)
    except Exception:
        with contextlib.suppress(OSError):
            os.unlink(tmp_path)
        raise


def atomic_write_json_0600(path: str, payload: Mapping[str, Any]) -> None:
    """Atomically serialize `payload` as formatted JSON with mode `0600`."""
    text = json.dumps(dict(payload), indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    atomic_write_0600(path, text)


def resolve_base_dir(base_dir: Optional[Union[str, os.PathLike[str]]] = None) -> str:
    """Resolve the root directory holding `profiles/<profile>/...` without creating it."""
    raw = str(base_dir) if base_dir is not None else (os.environ.get("AGY_MUSE_BASE_DIR") or DEFAULT_MUSE_BASE_DIR)
    if not raw or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise ValueError(f"INVALID_BASE_DIR: {raw!r}")
    return os.path.abspath(os.path.expanduser(raw))


def resolve_profile_paths(
    profile: str,
    *,
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
    create: bool = False,
) -> MuseProfilePaths:
    """Resolve isolated paths for `profile`; when `create=True`, enforces `0700` dirs & `0600` files.

    Illegal `profile` inputs fail closed with `ValueError` BEFORE creating any directory.
    """
    clean_profile = validate_profile_name(profile)
    abs_base = resolve_base_dir(base_dir)
    profiles_dir = os.path.join(abs_base, "profiles")
    profile_dir = os.path.join(profiles_dir, clean_profile)
    home_dir = os.path.join(profile_dir, "home")
    xdg_config_dir = os.path.join(home_dir, ".config")
    muse_config_dir = os.path.join(xdg_config_dir, "muse-cli")

    paths = MuseProfilePaths(
        profile=clean_profile,
        base_dir=abs_base,
        profiles_dir=profiles_dir,
        profile_dir=profile_dir,
        home_dir=home_dir,
        xdg_config_dir=xdg_config_dir,
        muse_config_dir=muse_config_dir,
        cookies_file=os.path.join(muse_config_dir, "cookies.txt"),
        tokens_file=os.path.join(muse_config_dir, "tokens.json"),
        config_file=os.path.join(muse_config_dir, "config.json"),
        profile_meta_file=os.path.join(profile_dir, "profile.json"),
        lock_file=os.path.join(profile_dir, "profile.lock"),
    )

    # Check anti-symlink / containment if any portion already exists on disk.
    if os.path.exists(abs_base) or os.path.islink(abs_base):
        _reject_if_symlink(abs_base, "base_dir")
    if os.path.exists(profiles_dir) or os.path.islink(profiles_dir):
        _ensure_no_symlink_ancestors(profile_dir, profiles_dir, "profile_dir")
    if os.path.exists(profile_dir):
        _ensure_no_symlink_ancestors(muse_config_dir, profile_dir, "muse_config_dir")

    if create:
        ensure_dir_0700(abs_base, label="base_dir")
        ensure_dir_0700(profiles_dir, label="profiles_dir")
        ensure_dir_0700(profile_dir, label="profile_dir")
        ensure_dir_0700(home_dir, label="profile home")
        ensure_dir_0700(xdg_config_dir, label="profile .config")
        ensure_dir_0700(muse_config_dir, label="muse-cli config dir")
        ensure_file_0600(paths.cookies_file, label="cookies.txt")
        ensure_file_0600(paths.tokens_file, label="tokens.json")
        ensure_file_0600(paths.config_file, label="config.json")
        ensure_file_0600(paths.profile_meta_file, label="profile.json")

    return paths


def sanitize_profile_metadata(meta: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate profile metadata and reject any plaintext secret/cookie/password keys."""
    if not isinstance(meta, Mapping):
        raise ValueError("INVALID_PROFILE_META: metadata must be a mapping")
    clean: Dict[str, Any] = {}
    for k, v in meta.items():
        ks = str(k).strip()
        if ks.lower() in FORBIDDEN_PROFILE_META_KEYS:
            raise MuseSecurityError(f"FORBIDDEN_META_KEY: refusing to persist secret field {ks!r} in profile.json")
        clean[ks] = v
    email = clean.get("email")
    if email is not None and str(email).strip():
        es = str(email).strip()
        if not _EMAIL_BASIC_RE.fullmatch(es):
            raise ValueError(f"INVALID_EMAIL: {es!r}")
        clean["email"] = es
    return clean


def load_profile_meta(paths: MuseProfilePaths) -> Dict[str, Any]:
    """Load `profile.json` if present (read-only; creates nothing, rejects symlinks)."""
    _reject_if_symlink(paths.profile_meta_file, "profile.json")
    if not os.path.exists(paths.profile_meta_file):
        return {}
    ensure_file_0600(paths.profile_meta_file, label="profile.json")
    with open(paths.profile_meta_file, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise MuseSecurityError("INVALID_PROFILE_META: profile.json must contain a JSON object")
    return data


def save_profile_meta(paths: MuseProfilePaths, meta: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate and atomically save `profile.json` (`0600`) inside the ensured profile dir."""
    clean = sanitize_profile_metadata(meta)
    resolve_profile_paths(paths.profile, base_dir=paths.base_dir, create=True)
    atomic_write_json_0600(paths.profile_meta_file, clean)
    return clean


# ---------------------------------------------------------------- Binary Whitelist & Fixed Argv
def _env_allows_muse_bin_override(env: Optional[Mapping[str, str]] = None) -> bool:
    """Permit `AGY_MUSE_ALLOWED_BINS` ONLY in clean `local_admin` environments (mirrors `external_drivers`)."""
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


def validate_muse_cli_binary(
    binary_path: Optional[str] = None,
    *,
    allowed_bins: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> str:
    """Validate that `binary_path` resolves to an approved executable regular file and return `realpath`."""
    e = os.environ if env is None else env
    whitelist_raw: List[str] = list(DEFAULT_MUSE_ALLOWED_BINS)
    if _env_allows_muse_bin_override(e):
        env_extra = str(e.get("AGY_MUSE_ALLOWED_BINS") or "").strip()
        if env_extra:
            for item in env_extra.split(":"):
                if item.strip():
                    whitelist_raw.append(item.strip())
    if allowed_bins:
        whitelist_raw.extend(str(x).strip() for x in allowed_bins if str(x).strip())

    whitelist_abs = {os.path.abspath(p) for p in whitelist_raw if os.path.isabs(p)}
    whitelist_real = {os.path.realpath(p) for p in whitelist_abs}

    raw_arg = binary_path
    if raw_arg is None:
        env_bin = str(e.get("AGY_MUSE_CLI_BIN") or "").strip()
        if env_bin:
            raw_arg = env_bin
        else:
            for candidate in whitelist_raw:
                if os.path.isabs(candidate) and os.path.exists(candidate):
                    raw_arg = candidate
                    break
            if raw_arg is None:
                raw_arg = DEFAULT_MUSE_ALLOWED_BINS[0]

    raw = str(raw_arg or "").strip()
    if not raw:
        raise ValueError("FORBIDDEN_BINARY: muse-cli binary path cannot be empty")
    if any(ch in raw for ch in ("\x00", "\r", "\n", ";", "|", "&", "$", "`", " ")):
        raise ValueError(f"FORBIDDEN_BINARY: unsafe characters in binary path: {raw!r}")
    if not os.path.isabs(raw):
        raise ValueError(f"FORBIDDEN_BINARY: binary path must be absolute: {raw!r}")

    cand_abs = os.path.abspath(raw)
    cand_real = os.path.realpath(cand_abs)
    if (cand_abs not in whitelist_abs and cand_abs not in whitelist_real) or (cand_real not in whitelist_real):
        raise ValueError(f"FORBIDDEN_BINARY: executable {raw!r} is not in the muse-cli binary whitelist")
    if not os.path.isfile(cand_real) or os.path.islink(cand_real) or not os.access(cand_real, os.X_OK):
        raise ValueError(
            f"FORBIDDEN_BINARY: resolved executable {cand_real!r} must be a non-symlink executable regular file"
        )
    return cand_real


def _validate_cli_scalar(val: Any, *, field_name: str, allow_empty: bool = False) -> str:
    if val is None:
        if allow_empty:
            return ""
        raise ValueError(f"INVALID_ARG: {field_name} cannot be None")
    s = str(val)
    if not allow_empty and not s.strip():
        raise ValueError(f"INVALID_ARG: {field_name} cannot be empty")
    if _THREAD_OR_REF_CONTROL_RE.search(s):
        raise ValueError(f"INVALID_ARG: control characters forbidden in {field_name}")
    return s


def build_muse_cli_argv(
    binary_path: str,
    subcommand: str,
    *,
    thread: Optional[str] = None,
    title: Optional[str] = None,
    text: Optional[str] = None,
    wait_sec: Optional[int] = None,
    download_dir: Optional[str] = None,
    output_dir: Optional[str] = None,
    ref: Optional[str] = None,
    limit: Optional[int] = None,
    include_all: bool = False,
    raw: bool = False,
    force: bool = False,
) -> List[str]:
    """Build a strictly whitelisted, fixed-order argv list for `muse-cli` (no `extra_args`)."""
    cmd_name = str(subcommand or "").strip()
    if cmd_name not in MUSE_ALLOWED_SUBCOMMANDS:
        raise MuseSecurityError(
            f"FORBIDDEN_SUBCOMMAND: {subcommand!r} is not in {sorted(MUSE_ALLOWED_SUBCOMMANDS)}"
        )

    argv: List[str] = [binary_path, cmd_name]
    if cmd_name == "status":
        return argv

    if cmd_name == "wake":
        return argv

    if cmd_name == "threads":
        if include_all:
            argv.append("--all")
        return argv

    if cmd_name == "session-start":
        if title is not None and str(title).strip():
            clean_title = _validate_cli_scalar(title, field_name="title")
            argv.append(f"--title={clean_title}")
        return argv

    if cmd_name == "send":
        if text is None or not isinstance(text, str) or not text:
            raise ValueError("INVALID_ARG: send requires non-empty text")
        if "\x00" in text:
            raise ValueError("INVALID_ARG: NUL byte forbidden in send text")
        if thread is not None and str(thread).strip():
            clean_thread = _validate_cli_scalar(thread, field_name="thread")
            argv.append(f"--thread={clean_thread}")
        if wait_sec is not None:
            w = int(wait_sec)
            if w < 0:
                raise ValueError("INVALID_ARG: wait_sec must be >= 0")
            argv.append(f"--wait={w}")
        if download_dir is not None:
            argv.append(f"--download={download_dir}")
        argv.extend(["--", text])
        return argv

    if cmd_name == "files":
        if thread is not None and str(thread).strip():
            clean_thread = _validate_cli_scalar(thread, field_name="thread")
            argv.append(f"--thread={clean_thread}")
        if limit is not None:
            lim = int(limit)
            if lim <= 0:
                raise ValueError("INVALID_ARG: limit must be > 0")
            argv.append(f"--limit={lim}")
        return argv

    if cmd_name == "download":
        clean_ref = _validate_cli_scalar(ref, field_name="ref")
        clean_out = _validate_cli_scalar(output_dir or ".", field_name="output_dir")
        argv.append(f"--output={clean_out}")
        if thread is not None and str(thread).strip():
            clean_thread = _validate_cli_scalar(thread, field_name="thread")
            argv.append(f"--thread={clean_thread}")
        if limit is not None:
            lim = int(limit)
            if lim <= 0:
                raise ValueError("INVALID_ARG: limit must be > 0")
            argv.append(f"--limit={lim}")
        if force:
            argv.append("--force")
        argv.extend(["--", clean_ref])
        return argv

    if cmd_name == "history":
        if thread is not None and str(thread).strip():
            clean_thread = _validate_cli_scalar(thread, field_name="thread")
            argv.append(f"--thread={clean_thread}")
        if limit is not None:
            lim = int(limit)
            if lim <= 0:
                raise ValueError("INVALID_ARG: limit must be > 0")
            argv.append(f"--limit={lim}")
        if raw:
            argv.append("--raw")
        if download_dir is not None:
            argv.append(f"--download={download_dir}")
        return argv

    raise MuseSecurityError(f"FORBIDDEN_SUBCOMMAND: {cmd_name!r}")


# ---------------------------------------------------------------- Minimal Subprocess Environment
def build_minimal_muse_env(
    profile_home: Union[str, os.PathLike[str]],
    *,
    source_env: Optional[Mapping[str, str]] = None,
    extra_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Construct a minimal, secret-free child environment with isolated `HOME` & `XDG_CONFIG_HOME`.

    Never mutates `os.environ` and never inherits OpenBao/Vault/CloudMail/Bot/API credentials.
    """
    home_str = os.path.abspath(str(profile_home))
    if not home_str or "\x00" in home_str:
        raise ValueError("INVALID_HOME: profile_home cannot be empty or contain NUL")
    src = os.environ if source_env is None else source_env
    env: Dict[str, str] = {}
    for key in MINIMAL_ENV_WHITELIST:
        val = src.get(key)
        if val is not None and str(val) != "":
            env[key] = str(val)
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    env["HOME"] = home_str
    env["XDG_CONFIG_HOME"] = os.path.join(home_str, ".config")
    env["MUSE_CLI_UI"] = "plain"
    if extra_env:
        for k, v in extra_env.items():
            ks = str(k).strip()
            if ks not in SAFE_MUSE_EXTRA_ENV_KEYS:
                raise MuseSecurityError(f"FORBIDDEN_ENV_KEY: {ks!r} is not allowed in minimal muse env")
            if v is not None and str(v).strip():
                env[ks] = _validate_cli_scalar(v, field_name=ks)
    return env


# ---------------------------------------------------------------- Readonly Guard (MC6)
def is_readonly_mode(
    readonly: bool = False,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> bool:
    """Return True when readonly execution mode is enforced via arg or environment."""
    if readonly:
        return True
    e = os.environ if env is None else env
    if str(e.get("AGY_MEMORY_READONLY") or "").strip() == "1":
        return True
    if str(e.get("AGY_RBAC_ROLE") or "").strip().lower() == "readonly":
        return True
    return False


def enforce_muse_readonly(
    subcommand: str,
    *,
    readonly: bool = False,
    env: Optional[Mapping[str, str]] = None,
    download_dir: Optional[str] = None,
) -> None:
    """Fail closed with `MuseReadonlyError` on any mutating or artifact-writing action in readonly mode."""
    if not is_readonly_mode(readonly, env=env):
        return
    cmd = str(subcommand or "").strip()
    if cmd in MUSE_MUTATING_SUBCOMMANDS:
        raise MuseReadonlyError(f"READONLY_DENIED: mutating command {cmd!r} is blocked in readonly mode")
    if cmd == "history" and download_dir is not None:
        raise MuseReadonlyError("READONLY_DENIED: 'history --download' writes local artifacts and is blocked in readonly mode")
    if cmd not in MUSE_READONLY_SUBCOMMANDS:
        raise MuseReadonlyError(f"READONLY_DENIED: command {cmd!r} is not permitted in readonly mode")


# ---------------------------------------------------------------- Cross-Process Exclusive Lock
class MuseProfileLock:
    """Exclusive cross-process `fcntl.flock` guard on `profile.lock` (single lock layer)."""

    def __init__(
        self,
        lock_file: str,
        *,
        timeout_sec: float = 30.0,
        poll_interval: float = 0.02,
    ) -> None:
        self.lock_file = os.path.abspath(lock_file)
        self.timeout_sec = max(0.0, float(timeout_sec))
        self.poll_interval = max(0.005, float(poll_interval))
        self._fd: Optional[int] = None

    def acquire(self) -> "MuseProfileLock":
        if self._fd is not None:
            raise RuntimeError("MuseProfileLock is already held")
        parent = os.path.dirname(self.lock_file)
        ensure_dir_0700(parent, label="lock parent")
        _reject_if_symlink(self.lock_file, "profile.lock")
        fd = os.open(self.lock_file, _LOCK_OPEN_FLAGS, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise MuseSecurityError(f"NOT_REGULAR_FILE: lock file must be a regular file ({self.lock_file!r})")
            os.fchmod(fd, 0o600)
            deadline = time.monotonic() + self.timeout_sec
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    self._fd = fd
                    return self
                except BlockingIOError:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError(
                            f"LOCK_TIMEOUT: could not acquire lock {self.lock_file!r} within {self.timeout_sec:.2f}s"
                        )
                    time.sleep(min(self.poll_interval, rem))
        except Exception:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise

    def release(self) -> None:
        fd = self._fd
        self._fd = None
        if fd is not None:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def __enter__(self) -> "MuseProfileLock":
        return self.acquire()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


# ---------------------------------------------------------------- Process Tree Safe Termination
def _read_proc_stat_info(pid: int, proc_root: str = "/proc") -> Tuple[Optional[str], Optional[str]]:
    stat_path = os.path.join(proc_root, str(pid), "stat")
    try:
        with open(stat_path, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
    except OSError:
        return None, None
    idx = raw.rfind(")")
    if idx < 0:
        return None, None
    rest = raw[idx + 2 :].split()
    if len(rest) <= 19:
        return None, None
    return rest[0], rest[19]


def _read_proc_euid(pid: int, proc_root: str = "/proc") -> Optional[int]:
    status_path = os.path.join(proc_root, str(pid), "status")
    try:
        with open(status_path, "r", encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
    except OSError:
        return None
    for line in raw.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            try:
                return int(parts[2]) if len(parts) >= 3 else int(parts[1])
            except (IndexError, ValueError):
                return None
    return None


def _list_proc_children(pid: int, proc_root: str = "/proc") -> List[int]:
    task_dir = os.path.join(proc_root, str(pid), "task")
    children: List[int] = []
    try:
        tids = os.listdir(task_dir)
    except OSError:
        return children
    for tid in tids:
        try:
            with open(os.path.join(task_dir, tid, "children"), "r", encoding="utf-8", errors="ignore") as fh:
                data = fh.read().strip()
        except OSError:
            continue
        for tok in data.split():
            try:
                cpid = int(tok)
                if cpid > 1:
                    children.append(cpid)
            except ValueError:
                continue
    return children


def _collect_descendant_pids(root_pid: int, proc_root: str = "/proc") -> List[int]:
    descendants: List[int] = []
    visited = {root_pid}
    queue: List[int] = [root_pid]
    while queue:
        cur = queue.pop(0)
        for cpid in _list_proc_children(cur, proc_root=proc_root):
            if cpid <= 1 or cpid in visited:
                continue
            visited.add(cpid)
            descendants.append(cpid)
            queue.append(cpid)
    return descendants


def kill_process_tree(
    root_pid: Optional[int],
    *,
    term_timeout: float = 1.5,
    proc: Optional[subprocess.Popen[Any]] = None,
    expected_root_starttime: Optional[str] = None,
    proc_root: str = "/proc",
) -> None:
    """Safely terminate and kill `root_pid` and its process group / descendants (PID-reuse safe)."""
    if root_pid is None:
        return
    try:
        pid = int(root_pid)
    except (TypeError, ValueError):
        return
    my_pid = os.getpid()
    my_pgid = os.getpgrp()
    my_euid = os.geteuid()
    if pid <= 1 or pid == my_pid:
        return

    def _validate(target_pid: int, exp_st: Optional[str] = None) -> Tuple[bool, Optional[str], Optional[int]]:
        if target_pid <= 1 or target_pid == my_pid:
            return False, None, None
        try:
            pgid = os.getpgid(target_pid)
        except OSError:
            return False, None, None
        if pgid <= 1 or pgid == my_pgid:
            return False, None, None
        euid = _read_proc_euid(target_pid, proc_root=proc_root)
        if euid is None or euid != my_euid:
            return False, None, None
        state, st = _read_proc_stat_info(target_pid, proc_root=proc_root)
        if st is None or state in ("Z", "X"):
            return False, None, None
        if exp_st is not None and str(st) != str(exp_st):
            return False, None, None
        return True, st, pgid

    root_ok, root_st, root_pgid = _validate(pid, exp_st=expected_root_starttime)
    if not root_ok:
        if proc is not None:
            with contextlib.suppress(Exception):
                proc.poll()
        return

    targets: Dict[int, Tuple[Optional[str], Optional[int]]] = {pid: (root_st, root_pgid)}
    for cpid in _collect_descendant_pids(pid, proc_root=proc_root):
        ok, st, pgid = _validate(cpid)
        if ok:
            targets[cpid] = (st, pgid)

    can_killpg = root_pgid == pid and root_pgid is not None and root_pgid > 1 and root_pgid != my_pgid
    if can_killpg and root_pgid is not None:
        with contextlib.suppress(OSError):
            os.killpg(root_pgid, signal.SIGTERM)
    for tpid, (st, _pg) in list(targets.items()):
        ok, _, _ = _validate(tpid, exp_st=st)
        if ok:
            with contextlib.suppress(OSError):
                os.kill(tpid, signal.SIGTERM)

    deadline = time.monotonic() + max(0.0, float(term_timeout))
    while True:
        if proc is not None:
            with contextlib.suppress(Exception):
                proc.poll()
        alive = [tpid for tpid, (st, _pg) in targets.items() if _validate(tpid, exp_st=st)[0]]
        if not alive:
            break
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        time.sleep(min(0.05, rem))

    if can_killpg and root_pgid is not None:
        r_ok, _, cur_rpgid = _validate(pid, exp_st=root_st)
        if r_ok and cur_rpgid == pid:
            with contextlib.suppress(OSError):
                os.killpg(root_pgid, signal.SIGKILL)
    for tpid, (st, _pg) in list(targets.items()):
        ok, _, _ = _validate(tpid, exp_st=st)
        if ok:
            with contextlib.suppress(OSError):
                os.kill(tpid, signal.SIGKILL)
    if proc is not None:
        with contextlib.suppress(Exception):
            if proc.poll() is None:
                proc.wait(timeout=1.0)


@dataclasses.dataclass(frozen=True)
class MuseCommandResult:
    """Result of executing a single `muse-cli` subprocess."""

    returncode: int
    stdout: str
    stderr: str
    argv: Tuple[str, ...]
    duration_sec: float


def run_muse_subprocess(
    argv: Sequence[str],
    *,
    env: Mapping[str, str],
    cwd: Optional[str] = None,
    timeout_sec: Optional[float] = 120.0,
    cancel_event: Optional[threading.Event] = None,
    extra_secrets: Sequence[str] = (),
    popen_fn: Any = subprocess.Popen,
) -> MuseCommandResult:
    """Execute `muse-cli` with `shell=False`, `start_new_session=True`, and process-tree kill on timeout/cancel."""
    start = time.monotonic()
    proc = popen_fn(
        list(argv),
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=dict(env),
        start_new_session=True,
        shell=False,
    )
    root_st = _read_proc_stat_info(proc.pid)[1] if proc.pid is not None else None
    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []

    def _drain(stream: Any, bucket: List[str]) -> None:
        if stream is None:
            return
        try:
            bucket.append(stream.read())
        except Exception:
            pass

    t_out = threading.Thread(target=_drain, args=(proc.stdout, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_drain, args=(proc.stderr, stderr_chunks), daemon=True)
    t_out.start()
    t_err.start()

    try:
        deadline = None if timeout_sec is None else (start + max(0.01, float(timeout_sec)))
        while True:
            rc = proc.poll()
            if rc is not None:
                break
            if cancel_event is not None and cancel_event.is_set():
                kill_process_tree(proc.pid, proc=proc, expected_root_starttime=root_st)
                raise MuseExecutionError("CANCELLED: muse-cli invocation cancelled", returncode=proc.returncode)
            if deadline is not None:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    kill_process_tree(proc.pid, proc=proc, expected_root_starttime=root_st)
                    raise MuseExecutionError(
                        f"TIMEOUT: muse-cli timed out after {timeout_sec}s",
                        returncode=proc.returncode,
                        timed_out=True,
                    )
                time.sleep(min(0.02, rem))
            else:
                time.sleep(0.02)
        t_out.join(timeout=2.0)
        t_err.join(timeout=2.0)
    except Exception:
        if proc.poll() is None:
            kill_process_tree(proc.pid, proc=proc, expected_root_starttime=root_st)
        t_out.join(timeout=1.0)
        t_err.join(timeout=1.0)
        raise

    raw_out = "".join(stdout_chunks)
    raw_err = "".join(stderr_chunks)
    return MuseCommandResult(
        returncode=int(proc.returncode or 0),
        stdout=scrub_muse_secrets(raw_out, extra_secrets=extra_secrets),
        stderr=scrub_muse_secrets(raw_err, extra_secrets=extra_secrets),
        argv=tuple(argv),
        duration_sec=round(time.monotonic() - start, 4),
    )


# ---------------------------------------------------------------- Download Boundary & Quota (MC4)
def validate_download_dir(
    out_dir: Union[str, os.PathLike[str]],
    *,
    task_root: Optional[Union[str, os.PathLike[str]]] = None,
    require_empty: bool = False,
    create: bool = False,
) -> str:
    """Validate download destination dir: no symlinks, strictly contained in `task_root` if given."""
    raw = str(out_dir or "").strip()
    if not raw or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise DownloadSecurityError(f"INVALID_DOWNLOAD_DIR: {raw!r}")
    abs_out = os.path.abspath(os.path.expanduser(raw))
    _reject_if_symlink(abs_out, "download_dir")

    if task_root is not None:
        abs_root = os.path.abspath(os.path.expanduser(str(task_root)))
        _reject_if_symlink(abs_root, "task_root")
        if os.path.exists(abs_root) and not os.path.isdir(abs_root):
            raise DownloadSecurityError(f"INVALID_TASK_ROOT: not a directory: {abs_root!r}")
        if create and not os.path.exists(abs_root):
            ensure_dir_0700(abs_root, label="task_root")
        _ensure_no_symlink_ancestors(abs_out, abs_root, "download_dir")

    if os.path.exists(abs_out):
        if not os.path.isdir(abs_out):
            raise DownloadSecurityError(f"INVALID_DOWNLOAD_DIR: not a directory: {abs_out!r}")
        if require_empty and os.listdir(abs_out):
            raise DownloadSecurityError(
                f"DOWNLOAD_DIR_NOT_EMPTY: refusing to use directory containing pre-existing entries: {abs_out!r}"
            )
    elif create:
        ensure_dir_0700(abs_out, label="download_dir")

    return os.path.realpath(abs_out) if os.path.exists(abs_out) else abs_out


def _cleanup_download_dir_contents(real_out_dir: str) -> None:
    """Safely remove staged files/symlinks strictly inside `real_out_dir` without following symlinks."""
    if not os.path.isdir(real_out_dir) or os.path.islink(real_out_dir):
        return
    for root, dirs, files in os.walk(real_out_dir, topdown=False, followlinks=False):
        # Refuse to descend if root itself somehow became a symlink or escaped.
        if os.path.islink(root):
            continue
        if os.path.commonpath([real_out_dir, os.path.realpath(root)]) != real_out_dir:
            continue
        for name in files:
            fp = os.path.join(root, name)
            if os.path.commonpath([real_out_dir, os.path.abspath(fp)]) == real_out_dir:
                with contextlib.suppress(OSError):
                    os.unlink(fp)
        for name in dirs:
            dp = os.path.join(root, name)
            if os.path.islink(dp):
                with contextlib.suppress(OSError):
                    os.unlink(dp)
            elif os.path.isdir(dp):
                with contextlib.suppress(OSError):
                    os.rmdir(dp)


def collect_and_verify_downloads(
    out_dir: Union[str, os.PathLike[str]],
    *,
    task_root: Optional[Union[str, os.PathLike[str]]] = None,
    max_files: int = DEFAULT_MAX_DOWNLOAD_FILES,
    max_total_bytes: int = DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES,
    known_preexisting: Optional[Set[str]] = None,
    reported_paths: Optional[Sequence[str]] = None,
    cleanup_on_error: bool = True,
) -> List[Dict[str, Any]]:
    """Verify downloaded files strictly stay within `out_dir`, contain no symlinks/leftovers, and obey quotas."""
    if int(max_files) <= 0 or int(max_total_bytes) <= 0:
        raise DownloadSecurityError("INVALID_QUOTA: max_files and max_total_bytes must be positive")

    raw = str(out_dir or "").strip()
    if not raw or "\x00" in raw:
        raise DownloadSecurityError(f"INVALID_DOWNLOAD_DIR: {raw!r}")
    abs_out = os.path.abspath(os.path.expanduser(raw))
    _reject_if_symlink(abs_out, "download_dir")
    if not os.path.isdir(abs_out):
        raise DownloadSecurityError(f"MISSING_DOWNLOAD_DIR: {abs_out!r}")
    real_out = os.path.realpath(abs_out)

    if task_root is not None:
        abs_root = os.path.abspath(os.path.expanduser(str(task_root)))
        _reject_if_symlink(abs_root, "task_root")
        real_root = os.path.realpath(abs_root)
        if os.path.commonpath([real_root, real_out]) != real_root:
            raise DownloadSecurityError(f"PATH_ESCAPE_DENIED: {real_out!r} escapes task_root {real_root!r}")

    collected: List[Dict[str, Any]] = []
    total_bytes = 0
    preexisting_norm = {os.path.normpath(p) for p in (known_preexisting or set())}

    try:
        # Validate any explicitly reported paths from tool output before inspecting disk.
        for rep in reported_paths or ():
            rep_s = str(rep or "").strip()
            if not rep_s:
                continue
            cand = rep_s if os.path.isabs(rep_s) else os.path.join(real_out, rep_s)
            _reject_if_symlink(cand, "reported download")
            real_cand = os.path.realpath(cand)
            if os.path.commonpath([real_out, real_cand]) != real_out or real_cand == real_out:
                raise DownloadSecurityError(
                    f"DOWNLOAD_ESCAPE_DENIED: reported path {rep_s!r} resolves outside {real_out!r}"
                )

        for root, dirs, files in os.walk(real_out, topdown=True, followlinks=False):
            _reject_if_symlink(root, "download subdir")
            if os.path.commonpath([real_out, os.path.realpath(root)]) != real_out:
                raise DownloadSecurityError(f"DOWNLOAD_ESCAPE_DENIED: directory {root!r} escapes {real_out!r}")

            for dname in list(dirs):
                dp = os.path.join(root, dname)
                if os.path.islink(dp):
                    raise DownloadSecurityError(f"SYMLINK_DENIED: symlinked directory {dp!r} in download dir")

            for fname in sorted(files):
                fp = os.path.join(root, fname)
                st = os.lstat(fp)
                if stat.S_ISLNK(st.st_mode):
                    raise DownloadSecurityError(f"SYMLINK_DENIED: symlinked file {fp!r} in download dir")
                if not stat.S_ISREG(st.st_mode):
                    raise DownloadSecurityError(f"NON_REGULAR_FILE_DENIED: {fp!r}")

                real_fp = os.path.realpath(fp)
                if os.path.commonpath([real_out, real_fp]) != real_out:
                    raise DownloadSecurityError(f"DOWNLOAD_ESCAPE_DENIED: {real_fp!r} escapes {real_out!r}")

                rel_fp = os.path.normpath(os.path.relpath(real_fp, real_out))
                if rel_fp in preexisting_norm:
                    raise DownloadSecurityError(
                        f"LEFTOVER_FILE_DENIED: pre-existing file from another task present: {rel_fp!r}"
                    )

                size = int(st.st_size)
                if len(collected) + 1 > int(max_files):
                    raise DownloadSecurityError(
                        f"DOWNLOAD_QUOTA_EXCEEDED: file count exceeds limit ({max_files})"
                    )
                total_bytes += size
                if total_bytes > int(max_total_bytes):
                    raise DownloadSecurityError(
                        f"DOWNLOAD_QUOTA_EXCEEDED: total size {total_bytes} exceeds {max_total_bytes} bytes"
                    )

                h = hashlib.sha256()
                with open(real_fp, "rb") as fh:
                    for chunk in iter(lambda: fh.read(65536), b""):
                        h.update(chunk)
                collected.append(
                    {
                        "name": fname,
                        "relpath": rel_fp.replace("\\", "/"),
                        "path": real_fp,
                        "size_bytes": size,
                        "sha256": h.hexdigest(),
                    }
                )
    except Exception:
        if cleanup_on_error:
            _cleanup_download_dir_contents(real_out)
        raise

    return collected


# ---------------------------------------------------------------- Secret & Log Scrubbing
def scrub_muse_secrets(text: Any, *, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub `hatch_sess`, `access_token`, `hatch_token`, `Cookie:` headers, OTPs, and known tokens."""
    if text is None:
        return ""
    out = str(text)
    if not out:
        return ""
    extras = sorted({str(s) for s in extra_secrets if s and len(str(s)) >= 4}, key=len, reverse=True)
    for sec in extras:
        out = out.replace(sec, "[REDACTED]")
    for rx, repl in _SCRUB_PATTERNS:
        out = rx.sub(repl, out)
    return out


def detect_captcha_challenge(text: Any) -> Optional[str]:
    """Return matched challenge keyword if `text` indicates CAPTCHA/Turnstile/human-verification gate."""
    low = str(text or "").lower()
    if not low:
        return None
    for kw in CAPTCHA_CHALLENGE_KEYWORDS:
        if kw in low:
            return kw
    return None

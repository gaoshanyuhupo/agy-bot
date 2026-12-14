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
import ipaddress
import json
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Set, Tuple, Union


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
        "cookies_json",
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
        "proxy_url",
        "proxy",
        "proxies",
        "proxy_password",
        "proxy_pass",
        "proxy_user",
        "proxy_username",
        "username",
        "auth",
        "authorization",
        "bearer",
        "jwt",
        "private_key",
        "client_secret",
        "session_cookie",
    }
)

PROTECTED_BROWSER_PROFILES: FrozenSet[str] = frozenset({"default", "pinned"})

MUSE_EGRESS_MODES: FrozenSet[str] = frozenset({"direct", "proxy_bao", "local_proxy"})
MUSE_PROXY_BAO_ALLOWED_SCHEMES: FrozenSet[str] = frozenset({"socks5h", "socks5", "http", "https"})
MUSE_LOCAL_PROXY_ALLOWED_SCHEMES: FrozenSet[str] = frozenset({"socks5h", "socks5", "http"})
MUSE_LOCAL_PROXY_LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"127.0.0.1", "::1", "localhost"})
MUSE_EGRESS_META_KEYS: Tuple[str, ...] = (
    "egress_mode",
    "proxy_bao_ref",
    "proxy_bao_field",
    "local_proxy_url",
    "egress_pool_node",
    "expected_exit_ip",
    "egress_provider",
    "egress_region",
)
MUSE_COLLISION_META_KEYS: Tuple[str, ...] = (
    "proxy_bao_ref",
    "local_proxy_url",
    "egress_pool_node",
    "expected_exit_ip",
    "browser_profile",
    "email",
)

MUSE_ALLOWED_IMPERSONATES: FrozenSet[str] = frozenset(
    {
        "chrome136",
        "chrome142",
        "chrome145",
        "chrome146",
        "chrome150",
        "chrome151",
        "chrome151_macos",
        "chrome152",
        "chrome152_macos",
        "chrome154",
        "safari180",
        "safari184",
        "safari260",
        "edge101",
    }
)
MUSE_ALLOWED_FINGERPRINT_OS: FrozenSet[str] = frozenset({"windows", "macos", "linux"})
MUSE_ALLOWED_FINGERPRINT_KEYS: FrozenSet[str] = frozenset(
    {
        "preset",
        "impersonate",
        "user_agent",
        "accept_language",
        "sec_ch_ua",
        "sec_ch_ua_platform",
        "timezone",
        "os",
    }
)

def _chrome_ua(platform_token: str, major: str, build: str = "0.0") -> str:
    return (
        f"Mozilla/5.0 ({platform_token}) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/{major}.0.{build} Safari/537.36"
    )


def _edge_ua(platform_token: str, chrome_ver: str, edge_ver: str) -> str:
    return (
        f"Mozilla/5.0 ({platform_token}) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/{chrome_ver} Safari/537.36 Edg/{edge_ver}"
    )


MUSE_FINGERPRINT_PRESETS: Dict[str, Dict[str, str]] = {
    "win_chrome_154": {
        "impersonate": "chrome154",
        "os": "windows",
        "user_agent": _chrome_ua("Windows NT 10.0; Win64; x64", "154"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="154", "Google Chrome";v="154", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "America/New_York",
    },
    "macos_chrome_152": {
        "impersonate": "chrome152_macos",
        "os": "macos",
        "user_agent": _chrome_ua("Macintosh; Intel Mac OS X 10_15_7", "152"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="152", "Google Chrome";v="152", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"macOS"',
        "timezone": "America/Los_Angeles",
    },
    "win_chrome_152": {
        "impersonate": "chrome152",
        "os": "windows",
        "user_agent": _chrome_ua("Windows NT 10.0; Win64; x64", "152"),
        "accept_language": "en-GB,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="152", "Google Chrome";v="152", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "Europe/London",
    },
    "macos_chrome_151": {
        "impersonate": "chrome151_macos",
        "os": "macos",
        "user_agent": _chrome_ua("Macintosh; Intel Mac OS X 10_15_7", "151"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="151", "Google Chrome";v="151", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"macOS"',
        "timezone": "America/Chicago",
    },
    "win_chrome_151": {
        "impersonate": "chrome151",
        "os": "windows",
        "user_agent": _chrome_ua("Windows NT 10.0; Win64; x64", "151"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="151", "Google Chrome";v="151", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "Asia/Singapore",
    },
    "win_chrome_150": {
        "impersonate": "chrome150",
        "os": "windows",
        "user_agent": _chrome_ua("Windows NT 10.0; Win64; x64", "150"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="150", "Google Chrome";v="150", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "Asia/Tokyo",
    },
    "linux_chrome_146": {
        "impersonate": "chrome146",
        "os": "linux",
        "user_agent": _chrome_ua("X11; Linux x86_64", "146"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="146", "Google Chrome";v="146", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Linux"',
        "timezone": "Europe/Berlin",
    },
    "win_chrome_145": {
        "impersonate": "chrome145",
        "os": "windows",
        "user_agent": _chrome_ua("Windows NT 10.0; Win64; x64", "145"),
        "accept_language": "en-CA,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="145", "Google Chrome";v="145", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "America/Toronto",
    },
    "macos_chrome_142": {
        "impersonate": "chrome142",
        "os": "macos",
        "user_agent": _chrome_ua("Macintosh; Intel Mac OS X 10_15_7", "142"),
        "accept_language": "en-AU,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="142", "Google Chrome";v="142", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"macOS"',
        "timezone": "Australia/Sydney",
    },
    "win_chrome_136": {
        "impersonate": "chrome136",
        "os": "windows",
        "user_agent": _chrome_ua("Windows NT 10.0; Win64; x64", "136"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '"Chromium";v="136", "Google Chrome";v="136", "Not=A?Brand";v="24"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "UTC",
    },
    "macos_safari_260": {
        "impersonate": "safari260",
        "os": "macos",
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/26.0 Safari/605.1.15"
        ),
        "accept_language": "en-US,en;q=0.9",
        "timezone": "America/Los_Angeles",
    },
    "macos_safari_184": {
        "impersonate": "safari184",
        "os": "macos",
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/18.4 Safari/605.1.15"
        ),
        "accept_language": "en-GB,en;q=0.9",
        "timezone": "Europe/London",
    },
    "macos_safari_180": {
        "impersonate": "safari180",
        "os": "macos",
        "user_agent": (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
            "(KHTML, like Gecko) Version/18.0 Safari/605.1.15"
        ),
        "accept_language": "en-US,en;q=0.9",
        "timezone": "America/New_York",
    },
    "win_edge_101": {
        "impersonate": "edge101",
        "os": "windows",
        "user_agent": _edge_ua("Windows NT 10.0; Win64; x64", "101.0." + "4951.64", "101.0." + "1210.53"),
        "accept_language": "en-US,en;q=0.9",
        "sec_ch_ua": '" Not A;Brand";v="99", "Chromium";v="101", "Microsoft Edge";v="101"',
        "sec_ch_ua_platform": '"Windows"',
        "timezone": "Europe/Paris",
    },
}

_PROXY_BAO_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]*(?:#[A-Za-z0-9_.-]+)?$")
_PROXY_BAO_FIELD_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_ACCEPT_LANGUAGE_RE = re.compile(r"^[A-Za-z0-9*,;=. _-]{2,128}$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9_/+.-]{1,64}$")
_CREDENTIALED_URL_RE = re.compile(r"(?i)\b((?:socks5h?|socks4a?|https?)://)([^:@\s/]+):([^@\s/]+)@")
_USERINFO_URL_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s@]+@")
_PROTECTED_BROWSER_ENV_SINGLE: Tuple[str, ...] = (
    "AGY_LIVE_BROWSER_PINNED_PROFILE",
    "AGY_GOOGLE_PINNED_PROFILE",
    "BROWSER_HUB_PINNED_PROFILE",
)
_PROTECTED_BROWSER_ENV_LIST: Tuple[str, ...] = ("AGY_MUSE_PROTECTED_BROWSER_PROFILES",)
_PROTECTED_BROWSER_DIR_ENV: Tuple[str, ...] = (
    "AGY_LIVE_BROWSER_PINNED_PROFILE_DIR",
    "GOOGLE_PROFILE_DIR",
)
_PROXY_ENV_STRIP_KEYS: Tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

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
    (_CREDENTIALED_URL_RE, r"\1[REDACTED]:[REDACTED]@"),
    (re.compile(r"(?i)(hatch_sess\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(hatch_token\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(access_token\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(refresh_token\s*=\s*)[^\s;,'\"&]+"), r"\1[REDACTED]"),
    (
        re.compile(
            r"""(?i)("?(?:hatch_sess|hatch_token|access_token|refresh_token|cookies?|authorization|otp|passcode|verification_code|password|passwd|pwd|secret|api_key|proxy_url|proxy_password|token)"?\s*:\s*)"[^"]*" """.strip()
        ),
        r'\1"[REDACTED]"',
    ),
    (
        re.compile(
            r"""(?i)\b(?:otp|passcode|verification_code|verify_code)\s*[:=]\s*["']?[A-Za-z0-9_-]{4,16}["']?"""
        ),
        "otp=[REDACTED]",
    ),
    (
        re.compile(
            r"""(?i)\b(password|passwd|pwd|secret|api_key|proxy_url|proxy_password|token)\s*[:=]\s*["']?[^\s,;'"&}]+["']?"""
        ),
        r"\1=[REDACTED]",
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


def _contains_forbidden_secret_text(value: str) -> Optional[str]:
    """Return reason code if a string value looks like an embedded secret or credentialed URL."""
    if _CREDENTIALED_URL_RE.search(value) or _USERINFO_URL_RE.search(value):
        return "credentialed_url"
    if re.search(r"(?i)\b(?:hatch_sess|hatch_token|access_token|refresh_token)\s*=", value):
        return "session_token_assignment"
    if re.search(r"(?i)\b(?:cookie|set-cookie|authorization)\s*:", value):
        return "secret_header"
    if re.search(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}", value):
        return "auth_header_token"
    if re.search(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b", value):
        return "jwt_token"
    if re.search(r"(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{10,}", value):
        return "api_key"
    if re.search(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})\b", value):
        return "github_token"
    if re.search(r"(?<![A-Za-z0-9])hvs\.[A-Za-z0-9_-]{10,}\b", value):
        return "vault_token"
    if re.search(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_-]{16,}\b", value):
        return "google_api_key"
    return None


def _scan_nested_forbidden_meta(obj: Any, *, path: str = "") -> None:
    """Recursively reject forbidden secret keys or credential-like string values at any nesting depth."""
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            ks = str(k).strip()
            full_path = f"{path}.{ks}" if path else ks
            if ks.lower() in FORBIDDEN_PROFILE_META_KEYS:
                raise MuseSecurityError(
                    f"FORBIDDEN_META_KEY: refusing to persist secret field {full_path!r} in profile.json"
                )
            _scan_nested_forbidden_meta(v, path=full_path)
    elif isinstance(obj, (list, tuple, set, frozenset)):
        for idx, item in enumerate(obj):
            _scan_nested_forbidden_meta(item, path=f"{path}[{idx}]")
    elif isinstance(obj, str):
        reason = _contains_forbidden_secret_text(obj)
        if reason:
            raise MuseSecurityError(
                f"FORBIDDEN_META_VALUE: secret-like value ({reason}) forbidden at {path or 'root'!r}"
            )


def _validate_non_secret_scalar(val: Any, *, field_name: str, max_len: int = 128) -> str:
    s = _validate_cli_scalar(val, field_name=field_name).strip()
    if len(s) > max_len:
        raise ValueError(f"INVALID_ARG: {field_name} exceeds max length {max_len}")
    if "://" in s or "@" in s:
        raise MuseSecurityError(f"FORBIDDEN_META_VALUE: {field_name} cannot contain URL schemes or '@'")
    return s


def validate_proxy_bao_ref(raw_ref: Any, *, field: Any = None) -> Tuple[str, Optional[str]]:
    """Validate non-sensitive OpenBao proxy reference (`path` or `path#field`) and optional field."""
    if not isinstance(raw_ref, str) or not raw_ref.strip():
        raise ValueError("INVALID_PROXY_BAO_REF: proxy_bao_ref must be a non-empty string")
    ref = raw_ref.strip()
    if len(ref) > 256 or any(ch.isspace() for ch in ref) or _THREAD_OR_REF_CONTROL_RE.search(ref):
        raise ValueError("INVALID_PROXY_BAO_REF: whitespace or control chars forbidden in proxy_bao_ref")
    if "://" in ref or "@" in ref or ".." in ref.split("/") or ref.startswith("/"):
        raise MuseSecurityError("INVALID_PROXY_BAO_REF: unsafe path/URI/credentials syntax in proxy_bao_ref")
    if not _PROXY_BAO_REF_RE.fullmatch(ref):
        raise ValueError("INVALID_PROXY_BAO_REF: proxy_bao_ref contains unsupported characters")

    embedded_field: Optional[str] = None
    if "#" in ref:
        _, embedded_field = ref.split("#", 1)
    clean_field: Optional[str] = None
    if field is not None and str(field).strip():
        fs = str(field).strip()
        if not _PROXY_BAO_FIELD_RE.fullmatch(fs):
            raise ValueError("INVALID_PROXY_BAO_FIELD: invalid OpenBao field identifier")
        if embedded_field is not None and embedded_field != fs:
            raise ValueError("INVALID_PROXY_BAO_FIELD: conflicts with '#field' in proxy_bao_ref")
        clean_field = fs
    return ref, clean_field


def validate_proxy_url(raw_url: Any, *, local_only: bool = False) -> Tuple[str, List[str]]:
    """Strictly validate a proxy URL and return `(canonical_url, extracted_secrets)`."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ValueError("INVALID_PROXY_URL: proxy URL cannot be empty")
    raw = raw_url.strip()
    if any(ch.isspace() for ch in raw) or _THREAD_OR_REF_CONTROL_RE.search(raw):
        raise ValueError("INVALID_PROXY_URL: whitespace or control characters forbidden in proxy URL")
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    allowed_schemes = MUSE_LOCAL_PROXY_ALLOWED_SCHEMES if local_only else MUSE_PROXY_BAO_ALLOWED_SCHEMES
    if scheme not in allowed_schemes:
        raise MuseSecurityError(
            f"FORBIDDEN_PROXY_SCHEME: {scheme!r} not in {sorted(allowed_schemes)}"
        )
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("INVALID_PROXY_URL: path, query, and fragment are forbidden in proxy URL")

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("INVALID_PROXY_URL: missing proxy hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"INVALID_PROXY_URL: invalid port ({exc})") from exc
    if port is None or port < 1 or port > 65535:
        raise ValueError("INVALID_PROXY_URL: explicit port 1..65535 required")

    if local_only:
        if parsed.username is not None or parsed.password is not None:
            raise MuseSecurityError(
                "FORBIDDEN_LOCAL_PROXY_CREDENTIALS: local_proxy_url must not embed credentials; use proxy_bao"
            )
        if host not in MUSE_LOCAL_PROXY_LOOPBACK_HOSTS:
            raise MuseSecurityError(
                f"FORBIDDEN_LOCAL_PROXY_HOST: {host!r} is not a local loopback address"
            )

    host_fmt = f"[{host}]" if ":" in host else host
    secrets: List[str] = []
    auth_prefix = ""
    if parsed.username is not None or parsed.password is not None:
        user_raw = parsed.username or ""
        pass_raw = parsed.password or ""
        if user_raw:
            secrets.append(user_raw)
            secrets.append(urllib.parse.unquote(user_raw))
        if pass_raw:
            secrets.append(pass_raw)
            secrets.append(urllib.parse.unquote(pass_raw))
        if parsed.password is not None:
            auth_prefix = f"{user_raw}:{pass_raw}@"
        else:
            auth_prefix = f"{user_raw}@"
    canonical = f"{scheme}://{auth_prefix}{host_fmt}:{port}"
    secrets.append(canonical)
    if raw != canonical:
        secrets.append(raw)
    return canonical, [s for s in secrets if s and len(s) >= 4]


def validate_local_proxy_url(raw_url: Any) -> str:
    """Validate a loopback-only, credential-free `local_proxy_url`."""
    canonical, _ = validate_proxy_url(raw_url, local_only=True)
    return canonical


def validate_expected_exit_ip(raw_ip: Any) -> str:
    """Validate and canonicalize an IPv4/IPv6 expected exit IP."""
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        raise ValueError("INVALID_EXPECTED_EXIT_IP: expected_exit_ip must be a non-empty IP string")
    try:
        ip_obj = ipaddress.ip_address(raw_ip.strip())
    except ValueError as exc:
        raise ValueError(f"INVALID_EXPECTED_EXIT_IP: {raw_ip!r}") from exc
    return str(ip_obj)


def normalize_fingerprint_config(
    raw_fp: Any,
    *,
    allow_none: bool = True,
) -> Optional[Dict[str, str]]:
    """Validate and normalize a client fingerprint specification against the supported whitelist."""
    if raw_fp is None:
        if allow_none:
            return None
        raise ValueError("INVALID_FINGERPRINT: fingerprint configuration cannot be None")
    if not isinstance(raw_fp, Mapping):
        raise ValueError("INVALID_FINGERPRINT: fingerprint must be a JSON object")

    unknown = set(str(k).strip() for k in raw_fp.keys()) - MUSE_ALLOWED_FINGERPRINT_KEYS
    if unknown:
        raise MuseSecurityError(f"FORBIDDEN_FINGERPRINT_KEYS: unsupported keys {sorted(unknown)}")

    merged: Dict[str, Any] = {}
    preset_raw = raw_fp.get("preset")
    if preset_raw is not None and str(preset_raw).strip():
        preset_name = str(preset_raw).strip()
        if preset_name not in MUSE_FINGERPRINT_PRESETS:
            raise MuseSecurityError(f"UNSUPPORTED_FINGERPRINT_PRESET: {preset_name!r}")
        merged.update(MUSE_FINGERPRINT_PRESETS[preset_name])
        merged["preset"] = preset_name

    for key in ("impersonate", "user_agent", "accept_language", "sec_ch_ua", "sec_ch_ua_platform", "timezone", "os"):
        if key in raw_fp and raw_fp[key] is not None:
            merged[key] = raw_fp[key]

    imp = str(merged.get("impersonate") or "").strip()
    if imp not in MUSE_ALLOWED_IMPERSONATES:
        raise MuseSecurityError(
            f"UNSUPPORTED_IMPERSONATE: {imp!r} not in {sorted(MUSE_ALLOWED_IMPERSONATES)}"
        )

    ua = str(merged.get("user_agent") or "").strip()
    if not ua or len(ua) < 16 or len(ua) > 512 or _THREAD_OR_REF_CONTROL_RE.search(ua):
        raise ValueError("INVALID_USER_AGENT: user_agent must be 16..512 chars without control characters")
    if not all(32 <= ord(ch) <= 126 for ch in ua):
        raise ValueError("INVALID_USER_AGENT: user_agent must contain printable ASCII only")
    if ua.lower().startswith(("curl/", "python-", "httpx/", "aiohttp/")):
        raise MuseSecurityError("INVALID_USER_AGENT: non-browser User-Agent prefix rejected")
    if _contains_forbidden_secret_text(ua):
        raise MuseSecurityError("FORBIDDEN_META_VALUE: secret-like content forbidden in user_agent")

    out: Dict[str, str] = {"impersonate": imp, "user_agent": ua}
    if merged.get("preset"):
        out["preset"] = str(merged["preset"]).strip()

    if merged.get("os") is not None and str(merged["os"]).strip():
        os_val = str(merged["os"]).strip().lower()
        if os_val not in MUSE_ALLOWED_FINGERPRINT_OS:
            raise ValueError(f"INVALID_FINGERPRINT_OS: {os_val!r}")
        out["os"] = os_val

    al_raw = merged.get("accept_language")
    if al_raw is not None and str(al_raw).strip():
        al = str(al_raw).strip()
        if _THREAD_OR_REF_CONTROL_RE.search(al) or not _ACCEPT_LANGUAGE_RE.fullmatch(al):
            raise ValueError(f"INVALID_ACCEPT_LANGUAGE: {al!r}")
        out["accept_language"] = al
    else:
        out["accept_language"] = "en-US,en;q=0.9"

    for ch_key, max_l in (("sec_ch_ua", 256), ("sec_ch_ua_platform", 64)):
        val = merged.get(ch_key)
        if val is not None and str(val).strip():
            s = str(val).strip()
            if len(s) > max_l or _THREAD_OR_REF_CONTROL_RE.search(s) or not all(32 <= ord(c) <= 126 for c in s):
                raise ValueError(f"INVALID_{ch_key.upper()}: invalid header characters or length")
            out[ch_key] = s

    tz_raw = merged.get("timezone")
    if tz_raw is not None and str(tz_raw).strip():
        tz = str(tz_raw).strip()
        if ".." in tz or not _TIMEZONE_RE.fullmatch(tz):
            raise ValueError(f"INVALID_TIMEZONE: {tz!r}")
        out["timezone"] = tz

    return out


def recommend_fingerprint(
    existing_metas: Sequence[Mapping[str, Any]],
    *,
    preferred_os: Optional[str] = None,
) -> Dict[str, str]:
    """Recommend a valid, non-colliding client fingerprint without any profile count cap."""
    used_sigs: Set[str] = set()
    used_presets: Set[str] = set()
    for meta in existing_metas:
        fp = meta.get("fingerprint") if isinstance(meta, Mapping) else None
        if isinstance(fp, Mapping):
            if fp.get("preset"):
                used_presets.add(str(fp["preset"]))
            try:
                norm = normalize_fingerprint_config(fp)
            except Exception:
                norm = None
            if norm:
                used_sigs.add(json.dumps(norm, sort_keys=True))

    pref_os = str(preferred_os).strip().lower() if preferred_os else None
    ordered_presets = [
        (name, cfg)
        for name, cfg in MUSE_FINGERPRINT_PRESETS.items()
        if pref_os is None or cfg.get("os") == pref_os
    ]
    if not ordered_presets:
        ordered_presets = list(MUSE_FINGERPRINT_PRESETS.items())

    for name, _cfg in ordered_presets:
        if name not in used_presets:
            cand = normalize_fingerprint_config({"preset": name})
            assert cand is not None
            if json.dumps(cand, sort_keys=True) not in used_sigs:
                return cand

    # Unlimited custom combination fallback when all built-in presets are already in use.
    extra_timezones = (
        "UTC",
        "America/New_York",
        "America/Los_Angeles",
        "America/Chicago",
        "America/Denver",
        "America/Toronto",
        "Europe/London",
        "Europe/Berlin",
        "Europe/Paris",
        "Europe/Amsterdam",
        "Asia/Singapore",
        "Asia/Tokyo",
        "Asia/Seoul",
        "Australia/Sydney",
    )
    extra_langs = (
        "en-US,en;q=0.9",
        "en-GB,en;q=0.9",
        "en-CA,en;q=0.9",
        "en-AU,en;q=0.9",
        "en-US,en;q=0.8",
        "en-GB,en;q=0.8",
    )
    for lang in extra_langs:
        for tz in extra_timezones:
            for name, _cfg in ordered_presets:
                cand = normalize_fingerprint_config(
                    {"preset": name, "accept_language": lang, "timezone": tz}
                )
                assert cand is not None
                if json.dumps(cand, sort_keys=True) not in used_sigs:
                    return cand

    # Deterministic fallback beyond preset x lang x tz matrix.
    idx = len(existing_metas) + 1
    base_name = ordered_presets[idx % len(ordered_presets)][0]
    cand = normalize_fingerprint_config(
        {"preset": base_name, "accept_language": f"en-US,en;q=0.{5 + (idx % 5)}"}
    )
    assert cand is not None
    return cand


def sanitize_profile_metadata(meta: Mapping[str, Any]) -> Dict[str, Any]:
    """Validate profile metadata, egress config, fingerprint config, and reject any embedded secrets."""
    if not isinstance(meta, Mapping):
        raise ValueError("INVALID_PROFILE_META: metadata must be a mapping")
    _scan_nested_forbidden_meta(meta)

    clean: Dict[str, Any] = {}
    for k, v in meta.items():
        ks = str(k).strip()
        if not ks:
            raise ValueError("INVALID_PROFILE_META: metadata key cannot be empty")
        clean[ks] = v

    email = clean.get("email")
    if email is not None and str(email).strip():
        es = str(email).strip()
        if not _EMAIL_BASIC_RE.fullmatch(es):
            raise ValueError(f"INVALID_EMAIL: {es!r}")
        clean["email"] = es

    bp = clean.get("browser_profile")
    if bp is not None and str(bp).strip():
        clean["browser_profile"] = validate_profile_name(str(bp).strip())

    raw_mode = clean.get("egress_mode")
    if raw_mode is not None and str(raw_mode).strip():
        mode = str(raw_mode).strip().lower()
        if mode not in MUSE_EGRESS_MODES:
            raise MuseSecurityError(
                f"UNSUPPORTED_EGRESS_MODE: {raw_mode!r} not in {sorted(MUSE_EGRESS_MODES)}"
            )
        clean["egress_mode"] = mode
    else:
        mode = "direct"

    has_bao_ref = clean.get("proxy_bao_ref") is not None and str(clean.get("proxy_bao_ref")).strip() != ""
    has_bao_field = clean.get("proxy_bao_field") is not None and str(clean.get("proxy_bao_field")).strip() != ""
    has_local_url = clean.get("local_proxy_url") is not None and str(clean.get("local_proxy_url")).strip() != ""

    if mode == "proxy_bao":
        if not has_bao_ref:
            raise MuseSecurityError("MISSING_PROXY_BAO_REF: egress_mode='proxy_bao' requires proxy_bao_ref")
        if has_local_url:
            raise MuseSecurityError("CONFLICTING_EGRESS_CONFIG: proxy_bao cannot also specify local_proxy_url")
        ref_val, field_val = validate_proxy_bao_ref(
            clean["proxy_bao_ref"],
            field=clean.get("proxy_bao_field"),
        )
        clean["proxy_bao_ref"] = ref_val
        if field_val is not None:
            clean["proxy_bao_field"] = field_val
        else:
            clean.pop("proxy_bao_field", None)
        clean.pop("local_proxy_url", None)
    elif mode == "local_proxy":
        if not has_local_url:
            raise MuseSecurityError("MISSING_LOCAL_PROXY_URL: egress_mode='local_proxy' requires local_proxy_url")
        if has_bao_ref or has_bao_field:
            raise MuseSecurityError("CONFLICTING_EGRESS_CONFIG: local_proxy cannot also specify proxy_bao_ref")
        clean["local_proxy_url"] = validate_local_proxy_url(clean["local_proxy_url"])
        clean.pop("proxy_bao_ref", None)
        clean.pop("proxy_bao_field", None)
    else:
        if has_bao_ref or has_bao_field or has_local_url:
            raise MuseSecurityError(
                "CONFLICTING_EGRESS_CONFIG: egress_mode='direct' cannot specify proxy_bao_ref or local_proxy_url"
            )
        clean.pop("proxy_bao_ref", None)
        clean.pop("proxy_bao_field", None)
        clean.pop("local_proxy_url", None)

    for opt_scalar in ("egress_pool_node", "egress_provider", "egress_region", "mail_account", "vm_id", "node_id"):
        if opt_scalar in clean and clean[opt_scalar] is not None and str(clean[opt_scalar]).strip():
            clean[opt_scalar] = _validate_non_secret_scalar(clean[opt_scalar], field_name=opt_scalar)
        elif opt_scalar in clean:
            clean.pop(opt_scalar, None)

    if "expected_exit_ip" in clean and clean["expected_exit_ip"] is not None and str(clean["expected_exit_ip"]).strip():
        clean["expected_exit_ip"] = validate_expected_exit_ip(clean["expected_exit_ip"])
    elif "expected_exit_ip" in clean:
        clean.pop("expected_exit_ip", None)

    if "fingerprint" in clean:
        if clean["fingerprint"] is None:
            clean.pop("fingerprint", None)
        else:
            clean["fingerprint"] = normalize_fingerprint_config(clean["fingerprint"], allow_none=False)

    return clean


def extract_egress_spec(meta: Mapping[str, Any]) -> Dict[str, Any]:
    """Extract normalized egress fields (omitted `egress_mode` defaults to `'direct'`)."""
    raw_mode = str(meta.get("egress_mode") or "direct").strip().lower() or "direct"
    spec: Dict[str, Any] = {"egress_mode": raw_mode}
    for k in (
        "proxy_bao_ref",
        "proxy_bao_field",
        "local_proxy_url",
        "egress_pool_node",
        "expected_exit_ip",
        "egress_provider",
        "egress_region",
    ):
        v = meta.get(k)
        if v is not None and str(v).strip():
            spec[k] = str(v).strip()
    return spec


def extract_fingerprint_spec(meta: Mapping[str, Any]) -> Optional[Dict[str, str]]:
    """Extract canonical normalized fingerprint dict or None if unset."""
    fp = meta.get("fingerprint")
    if fp is None:
        return None
    return normalize_fingerprint_config(fp, allow_none=True)


def load_profile_meta(paths: MuseProfilePaths, *, fix_perms: bool = False) -> Dict[str, Any]:
    """Load `profile.json` if present (strictly read-only by default; creates nothing, rejects symlinks)."""
    _reject_if_symlink(paths.profile_meta_file, "profile.json")
    if not os.path.exists(paths.profile_meta_file):
        return {}
    st = os.lstat(paths.profile_meta_file)
    if not stat.S_ISREG(st.st_mode):
        raise MuseSecurityError(f"NOT_REGULAR_FILE: profile.json must be a regular file ({paths.profile_meta_file!r})")
    if fix_perms:
        ensure_file_0600(paths.profile_meta_file, label="profile.json")
    with open(paths.profile_meta_file, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict):
        raise MuseSecurityError("INVALID_PROFILE_META: profile.json must contain a JSON object")
    return data


def load_validated_profile_meta(paths: MuseProfilePaths, *, fix_perms: bool = False) -> Dict[str, Any]:
    """Load and strictly validate `profile.json` if present (returns `{}` when absent)."""
    raw = load_profile_meta(paths, fix_perms=fix_perms)
    if not raw:
        return {}
    return sanitize_profile_metadata(raw)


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
    timezone_override: Optional[str] = None,
) -> Dict[str, str]:
    """Construct a minimal, secret-free child environment with isolated `HOME` & `XDG_CONFIG_HOME`.

    Never mutates `os.environ` and never inherits OpenBao/Vault/CloudMail/Bot/API credentials
    or parent proxy environment variables (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`).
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
    for pkey in _PROXY_ENV_STRIP_KEYS:
        env.pop(pkey, None)
    env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
    env.setdefault("LANG", "C.UTF-8")
    env["HOME"] = home_str
    env["XDG_CONFIG_HOME"] = os.path.join(home_str, ".config")
    env["MUSE_CLI_UI"] = "plain"
    if timezone_override is not None and str(timezone_override).strip():
        tz = str(timezone_override).strip()
        if ".." in tz or not _TIMEZONE_RE.fullmatch(tz):
            raise ValueError(f"INVALID_TIMEZONE: {tz!r}")
        env["TZ"] = tz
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
    pass_fds: Sequence[int] = (),
) -> MuseCommandResult:
    """Execute `muse-cli` with `shell=False`, `start_new_session=True`, and process-tree kill on timeout/cancel."""
    start = time.monotonic()
    popen_kwargs: Dict[str, Any] = {
        "cwd": cwd,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "env": dict(env),
        "start_new_session": True,
        "shell": False,
    }
    if pass_fds:
        popen_kwargs["pass_fds"] = tuple(int(fd) for fd in pass_fds)
    proc = popen_fn(
        list(argv),
        **popen_kwargs,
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
    finally:
        for stream in (getattr(proc, "stdout", None), getattr(proc, "stderr", None)):
            if stream is not None:
                with contextlib.suppress(Exception):
                    stream.close()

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


# ---------------------------------------------------------------- OpenBao Proxy & Controlled Runtime
def _resolve_bao_binary(env: Optional[Mapping[str, str]] = None, bao_bin: Optional[str] = None) -> str:
    e = os.environ if env is None else env
    raw = bao_bin or str(e.get("AGY_BAO_BIN") or "").strip()
    if not raw:
        local_bao = os.path.join(os.path.expanduser("~"), ".local", "bin", "bao")
        if os.path.isfile(local_bao) and os.access(local_bao, os.X_OK):
            raw = local_bao
        else:
            found = shutil.which("bao", path=e.get("PATH"))
            if found:
                raw = found
    if not raw:
        raise MuseExecutionError("OPENBAO_UNAVAILABLE: 'bao' CLI binary not found")
    if any(ch in raw for ch in ("\x00", "\r", "\n", ";", "|", "&", "$", "`", " ")):
        raise MuseSecurityError(f"FORBIDDEN_BINARY: unsafe characters in bao path: {raw!r}")
    if not os.path.isabs(raw):
        raise MuseSecurityError(f"FORBIDDEN_BINARY: bao binary path must be absolute: {raw!r}")
    real_bao = os.path.realpath(raw)
    if not os.path.isfile(real_bao) or not os.access(real_bao, os.X_OK):
        raise MuseExecutionError(f"OPENBAO_UNAVAILABLE: bao binary is not executable: {real_bao!r}")
    return real_bao


def _parse_bao_proxy_payload(raw_text: str, *, ref: str) -> Tuple[str, List[str]]:
    raw = str(raw_text or "").strip()
    if not raw:
        raise MuseExecutionError(f"OPENBAO_EMPTY_PROXY: OpenBao ref {ref!r} returned empty proxy payload")
    secrets_found: List[str] = [raw] if len(raw) >= 4 else []
    try:
        if raw.startswith("{"):
            payload = json.loads(raw)
            if not isinstance(payload, dict):
                raise ValueError(f"OpenBao ref {ref!r} JSON payload must be an object")
            for k in ("username", "user", "password", "pass", "url", "proxy", "proxy_url", "server"):
                v = payload.get(k)
                if isinstance(v, str) and len(v.strip()) >= 4:
                    secrets_found.append(v.strip())
            if isinstance(payload.get("url"), str) and payload["url"].strip():
                url_cand = payload["url"].strip()
            elif isinstance(payload.get("proxy_url"), str) and payload["proxy_url"].strip():
                url_cand = payload["proxy_url"].strip()
            elif isinstance(payload.get("proxy"), str) and payload["proxy"].strip():
                url_cand = payload["proxy"].strip()
            elif isinstance(payload.get("server"), str) and payload["server"].strip():
                srv = payload["server"].strip()
                parsed_srv = urllib.parse.urlsplit(srv)
                u_val = payload.get("username") if payload.get("username") is not None else payload.get("user")
                p_val = payload.get("password") if payload.get("password") is not None else payload.get("pass")
                if u_val is not None or p_val is not None:
                    u_enc = urllib.parse.quote(str(u_val or ""), safe="")
                    p_enc = urllib.parse.quote(str(p_val or ""), safe="")
                    auth = f"{u_enc}:{p_enc}@" if p_val is not None else f"{u_enc}@"
                    url_cand = f"{parsed_srv.scheme}://{auth}{parsed_srv.netloc}"
                else:
                    url_cand = srv
            elif payload.get("host") and payload.get("port") is not None:
                scheme = str(payload.get("scheme") or "socks5h").strip().lower()
                host_raw = str(payload["host"]).strip()
                host_fmt = f"[{host_raw}]" if ":" in host_raw and not host_raw.startswith("[") else host_raw
                port_s = str(payload["port"]).strip()
                u_val = payload.get("username") if payload.get("username") is not None else payload.get("user")
                p_val = payload.get("password") if payload.get("password") is not None else payload.get("pass")
                auth = ""
                if u_val is not None or p_val is not None:
                    u_enc = urllib.parse.quote(str(u_val or ""), safe="")
                    p_enc = urllib.parse.quote(str(p_val or ""), safe="")
                    auth = f"{u_enc}:{p_enc}@" if p_val is not None else f"{u_enc}@"
                url_cand = f"{scheme}://{auth}{host_fmt}:{port_s}"
            else:
                raise ValueError(f"OpenBao ref {ref!r} JSON missing proxy URL or host/port fields")
            canonical, url_secrets = validate_proxy_url(url_cand, local_only=False)
            secrets_found.extend(url_secrets)
            return canonical, secrets_found

        canonical, url_secrets = validate_proxy_url(raw, local_only=False)
        secrets_found.extend(url_secrets)
        return canonical, secrets_found
    except Exception as exc:
        safe_msg = scrub_muse_secrets(str(exc), extra_secrets=secrets_found)
        if isinstance(exc, MuseSecurityError):
            raise MuseSecurityError(safe_msg) from None
        raise MuseExecutionError(f"OPENBAO_INVALID_PROXY: {safe_msg}") from None


def resolve_proxy_bao_ref(
    bao_ref: str,
    *,
    bao_field: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
    bao_bin: Optional[str] = None,
    timeout_sec: float = 15.0,
) -> Tuple[str, List[str]]:
    """Resolve `proxy_bao_ref` in memory via OpenBao (`bao get`) with fail-closed redaction."""
    clean_ref, clean_field = validate_proxy_bao_ref(bao_ref, field=bao_field)
    if "#" in clean_ref:
        secret_path, embedded_field = clean_ref.split("#", 1)
        effective_field: Optional[str] = embedded_field
    else:
        secret_path = clean_ref
        effective_field = clean_field

    e = os.environ if env is None else env
    cmd_tail = ["get", secret_path]
    if effective_field:
        cmd_tail.extend(["--field", effective_field])

    try:
        if bao_runner is not None:
            rc, out, err = bao_runner(["bao", *cmd_tail], dict(e))
        else:
            resolved_bao = _resolve_bao_binary(env=e, bao_bin=bao_bin)
            proc = subprocess.run(
                [resolved_bao, *cmd_tail],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=float(timeout_sec),
                env=dict(e),
                shell=False,
                check=False,
            )
            rc, out, err = int(proc.returncode), proc.stdout or "", proc.stderr or ""
    except Exception as exc:
        raise MuseExecutionError(
            scrub_muse_secrets(f"OPENBAO_RESOLVE_FAILED: {exc}")
        ) from None

    if int(rc) != 0:
        detail = scrub_muse_secrets(err or out or f"exit {rc}")
        raise MuseExecutionError(
            f"OPENBAO_RESOLVE_FAILED: failed to resolve {clean_ref!r} (exit {rc}): {detail}"
        )

    return _parse_bao_proxy_payload(out, ref=clean_ref)


def derive_muse_python(resolved_muse_bin: str) -> str:
    """Strictly derive controlled `python` interpreter in the same directory as `resolved_muse_bin`."""
    if not resolved_muse_bin or not os.path.isabs(resolved_muse_bin):
        raise MuseSecurityError(f"FORBIDDEN_RUNTIME_PYTHON: invalid resolved binary {resolved_muse_bin!r}")
    bin_dir = os.path.dirname(os.path.abspath(resolved_muse_bin))
    _reject_if_symlink(bin_dir, "muse-cli bin dir")
    for candidate_name in ("python", "python3"):
        cand = os.path.join(bin_dir, candidate_name)
        if os.path.dirname(cand) != bin_dir:
            continue
        if not os.path.exists(cand):
            continue
        if not os.path.isfile(cand) or not os.access(cand, os.X_OK):
            raise MuseSecurityError(
                f"FORBIDDEN_RUNTIME_PYTHON: sibling {candidate_name!r} is not an executable file ({cand!r})"
            )
        real_cand = os.path.realpath(cand)
        if not os.path.isfile(real_cand) or not os.access(real_cand, os.X_OK):
            raise MuseSecurityError(
                f"FORBIDDEN_RUNTIME_PYTHON: resolved python target is not executable ({real_cand!r})"
            )
        if not os.path.basename(real_cand).startswith("python"):
            raise MuseSecurityError(
                f"FORBIDDEN_RUNTIME_PYTHON: unexpected interpreter target {os.path.basename(real_cand)!r}"
            )
        return cand
    raise MuseSecurityError(
        f"FORBIDDEN_RUNTIME_PYTHON: controlled python interpreter not found alongside {resolved_muse_bin!r}"
    )


def validate_muse_runtime_script() -> str:
    """Return fixed, non-symlink path to built-in `bridge/muse_cli_runtime.py`."""
    runtime_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "muse_cli_runtime.py")
    _reject_if_symlink(runtime_path, "muse_cli_runtime.py")
    if not os.path.isfile(runtime_path):
        raise MuseSecurityError(f"MISSING_RUNTIME_ADAPTER: {runtime_path!r} does not exist")
    return runtime_path


@dataclasses.dataclass(frozen=True)
class MuseExecutionPlan:
    """Validated, fail-closed execution plan shared by `muse_ctl` and `MuseCliDriver`."""

    paths: MuseProfilePaths
    meta: Dict[str, Any]
    egress_mode: str
    fingerprint: Optional[Dict[str, str]]
    argv: Tuple[str, ...]
    child_env: Dict[str, str]
    runtime_payload: Optional[Dict[str, Any]]
    extra_secrets: Tuple[str, ...]
    uses_runtime_adapter: bool


def _profile_extra_env(meta: Mapping[str, Any]) -> Dict[str, str]:
    extra: Dict[str, str] = {}
    if meta.get("vm_id") is not None and str(meta.get("vm_id")).strip():
        extra["MUSE_VM_ID"] = str(meta["vm_id"]).strip()
    if meta.get("node_id") is not None and str(meta.get("node_id")).strip():
        extra["MUSE_NODE_ID"] = str(meta["node_id"]).strip()
    return extra


def prepare_muse_execution(
    *,
    profile: str,
    resolved_bin: str,
    muse_args: Sequence[str],
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
    bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
    create_profile_dirs: bool = True,
) -> MuseExecutionPlan:
    """Load/validate profile config, resolve egress in memory, and build fail-closed execution plan."""
    clean_profile = validate_profile_name(profile)
    paths = resolve_profile_paths(clean_profile, base_dir=base_dir, create=False)
    meta = load_validated_profile_meta(paths, fix_perms=False)
    egress_spec = extract_egress_spec(meta)
    egress_mode = str(egress_spec["egress_mode"])
    fingerprint = extract_fingerprint_spec(meta)

    proxy_url: Optional[str] = None
    extra_secrets: List[str] = []

    if egress_mode == "proxy_bao":
        proxy_url, bao_secrets = resolve_proxy_bao_ref(
            str(egress_spec["proxy_bao_ref"]),
            bao_field=egress_spec.get("proxy_bao_field"),
            env=env,
            bao_runner=bao_runner,
        )
        extra_secrets.extend(bao_secrets)
    elif egress_mode == "local_proxy":
        proxy_url = validate_local_proxy_url(egress_spec["local_proxy_url"])
    elif egress_mode != "direct":
        raise MuseSecurityError(f"UNSUPPORTED_EGRESS_MODE: {egress_mode!r}")

    uses_runtime = (egress_mode != "direct") or (fingerprint is not None)
    if uses_runtime:
        py_bin = derive_muse_python(resolved_bin)
        runtime_script = validate_muse_runtime_script()
        exec_argv: Tuple[str, ...] = (py_bin, "-B", runtime_script)
        runtime_payload: Optional[Dict[str, Any]] = {
            "mode": "cli",
            "egress_mode": egress_mode,
            "proxy_url": proxy_url,
            "fingerprint": fingerprint,
            "muse_args": list(muse_args),
            "expected_bin": resolved_bin,
        }
    else:
        exec_argv = (resolved_bin, *muse_args)
        runtime_payload = None

    if create_profile_dirs:
        paths = resolve_profile_paths(clean_profile, base_dir=base_dir, create=True)

    tz_override = fingerprint.get("timezone") if fingerprint else None
    child_env = build_minimal_muse_env(
        paths.home_dir,
        source_env=env,
        extra_env=_profile_extra_env(meta),
        timezone_override=tz_override,
    )
    return MuseExecutionPlan(
        paths=paths,
        meta=meta,
        egress_mode=egress_mode,
        fingerprint=fingerprint,
        argv=exec_argv,
        child_env=child_env,
        runtime_payload=runtime_payload,
        extra_secrets=tuple(sorted(set(s for s in extra_secrets if s and len(s) >= 4), key=len, reverse=True)),
        uses_runtime_adapter=uses_runtime,
    )


def rebind_execution_plan_args(plan: MuseExecutionPlan, full_argv: Sequence[str]) -> MuseExecutionPlan:
    """Return a copy of `plan` bound to a new `build_muse_cli_argv()` command without re-resolving OpenBao."""
    if not plan.uses_runtime_adapter or plan.runtime_payload is None:
        return dataclasses.replace(plan, argv=tuple(full_argv))
    new_payload = dict(plan.runtime_payload)
    new_payload["muse_args"] = list(full_argv[1:])
    return dataclasses.replace(plan, runtime_payload=new_payload)


def run_muse_execution_plan(
    plan: MuseExecutionPlan,
    *,
    cwd: Optional[str] = None,
    timeout_sec: Optional[float] = 120.0,
    cancel_event: Optional[threading.Event] = None,
    extra_secrets: Sequence[str] = (),
    popen_fn: Any = subprocess.Popen,
) -> MuseCommandResult:
    """Execute a prepared `MuseExecutionPlan`, passing runtime config over an anonymous `os.pipe()`."""
    merged_secrets = list(plan.extra_secrets) + list(extra_secrets)
    if plan.runtime_payload is None:
        return run_muse_subprocess(
            plan.argv,
            env=plan.child_env,
            cwd=cwd,
            timeout_sec=timeout_sec,
            cancel_event=cancel_event,
            extra_secrets=merged_secrets,
            popen_fn=popen_fn,
        )

    payload_bytes = json.dumps(plan.runtime_payload, ensure_ascii=False).encode("utf-8")
    read_fd, write_fd = os.pipe()
    try:
        os.set_inheritable(read_fd, True)
        os.set_inheritable(write_fd, False)
        total = 0
        while total < len(payload_bytes):
            written = os.write(write_fd, payload_bytes[total:])
            if written <= 0:
                raise MuseExecutionError("RUNTIME_PIPE_WRITE_FAILED: unable to write runtime config to pipe")
            total += written
        os.close(write_fd)
        write_fd = -1

        child_env = dict(plan.child_env)
        child_env["MUSE_CTL_RUNTIME_FD"] = str(read_fd)
        return run_muse_subprocess(
            plan.argv,
            env=child_env,
            cwd=cwd,
            timeout_sec=timeout_sec,
            cancel_event=cancel_event,
            extra_secrets=merged_secrets,
            popen_fn=popen_fn,
            pass_fds=(read_fd,),
        )
    except Exception as exc:
        safe_msg = scrub_muse_secrets(str(exc), extra_secrets=merged_secrets)
        if isinstance(exc, MuseSecurityError):
            raise MuseSecurityError(safe_msg) from None
        if isinstance(exc, MuseExecutionError):
            raise MuseExecutionError(
                safe_msg,
                returncode=exc.returncode,
                timed_out=exc.timed_out,
            ) from None
        raise MuseExecutionError(safe_msg) from None
    finally:
        if write_fd >= 0:
            with contextlib.suppress(OSError):
                os.close(write_fd)
        with contextlib.suppress(OSError):
            os.close(read_fd)


# ---------------------------------------------------------------- Browser Registry Isolation & Consistency
def _default_browser_profiles_file(env: Optional[Mapping[str, str]] = None) -> str:
    e = os.environ if env is None else env
    home_dir = str(e.get("HOME") or "").strip() or os.path.expanduser("~")
    return os.path.join(os.path.abspath(os.path.expanduser(home_dir)), ".config", "agy-live-browser", "profiles.json")


def _default_browser_profiles_dir(env: Optional[Mapping[str, str]] = None) -> str:
    e = os.environ if env is None else env
    home_dir = str(e.get("HOME") or "").strip() or os.path.expanduser("~")
    return os.path.join(os.path.abspath(os.path.expanduser(home_dir)), ".local", "share", "camoufox-profiles")


def collect_protected_browser_names(env: Optional[Mapping[str, str]] = None) -> Set[str]:
    e = os.environ if env is None else env
    names: Set[str] = set(PROTECTED_BROWSER_PROFILES)
    for key in _PROTECTED_BROWSER_ENV_SINGLE:
        val = str(e.get(key) or "").strip()
        if val:
            names.add(val)
    for key in _PROTECTED_BROWSER_ENV_LIST:
        raw = str(e.get(key) or "").strip()
        if raw:
            for item in re.split(r"[,:]", raw):
                tok = item.strip()
                if tok:
                    names.add(tok)
    return names


def load_browser_registry_readonly(registry_path: str) -> Dict[str, Dict[str, Any]]:
    _reject_if_symlink(registry_path, "browser profiles registry")
    if not os.path.exists(registry_path):
        return {}
    st = os.lstat(registry_path)
    if not stat.S_ISREG(st.st_mode):
        raise MuseSecurityError(f"INVALID_BROWSER_REGISTRY: {registry_path!r} must be a regular non-symlink file")
    try:
        with open(registry_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception as exc:
        raise MuseSecurityError(f"INVALID_BROWSER_REGISTRY: failed to parse {registry_path!r}: {exc}") from exc
    if not isinstance(raw, dict):
        raise MuseSecurityError("INVALID_BROWSER_REGISTRY: registry root must be a JSON object")
    entries_raw = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else raw
    if not isinstance(entries_raw, dict):
        raise MuseSecurityError("INVALID_BROWSER_REGISTRY: profiles mapping must be a JSON object")
    out: Dict[str, Dict[str, Any]] = {}
    for k, v in entries_raw.items():
        if isinstance(v, dict):
            out[str(k)] = dict(v)
    return out


def is_registry_entry_protected(name: str, entry: Mapping[str, Any], protected_names_lower: Set[str]) -> bool:
    if name.strip().lower() in protected_names_lower:
        return True
    if bool(entry.get("pinned")):
        return True
    if bool(entry.get("allow_google")):
        return True
    if bool(entry.get("is_primary")):
        return True
    if bool(entry.get("protected")):
        return True
    return False


def _dirs_collide(dir_a: str, dir_b: str) -> bool:
    real_a = os.path.realpath(os.path.abspath(dir_a))
    real_b = os.path.realpath(os.path.abspath(dir_b))
    if real_a == real_b:
        return True
    try:
        common = os.path.commonpath([real_a, real_b])
    except ValueError:
        return False
    return common in (real_a, real_b)


def validate_browser_profile_isolation(
    browser_profile: Any,
    *,
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profile_dir: Optional[Union[str, os.PathLike[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Fail-closed MC5/MI7 isolation check for binding or relogin with `browser_profile`."""
    e = os.environ if env is None else env
    if not isinstance(browser_profile, str) or not browser_profile.strip():
        raise MuseSecurityError(
            "MISSING_BROWSER_PROFILE: requires an explicit isolated non-protected browser_profile"
        )
    try:
        clean_bp = validate_profile_name(browser_profile.strip())
    except ValueError as exc:
        raise MuseSecurityError(f"INVALID_BROWSER_PROFILE: {exc}") from exc

    protected_names = collect_protected_browser_names(e)
    protected_names_lower = {n.lower() for n in protected_names}
    if clean_bp.lower() in protected_names_lower:
        raise MuseSecurityError(
            f"PROTECTED_BROWSER_PROFILE: browser_profile {clean_bp!r} is protected and forbidden for muse-cli"
        )

    reg_raw = (
        str(browser_profiles_path)
        if browser_profiles_path is not None
        else (str(e.get("AGY_LIVE_BROWSER_PROFILES_FILE") or "").strip() or _default_browser_profiles_file(e))
    )
    registry_path = os.path.abspath(os.path.expanduser(reg_raw))

    data_raw = (
        str(browser_profiles_dir)
        if browser_profiles_dir is not None
        else (str(e.get("AGY_LIVE_BROWSER_PROFILES_DIR") or "").strip() or _default_browser_profiles_dir(e))
    )
    profiles_data_dir = os.path.abspath(os.path.expanduser(data_raw))
    _reject_if_symlink(profiles_data_dir, "browser_profiles_dir")

    registry = load_browser_registry_readonly(registry_path)
    target_entry = registry.get(clean_bp)
    if target_entry is not None and is_registry_entry_protected(clean_bp, target_entry, protected_names_lower):
        raise MuseSecurityError(
            f"PROTECTED_BROWSER_PROFILE: registry entry {clean_bp!r} is marked pinned/allow_google/is_primary"
        )

    protected_dirs: List[str] = []
    for name, entry in registry.items():
        if is_registry_entry_protected(name, entry, protected_names_lower):
            raw_dir = str(entry.get("user_data_dir") or "").strip()
            pdir = os.path.abspath(os.path.expanduser(raw_dir)) if raw_dir else os.path.join(profiles_data_dir, name)
            protected_dirs.append(pdir)
    for key in _PROTECTED_BROWSER_DIR_ENV:
        raw_dir = str(e.get(key) or "").strip()
        if raw_dir:
            protected_dirs.append(os.path.abspath(os.path.expanduser(raw_dir)))

    if browser_profile_dir is not None and str(browser_profile_dir).strip():
        target_dir = os.path.abspath(os.path.expanduser(str(browser_profile_dir).strip()))
    elif target_entry is not None and str(target_entry.get("user_data_dir") or "").strip():
        target_dir = os.path.abspath(os.path.expanduser(str(target_entry["user_data_dir"]).strip()))
    else:
        target_dir = os.path.join(profiles_data_dir, clean_bp)

    _reject_if_symlink(target_dir, "browser_profile_dir")
    parent_dir = os.path.dirname(target_dir)
    if parent_dir:
        _reject_if_symlink(parent_dir, "browser_profile_dir parent")
    if os.path.commonpath([os.path.abspath(profiles_data_dir), target_dir]) == os.path.abspath(profiles_data_dir):
        _ensure_no_symlink_ancestors(target_dir, profiles_data_dir, "browser_profile_dir")

    real_target = os.path.realpath(target_dir)
    for pdir in protected_dirs:
        if _dirs_collide(real_target, pdir):
            raise MuseSecurityError(
                f"BROWSER_PROFILE_COLLISION: browser_profile {clean_bp!r} resolves to protected directory"
            )

    return {
        "browser_profile": clean_bp,
        "browser_profile_dir": real_target,
        "registry_path": registry_path,
        "profiles_data_dir": profiles_data_dir,
        "registered": target_entry is not None,
    }


def _primary_locale_tag(raw_lang: Optional[str]) -> Optional[str]:
    if not raw_lang or not str(raw_lang).strip():
        return None
    head = str(raw_lang).split(",", 1)[0].split(";", 1)[0].strip()
    return head.lower() if head else None


def _browser_entry_proxy_server(entry: Mapping[str, Any]) -> Optional[str]:
    proxy_val = entry.get("proxy")
    raw_srv = ""
    if isinstance(proxy_val, Mapping):
        raw_srv = str(proxy_val.get("server") or "").strip()
    elif isinstance(proxy_val, str):
        raw_srv = proxy_val.strip()
    if not raw_srv:
        return None
    try:
        parsed = urllib.parse.urlsplit(raw_srv)
        scheme = (parsed.scheme or "").lower()
        host = (parsed.hostname or "").lower()
        port = parsed.port
        if scheme and host and port:
            host_fmt = f"[{host}]" if ":" in host else host
            return f"{scheme}://{host_fmt}:{port}"
    except Exception:
        return None
    return raw_srv


def inspect_browser_profile_consistency(
    meta: Mapping[str, Any],
    *,
    registry: Optional[Mapping[str, Mapping[str, Any]]] = None,
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Read-only consistency check between a Muse profile and the `live-browser` registry."""
    bp = str(meta.get("browser_profile") or "").strip()
    if not bp:
        return {"bound": False, "registered": None, "protected": False, "issues": []}

    e = os.environ if env is None else env
    issues: List[Dict[str, str]] = []
    reg_map: Dict[str, Dict[str, Any]] = {}
    if registry is not None:
        reg_map = {str(k): dict(v) for k, v in registry.items()}
    else:
        reg_raw = (
            str(browser_profiles_path)
            if browser_profiles_path is not None
            else (str(e.get("AGY_LIVE_BROWSER_PROFILES_FILE") or "").strip() or _default_browser_profiles_file(e))
        )
        registry_path = os.path.abspath(os.path.expanduser(reg_raw))
        try:
            reg_map = load_browser_registry_readonly(registry_path)
        except Exception as exc:
            issues.append(
                {
                    "code": "BROWSER_REGISTRY_INVALID",
                    "severity": "error",
                    "message": scrub_muse_secrets(str(exc)),
                }
            )
            return {
                "bound": True,
                "browser_profile": bp,
                "registered": False,
                "protected": False,
                "issues": issues,
            }

    try:
        validate_browser_profile_isolation(
            bp,
            browser_profiles_path=browser_profiles_path,
            browser_profiles_dir=browser_profiles_dir,
            env=e,
        )
    except MuseSecurityError as exc:
        issues.append(
            {
                "code": "PROTECTED_BROWSER_PROFILE",
                "severity": "error",
                "message": scrub_muse_secrets(str(exc)),
            }
        )
        return {
            "bound": True,
            "browser_profile": bp,
            "registered": bp in reg_map,
            "protected": True,
            "issues": issues,
        }

    entry = reg_map.get(bp)
    if entry is None:
        issues.append(
            {
                "code": "BROWSER_PROFILE_UNREGISTERED",
                "severity": "warning",
                "message": f"Browser profile {bp!r} is not present in live-browser registry",
            }
        )
        return {
            "bound": True,
            "browser_profile": bp,
            "registered": False,
            "protected": False,
            "issues": issues,
        }

    fp = extract_fingerprint_spec(meta) or {}
    muse_os = str(fp.get("os") or "").strip().lower()
    reg_os = str(entry.get("os") or "").strip().lower()
    if muse_os and reg_os and muse_os != reg_os:
        issues.append(
            {
                "code": "BROWSER_OS_MISMATCH",
                "severity": "warning",
                "message": f"OS mismatch: muse={muse_os!r} vs browser={reg_os!r}",
            }
        )

    muse_lang = _primary_locale_tag(fp.get("accept_language"))
    reg_lang = _primary_locale_tag(str(entry.get("locale") or ""))
    if muse_lang and reg_lang and muse_lang != reg_lang:
        issues.append(
            {
                "code": "BROWSER_LOCALE_MISMATCH",
                "severity": "warning",
                "message": f"Locale mismatch: muse={muse_lang!r} vs browser={reg_lang!r}",
            }
        )

    egress = extract_egress_spec(meta)
    mode = egress["egress_mode"]
    reg_bao = str(entry.get("proxy_bao_ref") or entry.get("bao_ref") or "").strip()
    reg_proxy = _browser_entry_proxy_server(entry)
    if mode == "proxy_bao":
        muse_bao = str(egress.get("proxy_bao_ref") or "").strip()
        if reg_bao:
            if reg_bao != muse_bao:
                issues.append(
                    {
                        "code": "BROWSER_PROXY_MISMATCH",
                        "severity": "warning",
                        "message": f"Proxy OpenBao ref mismatch: muse={muse_bao!r} vs browser={reg_bao!r}",
                    }
                )
        elif not reg_proxy:
            issues.append(
                {
                    "code": "BROWSER_PROXY_MISMATCH",
                    "severity": "warning",
                    "message": "Muse profile uses proxy_bao but browser registry entry has no proxy configured",
                }
            )
    elif mode == "local_proxy":
        muse_lp = str(egress.get("local_proxy_url") or "").strip()
        if reg_bao or not reg_proxy or reg_proxy != muse_lp:
            issues.append(
                {
                    "code": "BROWSER_PROXY_MISMATCH",
                    "severity": "warning",
                    "message": "Local proxy mismatch between Muse profile and browser registry entry",
                }
            )
    else:
        if reg_bao or reg_proxy:
            issues.append(
                {
                    "code": "BROWSER_PROXY_MISMATCH",
                    "severity": "warning",
                    "message": "Muse profile uses direct egress while browser registry entry configures a proxy",
                }
            )

    return {
        "bound": True,
        "browser_profile": bp,
        "registered": True,
        "protected": False,
        "issues": issues,
    }


# ---------------------------------------------------------------- Read-Only Matrix Scan & Collision Checks
def _norm_collision_value(key: str, value: Any) -> Optional[str]:
    if value is None:
        return None
    s = str(value).strip()
    if not s:
        return None
    if key in ("email", "browser_profile", "proxy_bao_ref"):
        return s.lower()
    if key == "expected_exit_ip":
        try:
            return validate_expected_exit_ip(s)
        except ValueError:
            return s.lower()
    if key == "local_proxy_url":
        try:
            return validate_local_proxy_url(s)
        except Exception:
            return s.lower()
    return s


def scan_profiles_readonly(
    *,
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Strictly read-only scan of all Muse profiles under `base_dir` (zero chmod, zero writes, zero Popen)."""
    e = os.environ if env is None else env
    abs_base = resolve_base_dir(base_dir)
    if os.path.exists(abs_base) or os.path.islink(abs_base):
        _reject_if_symlink(abs_base, "base_dir")
    profiles_dir = os.path.join(abs_base, "profiles")
    if os.path.exists(profiles_dir) or os.path.islink(profiles_dir):
        _reject_if_symlink(profiles_dir, "profiles_dir")

    if not os.path.exists(profiles_dir):
        return {
            "ok": True,
            "subcommand": "profile list",
            "base_dir": abs_base,
            "profiles_dir_exists": False,
            "count": 0,
            "valid_count": 0,
            "invalid_count": 0,
            "profiles": [],
            "collisions": [],
        }
    if not os.path.isdir(profiles_dir):
        raise MuseSecurityError(f"NOT_A_DIRECTORY: profiles_dir is not a directory ({profiles_dir!r})")

    reg_raw = (
        str(browser_profiles_path)
        if browser_profiles_path is not None
        else (str(e.get("AGY_LIVE_BROWSER_PROFILES_FILE") or "").strip() or _default_browser_profiles_file(e))
    )
    registry_path = os.path.abspath(os.path.expanduser(reg_raw))
    reg_error: Optional[str] = None
    reg_map: Dict[str, Dict[str, Any]] = {}
    try:
        reg_map = load_browser_registry_readonly(registry_path)
    except Exception as exc:
        reg_error = scrub_muse_secrets(str(exc))

    entries: List[Dict[str, Any]] = []
    collision_index: Dict[Tuple[str, str], List[str]] = {}

    for name in sorted(os.listdir(profiles_dir)):
        p_path = os.path.join(profiles_dir, name)
        st = os.lstat(p_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            entries.append(
                {
                    "profile": name,
                    "status": "invalid",
                    "valid": False,
                    "ready": False,
                    "issues": [
                        {
                            "code": "SYMLINK_OR_NON_DIR",
                            "severity": "error",
                            "message": f"Profile entry {name!r} must be a non-symlink directory",
                        }
                    ],
                }
            )
            continue

        try:
            validate_profile_name(name)
        except ValueError as exc:
            entries.append(
                {
                    "profile": name,
                    "status": "invalid",
                    "valid": False,
                    "ready": False,
                    "issues": [
                        {
                            "code": "INVALID_PROFILE_NAME",
                            "severity": "error",
                            "message": scrub_muse_secrets(str(exc)),
                        }
                    ],
                }
            )
            continue

        paths = resolve_profile_paths(name, base_dir=abs_base, create=False)
        issues: List[Dict[str, str]] = []
        cookies_present = False
        cookies_mode: Optional[str] = None
        if os.path.islink(paths.cookies_file):
            issues.append(
                {
                    "code": "SYMLINK_DENIED",
                    "severity": "error",
                    "message": "cookies.txt cannot be a symlink",
                }
            )
        elif os.path.exists(paths.cookies_file):
            cst = os.lstat(paths.cookies_file)
            if not stat.S_ISREG(cst.st_mode):
                issues.append(
                    {
                        "code": "NOT_REGULAR_FILE",
                        "severity": "error",
                        "message": "cookies.txt must be a regular file",
                    }
                )
            else:
                cookies_present = cst.st_size > 0
                cookies_mode = oct(stat.S_IMODE(cst.st_mode))
                if not cookies_present:
                    issues.append(
                        {
                            "code": "EMPTY_COOKIES",
                            "severity": "warning",
                            "message": "cookies.txt is empty",
                        }
                    )
        else:
            issues.append(
                {
                    "code": "MISSING_COOKIES",
                    "severity": "warning",
                    "message": "cookies.txt is missing",
                }
            )

        if not os.path.exists(paths.profile_meta_file) and not os.path.islink(paths.profile_meta_file):
            issues.append(
                {
                    "code": "MISSING_PROFILE_META",
                    "severity": "error",
                    "message": "profile.json is missing",
                }
            )
            entries.append(
                {
                    "profile": name,
                    "status": "invalid",
                    "valid": False,
                    "ready": False,
                    "cookies_present": cookies_present,
                    "cookies_mode": cookies_mode,
                    "issues": issues,
                }
            )
            continue

        try:
            meta = load_validated_profile_meta(paths, fix_perms=False)
        except Exception as exc:
            issues.append(
                {
                    "code": "INVALID_PROFILE_META",
                    "severity": "error",
                    "message": scrub_muse_secrets(str(exc)),
                }
            )
            entries.append(
                {
                    "profile": name,
                    "status": "invalid",
                    "valid": False,
                    "ready": False,
                    "cookies_present": cookies_present,
                    "cookies_mode": cookies_mode,
                    "issues": issues,
                }
            )
            continue

        egress = extract_egress_spec(meta)
        fp = extract_fingerprint_spec(meta)
        legacy_compat = ("egress_mode" not in meta) and (fp is None)

        if reg_error and meta.get("browser_profile"):
            issues.append(
                {
                    "code": "BROWSER_REGISTRY_INVALID",
                    "severity": "error",
                    "message": reg_error,
                }
            )
            browser_check = {
                "bound": True,
                "browser_profile": str(meta.get("browser_profile")),
                "registered": False,
                "protected": False,
                "issues": [],
            }
        else:
            browser_check = inspect_browser_profile_consistency(
                meta,
                registry=reg_map,
                browser_profiles_path=registry_path,
                browser_profiles_dir=browser_profiles_dir,
                env=e,
            )
            issues.extend(browser_check.get("issues", []))

        for ckey in MUSE_COLLISION_META_KEYS:
            norm_v = _norm_collision_value(ckey, meta.get(ckey))
            if norm_v is not None:
                collision_index.setdefault((ckey, norm_v), []).append(name)

        has_error = any(iss.get("severity") == "error" for iss in issues)
        has_warning = any(iss.get("severity") == "warning" for iss in issues)
        status = "invalid" if has_error else ("degraded" if has_warning else "ok")
        entries.append(
            {
                "profile": name,
                "status": status,
                "valid": not has_error,
                "ready": (not has_error) and cookies_present,
                "legacy_compat": legacy_compat,
                "cookies_present": cookies_present,
                "cookies_mode": cookies_mode,
                "email": meta.get("email"),
                "browser_profile": meta.get("browser_profile"),
                "egress": egress,
                "fingerprint": fp,
                "browser_registry": browser_check,
                "issues": issues,
            }
        )

    collisions: List[Dict[str, Any]] = []
    colliding_profiles: Dict[str, List[Dict[str, str]]] = {}
    for (ckey, cval), holders in sorted(collision_index.items()):
        if len(holders) > 1:
            collisions.append({"field": ckey, "value": cval, "profiles": list(holders)})
            for holder in holders:
                others = [h for h in holders if h != holder]
                colliding_profiles.setdefault(holder, []).append(
                    {
                        "code": "PROFILE_COLLISION",
                        "severity": "error",
                        "message": f"Field {ckey!r} collides with profile(s): {', '.join(others)}",
                    }
                )

    for entry in entries:
        extra_iss = colliding_profiles.get(entry["profile"])
        if extra_iss:
            entry["issues"].extend(extra_iss)
            entry["valid"] = False
            entry["ready"] = False
            entry["status"] = "invalid"

    valid_count = sum(1 for item in entries if item.get("valid"))
    invalid_count = len(entries) - valid_count
    return {
        "ok": True,
        "subcommand": "profile list",
        "base_dir": abs_base,
        "profiles_dir_exists": True,
        "count": len(entries),
        "valid_count": valid_count,
        "invalid_count": invalid_count,
        "profiles": entries,
        "collisions": collisions,
    }


def check_profile_collisions(
    target_profile: str,
    candidate_meta: Mapping[str, Any],
    *,
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
) -> None:
    """Reject `candidate_meta` if any exclusive field collides with another existing profile."""
    clean_target = validate_profile_name(target_profile)
    abs_base = resolve_base_dir(base_dir)
    profiles_dir = os.path.join(abs_base, "profiles")
    if not os.path.exists(profiles_dir):
        return
    _reject_if_symlink(profiles_dir, "profiles_dir")

    cand_vals: Dict[str, str] = {}
    for ckey in MUSE_COLLISION_META_KEYS:
        nv = _norm_collision_value(ckey, candidate_meta.get(ckey))
        if nv is not None:
            cand_vals[ckey] = nv
    if not cand_vals:
        return

    for sibling in sorted(os.listdir(profiles_dir)):
        if sibling == clean_target:
            continue
        sib_dir = os.path.join(profiles_dir, sibling)
        if os.path.islink(sib_dir) or not os.path.isdir(sib_dir):
            continue
        try:
            validate_profile_name(sibling)
            sib_paths = resolve_profile_paths(sibling, base_dir=abs_base, create=False)
            sib_meta = load_profile_meta(sib_paths, fix_perms=False)
        except Exception:
            continue
        if not sib_meta:
            continue
        for ckey, cval in cand_vals.items():
            sib_val = _norm_collision_value(ckey, sib_meta.get(ckey))
            if sib_val is not None and sib_val == cval:
                raise MuseSecurityError(
                    f"PROFILE_COLLISION: {ckey!r} ({cval!r}) is already assigned to profile {sibling!r}"
                )


DEFAULT_MUSE_EGRESS_PROBE_URL = "https://cloudflare.com/cdn-cgi/trace"


def validate_probe_url(probe_url: Optional[str]) -> str:
    """Validate egress probe URL (`https://...` or loopback `http://127.0.0.1|localhost|[::1]`)."""
    raw = str(probe_url or os.environ.get("AGY_EGRESS_PROBE_URL") or DEFAULT_MUSE_EGRESS_PROBE_URL).strip()
    if not raw or any(ch.isspace() for ch in raw) or _THREAD_OR_REF_CONTROL_RE.search(raw):
        raise ValueError(f"INVALID_PROBE_URL: {raw!r}")
    parsed = urllib.parse.urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if parsed.username is not None or parsed.password is not None:
        raise MuseSecurityError("FORBIDDEN_PROBE_URL: embedded credentials forbidden in probe_url")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"INVALID_PROBE_URL: missing hostname in {raw!r}")
    if scheme == "https":
        return raw
    if scheme == "http" and host in MUSE_LOCAL_PROXY_LOOPBACK_HOSTS:
        return raw
    raise MuseSecurityError(
        "FORBIDDEN_PROBE_URL: probe_url must use https:// (or http:// on local loopback for tests)"
    )


def _extract_observed_ip(raw_body: str) -> str:
    text = str(raw_body or "").strip()
    if not text:
        raise MuseExecutionError("EGRESS_PROBE_EMPTY: probe returned empty response body")
    if text.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, Mapping):
                for key in ("ip", "exit_ip", "origin", "address"):
                    val = obj.get(key)
                    if isinstance(val, str) and val.strip():
                        text = val.split(",", 1)[0].strip()
                        break
        except Exception:
            pass
    else:
        for line in text.splitlines():
            if line.startswith("ip="):
                text = line.split("=", 1)[1].strip()
                break
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise MuseExecutionError(f"EGRESS_PROBE_INVALID_IP: could not parse IP from probe ({exc})") from None


def _default_egress_probe(
    *,
    probe_url: str,
    proxy_url: Optional[str],
    timeout_sec: float,
    fingerprint: Optional[Mapping[str, str]] = None,
    resolved_bin: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    extra_secrets: Sequence[str] = (),
) -> str:
    """Read-only HTTP(S) probe with `verify=True` and strict fail-closed proxy routing."""
    try:
        from curl_cffi import requests as cf_rq  # type: ignore[import-not-found]
    except ImportError:
        cf_rq = None

    if cf_rq is not None:
        kwargs: Dict[str, Any] = {
            "timeout": float(timeout_sec),
            "verify": True,
            "trust_env": False,
        }
        if proxy_url:
            kwargs["proxy"] = proxy_url
        if fingerprint:
            kwargs["impersonate"] = fingerprint["impersonate"]
            kwargs["headers"] = {"User-Agent": fingerprint["user_agent"]}
        resp = cf_rq.get(probe_url, **kwargs)
        if int(resp.status_code) != 200:
            raise MuseExecutionError(f"EGRESS_PROBE_HTTP_{resp.status_code}: probe returned non-200 status")
        return str(resp.text or "")

    if resolved_bin:
        try:
            py_bin = derive_muse_python(resolved_bin)
            runtime_script = validate_muse_runtime_script()
            probe_payload = {
                "mode": "probe_egress",
                "probe_url": probe_url,
                "proxy_url": proxy_url,
                "fingerprint": dict(fingerprint) if fingerprint else None,
                "timeout_sec": float(timeout_sec),
            }
            payload_bytes = json.dumps(probe_payload, ensure_ascii=False).encode("utf-8")
            read_fd, write_fd = os.pipe()
            try:
                os.set_inheritable(read_fd, True)
                os.set_inheritable(write_fd, False)
                os.write(write_fd, payload_bytes)
                os.close(write_fd)
                write_fd = -1
                child_env = build_minimal_muse_env(os.getcwd(), source_env=env)
                child_env["MUSE_CTL_RUNTIME_FD"] = str(read_fd)
                res = run_muse_subprocess(
                    [py_bin, "-B", runtime_script],
                    env=child_env,
                    timeout_sec=float(timeout_sec) + 5.0,
                    extra_secrets=extra_secrets,
                    pass_fds=(read_fd,),
                )
            finally:
                if write_fd >= 0:
                    with contextlib.suppress(OSError):
                        os.close(write_fd)
                with contextlib.suppress(OSError):
                    os.close(read_fd)
            if res.returncode != 0:
                raise MuseExecutionError(res.stderr or res.stdout or f"probe exited {res.returncode}")
            return res.stdout
        except MuseSecurityError:
            pass

    if proxy_url and not proxy_url.startswith(("http://", "https://")):
        raise MuseExecutionError(
            "EGRESS_PROBE_UNAVAILABLE: SOCKS5 probe requires curl_cffi or controlled muse-cli python runtime"
        )

    import ssl
    import urllib.request

    handlers: List[Any] = [urllib.request.HTTPSHandler(context=ssl.create_default_context())]
    if proxy_url:
        handlers.append(urllib.request.ProxyHandler({"http": proxy_url, "https": proxy_url}))
    else:
        handlers.append(urllib.request.ProxyHandler({}))
    opener = urllib.request.build_opener(*handlers)
    headers: Dict[str, str] = {}
    if fingerprint and fingerprint.get("user_agent"):
        headers["User-Agent"] = str(fingerprint["user_agent"])
    req = urllib.request.Request(probe_url, headers=headers, method="GET")
    with opener.open(req, timeout=float(timeout_sec)) as resp:
        status = getattr(resp, "status", 200)
        if int(status) != 200:
            raise MuseExecutionError(f"EGRESS_PROBE_HTTP_{status}: probe returned non-200 status")
        return resp.read().decode("utf-8", errors="replace")


def check_profile_egress_readonly(
    profile: str,
    *,
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
    probe_url: Optional[str] = None,
    timeout_sec: float = 15.0,
    binary_path: Optional[str] = None,
    allowed_bins: Optional[Sequence[str]] = None,
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
    bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
    egress_probe_fn: Optional[Callable[..., str]] = None,
) -> Dict[str, Any]:
    """Strictly read-only egress & registry diagnostic for one Muse profile (fail-closed)."""
    clean_profile = validate_profile_name(profile)
    clean_probe_url = validate_probe_url(probe_url)
    paths = resolve_profile_paths(clean_profile, base_dir=base_dir, create=False)
    if not os.path.exists(paths.profile_meta_file):
        raise MuseSecurityError(
            f"MISSING_PROFILE_META: profile.json not found for {clean_profile!r}; cannot verify egress"
        )
    meta = load_validated_profile_meta(paths, fix_perms=False)
    egress = extract_egress_spec(meta)
    egress_mode = str(egress["egress_mode"])
    fp = extract_fingerprint_spec(meta)
    browser_check = inspect_browser_profile_consistency(
        meta,
        browser_profiles_path=browser_profiles_path,
        browser_profiles_dir=browser_profiles_dir,
        env=env,
    )

    proxy_url: Optional[str] = None
    extra_secrets: List[str] = []
    if egress_mode == "proxy_bao":
        proxy_url, bao_secrets = resolve_proxy_bao_ref(
            str(egress["proxy_bao_ref"]),
            bao_field=egress.get("proxy_bao_field"),
            env=env,
            bao_runner=bao_runner,
        )
        extra_secrets.extend(bao_secrets)
    elif egress_mode == "local_proxy":
        proxy_url = validate_local_proxy_url(egress["local_proxy_url"])

    resolved_bin: Optional[str] = None
    if egress_probe_fn is None:
        with contextlib.suppress(Exception):
            resolved_bin = validate_muse_cli_binary(binary_path, allowed_bins=allowed_bins, env=env)

    try:
        if egress_probe_fn is not None:
            raw_body = egress_probe_fn(
                probe_url=clean_probe_url,
                proxy_url=proxy_url,
                timeout_sec=float(timeout_sec),
                verify=True,
                fingerprint=fp,
            )
        else:
            raw_body = _default_egress_probe(
                probe_url=clean_probe_url,
                proxy_url=proxy_url,
                timeout_sec=float(timeout_sec),
                fingerprint=fp,
                resolved_bin=resolved_bin,
                env=env,
                extra_secrets=extra_secrets,
            )
        observed_ip = _extract_observed_ip(str(raw_body))
    except Exception as exc:
        raise MuseExecutionError(
            scrub_muse_secrets(f"EGRESS_PROBE_FAILED: {exc}", extra_secrets=extra_secrets)
        ) from None

    expected_ip = egress.get("expected_exit_ip")
    ip_matched: Optional[bool] = None if not expected_ip else (observed_ip == expected_ip)
    browser_protected = bool(browser_check.get("protected"))
    ok = (ip_matched is not False) and (not browser_protected)
    status = "ok"
    if browser_protected:
        status = "protected_browser_profile"
    elif ip_matched is False:
        status = "exit_ip_mismatch"

    return {
        "ok": ok,
        "subcommand": "check-egress",
        "status": status,
        "profile": clean_profile,
        "egress": egress,
        "fingerprint": fp,
        "probe_url": clean_probe_url,
        "observed_exit_ip": observed_ip,
        "expected_exit_ip": expected_ip,
        "exit_ip_matched": ip_matched,
        "verify_tls": True,
        "browser_registry": browser_check,
    }

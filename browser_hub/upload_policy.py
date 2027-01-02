"""Fail-closed host-file upload policy; no browser dependencies or content logging.

Source descriptors are opened component-by-component and retained across batch
validation. Only bounded, private snapshots may be handed to a browser.
"""
from __future__ import annotations

import atexit
import contextlib
import fcntl
import json
import logging
import os
import re
import secrets
import stat
import tempfile
import threading
import time
import weakref
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Iterator
from urllib.parse import urlsplit

from .sanitizer import redact_secrets_and_paths

_LOG = logging.getLogger(__name__)
_MB = 1024 * 1024
_ERRORS = {
    "INVALID_ARGUMENT": "Invalid upload arguments",
    "UPLOAD_DISABLED": "Host file uploads are disabled",
    "UPLOAD_PATH_DENIED": "Upload source is not permitted",
    "UPLOAD_LIMIT_EXCEEDED": "Upload limit exceeded",
    "UPLOAD_FAILED": "Upload failed",
    "UPLOAD_UNAUTHORIZED": "Upload is not authorized",
    "UPLOAD_SESSION_CHANGED": "Upload session changed",
    "EXTERNAL_UPLOAD_UNAVAILABLE": "External upload is unavailable",
    "UPLOAD_CHOOSER_INVALID": "Upload chooser is no longer available",
    "UPLOAD_TARGET_INVALID": "Upload target is not available",
    "UPLOAD_MULTIPLE_NOT_ALLOWED": "Upload target does not accept multiple files",
    "REMOTE_HUB_UNSUPPORTED": "Host uploads require a local browser hub",
}
_SENSITIVE_COMPONENTS = frozenset({
    ".ssh", ".config", ".aws", ".azure", ".gnupg", ".kube", ".docker", ".openbao",
    ".vault", ".bao", ".bao-token", ".bao_token", ".netrc", ".git-credentials", ".npmrc",
    ".pypirc", ".git", "bots.json", "profiles", "browser-profile", "browser-profiles", "browser-data", "user-data", "user_data",
    "credentials", "credentials.json", "credentials.db", "secrets", "secrets.json",
    "local.token", "token", "token.json", "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "vault", "openbao",
})
_SENSITIVE_TOP = frozenset({"proc", "sys", "etc", "dev"})
_SECRET_KEYS = re.compile(r"token|secret|password|passwd|authorization|cookie|credential|api.?key|private.?key", re.I)
_PATH_KEYS = re.compile(r"path|files?|filename|basename|directory|dir$|stderr|content|source", re.I)
_PATH_TEXT = re.compile(r"(?<![\w:])(?:/[\w.~-][^\s\"'<>|;,\]}]*|[A-Za-z]:[\\/][^\s\"'<>]+)")
_FILENAME_TEXT = re.compile(r"\b[\w.-]+\.[A-Za-z0-9]{1,16}\b", re.I)


class UploadError(ValueError):
    """Stable safe errors; caller-provided exception details are never exposed."""

    def __init__(self, code: str, message: str | None = None) -> None:
        self.code = code if code in _ERRORS else "UPLOAD_FAILED"
        self.status_code = {"UPLOAD_LIMIT_EXCEEDED": 413, "UPLOAD_UNAUTHORIZED": 403,
                            "UPLOAD_SESSION_CHANGED": 409, "EXTERNAL_UPLOAD_UNAVAILABLE": 409}.get(self.code, 400)
        super().__init__(_ERRORS[self.code])


def _invalid() -> None:
    raise UploadError("INVALID_ARGUMENT")


def _validate_files(files: Any) -> list[str]:
    if not isinstance(files, list) or not files:
        _invalid()
    if any(not isinstance(item, str) or not item or "\x00" in item for item in files):
        _invalid()
    return list(files)


def _selector(value: Any) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        _invalid()
    if (any(ord(char) < 32 or ord(char) == 127 for char in value)
            or value.lstrip().startswith(("-", "/", "("))
            or re.search(r"(?:^|\s)[a-zA-Z_][\w:-]*\s*=", value)
            or re.search(r"(?:^|\s)--[\w-]+", value)
            or re.search(r"javascript\s*:|xpath\s*=|text\s*=|script\s*=|>>|[;`|&$\\]", value, re.I)):
        _invalid()
    return value


def validate_upload_request(data: Any) -> dict[str, Any]:
    """Accept exactly one target, a nonempty files list and a strict generation."""
    if not isinstance(data, dict):
        _invalid()
    targets = {"selector", "chooser_id", "trigger_selector"} & data.keys()
    if len(targets) != 1 or set(data) != {"files", "session_gen", *targets}:
        _invalid()
    generation = data.get("session_gen")
    if type(generation) is not int or generation <= 0:
        _invalid()
    files = _validate_files(data.get("files"))
    key = next(iter(targets))
    target = data[key]
    if key == "chooser_id":
        if not isinstance(target, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", target):
            _invalid()
    else:
        target = _selector(target)
    return {"files": files, "session_gen": generation, key: target}



def validate_upload_payload(data: Any) -> dict[str, Any]:
    """Validate outer routing/identity metadata without permitting arbitrary fields."""
    if not isinstance(data, dict):
        _invalid()
    metadata_keys = {"engine", "profile", "owner_id", "bot", "user_id", "source", "timeout_ms"}
    core = validate_upload_request({key: value for key, value in data.items() if key not in metadata_keys})
    metadata = {}
    for key in ("profile", "owner_id"):
        if key in data:
            value = data[key]
            pattern = r"[a-z0-9][a-z0-9_-]{0,63}" if key == "profile" else r"[a-z0-9][a-z0-9._-]{0,31}"
            if not isinstance(value, str) or not re.fullmatch(pattern, value):
                _invalid()
            metadata[key] = value
    if "engine" in data:
        if not isinstance(data["engine"], str) or data["engine"] not in {"camoufox", "chromium", "external_chromium"}:
            _invalid()
        metadata["engine"] = "external_chromium" if data["engine"] == "chromium" else data["engine"]
    if "bot" in data:
        if not isinstance(data["bot"], str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", data["bot"]):
            _invalid()
        metadata["bot"] = data["bot"]
    if "user_id" in data:
        if type(data["user_id"]) is not int or data["user_id"] <= 0:
            _invalid()
        metadata["user_id"] = data["user_id"]
    if "source" in data:
        if not isinstance(data["source"], str) or data["source"] not in {"tg_cmd", "external_harness"}:
            _invalid()
        metadata["source"] = data["source"]
    if "timeout_ms" in data:
        if type(data["timeout_ms"]) is not int or not 1 <= data["timeout_ms"] <= 30000:
            _invalid()
        metadata["timeout_ms"] = data["timeout_ms"]
    return {**core, **metadata}


_MAX_STAGING_LEASES_CAP = 64
_DEFAULT_MAX_STAGING_LEASES = 16
_MAX_RESIDENT_MB_CAP = 2048
_MAX_LEASE_TTL_SECONDS = 7200
_DEFAULT_LEASE_TTL_SECONDS = 1800
_CLEANUP_RETRY_BASE_SECONDS = 0.05
_CLEANUP_RETRY_MAX_SECONDS = 2.0
_LEASE_DIR_RE = re.compile(r"^lease-([0-9a-f]{16,32})-([0-9a-f]{16,32})$")
_INST_LOCK_RE = re.compile(r"^\.inst-([0-9a-f]{16,32})\.lock$")
_STAGING_META_NAME = ".lease.meta"


def _env_limit(name: str, fallback: str | None, default: int, cap: int) -> int:
    raw = os.environ.get(name, os.environ.get(fallback, str(default)) if fallback else str(default))
    if not re.fullmatch(r"[1-9][0-9]{0,8}", raw) or not 1 <= int(raw) <= cap:
        _LOG.warning("Invalid upload limit configuration; using safe default")
        return default
    return int(raw)


def _config_limit(value: Any, default: int, cap: int) -> int:
    if value is None:
        return default
    if type(value) is not int or not 1 <= value <= cap:
        _LOG.warning("Invalid upload limit configuration; using safe default")
        return default
    return value


def _env_optional_limit(name: str, fallback: str | None, cap: int) -> int | None:
    raw = os.environ.get(name)
    if raw is None and fallback:
        raw = os.environ.get(fallback)
    if raw is None:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,8}", raw) or not 1 <= int(raw) <= cap:
        _LOG.warning("Invalid upload resident limit configuration; using safe default")
        return None
    return int(raw)


def _components(path: str) -> tuple[str, ...]:
    if not os.path.isabs(path) or "\x00" in path or "//" in path:
        raise UploadError("UPLOAD_PATH_DENIED")
    parts = tuple(path.split("/")[1:])
    if not parts or any(not _valid_component(part) for part in parts):
        raise UploadError("UPLOAD_PATH_DENIED")
    return parts


def _valid_component(value: str) -> bool:
    return (isinstance(value, str) and bool(value) and value not in {".", ".."}
            and "/" not in value
            and not any(ord(char) < 32 or ord(char) == 127 for char in value))


def _path_components(path: str) -> tuple[str, ...]:
    return () if path == "/" else _components(path)


def _deny_sensitive(parts: tuple[str, ...], *, deny_names: tuple[str, ...] = (),
                    deny_paths: tuple[str, ...] = ()) -> None:
    lowered = tuple(part.casefold() for part in parts)
    denied_names = {name.casefold() for name in deny_names}
    deny_components = [_path_components(path) for path in deny_paths]
    if (any(part in denied_names for part in lowered)
            or any(len(parts) >= len(denied) and parts[:len(denied)] == denied
                   for denied in deny_components)):
        raise UploadError("UPLOAD_PATH_DENIED")
    if lowered[0] in _SENSITIVE_TOP or any(
        part in _SENSITIVE_COMPONENTS or part.startswith(".env")
        or part.endswith((".token", ".pem", ".key", "-profiles", "_profiles"))
        or "openbao" in part or "vault" in part or "credential" in part
        for part in lowered
    ):
        raise UploadError("UPLOAD_PATH_DENIED")


def _env_values(primary: str, legacy: str, *, separators: tuple[str, ...]) -> tuple[list[str], bool]:
    values: list[str] = []
    invalid = False
    for key in (primary, legacy):
        raw = os.environ.get(key, "")
        if not raw:
            continue
        items = [raw]
        for separator in separators:
            items = [piece for item in items for piece in item.split(separator)]
        if any(not item for item in items):
            invalid = True
        values.extend(item for item in items if item)
    return values, invalid


def _profile_env_values() -> tuple[list[str], list[str], bool]:
    names: list[str] = []
    paths: list[str] = []
    invalid = False
    for key in ("AGY_LIVE_BROWSER_PINNED_PROFILE", "BROWSER_HUB_PINNED_PROFILE"):
        value = os.environ.get(key, "")
        if value:
            if _valid_component(value):
                names.append(value)
            else:
                invalid = True
    for key in ("AGY_LIVE_BROWSER_PINNED_PROFILE_DIR", "GOOGLE_PROFILE_DIR"):
        value = os.environ.get(key, "")
        if value:
            try:
                _components(value)
            except UploadError:
                invalid = True
            else:
                paths.append(value)
    return names, paths, invalid


def _open_regular(parts: tuple[str, ...]) -> tuple[int, os.stat_result]:
    """Never follow a symlink, including one in an ancestor of an allowed root."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
    parent = os.open("/", flags | os.O_DIRECTORY)
    try:
        for component in parts[:-1]:
            child = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
            os.close(parent)
            parent = child
        fd = os.open(parts[-1], flags, dir_fd=parent)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size <= 0:
                raise UploadError("UPLOAD_PATH_DENIED")
            return fd, info
        except BaseException:
            os.close(fd)
            raise
    finally:
        os.close(parent)


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _open_dir_nofollow(
    path: str,
    *,
    create: bool = False,
    expected_identity: tuple[int, int] | None = None,
) -> tuple[int, os.stat_result]:
    """Open a directory component-by-component without following any symlinks."""
    parts = _components(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
    parent = os.open("/", flags)
    try:
        for component in parts[:-1]:
            child = os.open(component, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        created = False
        if create:
            try:
                os.mkdir(parts[-1], 0o700, dir_fd=parent)
                created = True
            except FileExistsError:
                pass
        fd = os.open(parts[-1], flags, dir_fd=parent)
        try:
            info = os.fstat(fd)
            uid = os.getuid()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
                raise UploadError("UPLOAD_FAILED")
            if expected_identity is not None and (info.st_dev, info.st_ino) != expected_identity:
                raise UploadError("UPLOAD_FAILED")
            if created and stat.S_IMODE(info.st_mode) != 0o700:
                os.fchmod(fd, 0o700)
                info = os.fstat(fd)
            if (stat.S_IMODE(info.st_mode) & 0o077) != 0 or stat.S_IMODE(info.st_mode) != 0o700:
                raise UploadError("UPLOAD_FAILED")
            return fd, info
        except BaseException:
            os.close(fd)
            raise
    except OSError:
        raise UploadError("UPLOAD_FAILED") from None
    finally:
        os.close(parent)


def _safe_unlink_in_dir(dir_fd: int, name: str) -> None:
    """Unlink a regular file inside `dir_fd` without following symlinks."""
    st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
        raise UploadError("UPLOAD_FAILED")
    if (stat.S_IMODE(st.st_mode) & 0o600) != 0o600:
        f_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        try:
            fst = os.fstat(f_fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_uid != os.getuid():
                raise UploadError("UPLOAD_FAILED")
            os.fchmod(f_fd, 0o600)
        finally:
            os.close(f_fd)
    os.unlink(name, dir_fd=dir_fd)


def _safe_cleanup_lease_dir(
    root_path: str,
    root_identity: tuple[int, int] | None,
    lease_dir_name: str,
) -> bool:
    """Remove all staged files inside `lease_dir_name` and the directory itself without following symlinks.

    Returns ``True`` only when the lease directory is confirmed absent from ``root_path``.
    """
    try:
        root_fd, _ = _open_dir_nofollow(root_path, create=False, expected_identity=root_identity)
    except (UploadError, OSError):
        return False
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC
        try:
            sub_fd = os.open(lease_dir_name, flags, dir_fd=root_fd)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        unlink_failed = False
        try:
            try:
                sub_info = os.fstat(sub_fd)
            except OSError:
                return False
            if not stat.S_ISDIR(sub_info.st_mode) or sub_info.st_uid != os.getuid():
                return False
            try:
                if stat.S_IMODE(sub_info.st_mode) != 0o700:
                    os.fchmod(sub_fd, 0o700)
                entries = os.listdir(sub_fd)
            except OSError:
                return False
            has_meta = False
            for name in entries:
                if name == _STAGING_META_NAME:
                    has_meta = True
                    continue
                try:
                    _safe_unlink_in_dir(sub_fd, name)
                except FileNotFoundError:
                    continue
                except (OSError, UploadError):
                    unlink_failed = True
            if has_meta and not unlink_failed:
                try:
                    _safe_unlink_in_dir(sub_fd, _STAGING_META_NAME)
                except FileNotFoundError:
                    pass
                except (OSError, UploadError):
                    unlink_failed = True
        finally:
            os.close(sub_fd)
        if unlink_failed:
            return False
        try:
            os.rmdir(lease_dir_name, dir_fd=root_fd)
        except FileNotFoundError:
            return True
        except OSError:
            return False
        return True
    finally:
        os.close(root_fd)


def _default_staging_root() -> tuple[str, bool]:
    raw = os.environ.get("BROWSER_HUB_UPLOAD_STAGING_DIR")
    if raw is None:
        raw = os.environ.get("AGY_LIVE_BROWSER_UPLOAD_STAGING_DIR")
    if raw is not None:
        try:
            _components(raw)
        except UploadError:
            _LOG.warning("Invalid upload staging directory configuration; staging disabled")
            return "", True
        return raw, False
    return os.path.join(tempfile.gettempdir(), f"agy-browser-upload-staging-{os.getuid()}"), False


class UploadLease:
    """Scoped, TTL-bounded staging lease with explicit commit/revoke semantics."""

    def __init__(
        self,
        *,
        manager: UploadStagingManager,
        lease_id: str,
        dir_name: str,
        scope: tuple[Any, ...],
        size_bytes: int,
        created_at: float,
        expires_at: float,
        ttl_seconds: float,
    ) -> None:
        self._manager = manager
        self.lease_id = lease_id
        self.dir_name = dir_name
        self.scope = tuple(scope)
        self.size_bytes = int(size_bytes)
        self.created_at = created_at
        self.expires_at = expires_at
        self.ttl_seconds = ttl_seconds
        self.paths: list[str] = []
        self.committed = False
        self.aborted = False
        self.releasing = False
        self.released = False
        self.cleanup_pending = False
        self._cleanup_failures = 0
        self._cleanup_retry_at = 0.0
        self._op_lock = threading.Lock()
        self._release_done = threading.Event()

    @property
    def session_gen(self) -> int | None:
        if len(self.scope) >= 2 and self.scope[0] == "async_hosted" and type(self.scope[1]) is int:
            return self.scope[1]
        if len(self.scope) >= 3 and self.scope[0] == "sync_external" and type(self.scope[2]) is int:
            return self.scope[2]
        return None

    @property
    def page_id(self) -> int | None:
        if len(self.scope) >= 3 and self.scope[0] == "async_hosted" and type(self.scope[2]) is int:
            return self.scope[2]
        return None

    @property
    def page_token(self) -> str | None:
        if len(self.scope) >= 4 and self.scope[0] == "sync_external" and isinstance(self.scope[3], str):
            return self.scope[3]
        return None

    def commit(self) -> None:
        """Promote a staged lease to committed; raises if revoked/expired during handoff."""
        self._manager._commit_lease(self)

    def revoke(self) -> None:
        """Idempotently revoke this lease and clean its staged files from disk."""
        self._manager.revoke_lease(self.lease_id)


def _atexit_close_manager(ref: weakref.ReferenceType[UploadStagingManager]) -> None:
    mgr = ref()
    if mgr is not None:
        mgr.close()


class UploadStagingManager:
    """Process-local private staging manager with atomic quotas, TTL reaper & safe orphan sweep."""

    def __init__(
        self,
        *,
        staging_root: str | None = None,
        manager_name: str = "browser_hub",
        max_resident_bytes: int | None = None,
        max_active_leases: int = _DEFAULT_MAX_STAGING_LEASES,
        ttl_seconds: float = float(_DEFAULT_LEASE_TTL_SECONDS),
        auto_sweep: bool = True,
        auto_reap: bool = True,
        disabled: bool = False,
        register_atexit: bool = True,
    ) -> None:
        if staging_root is not None:
            _components(staging_root)
            self.staging_root = staging_root
            self._disabled = bool(disabled)
        else:
            default_root, cfg_disabled = _default_staging_root()
            self.staging_root = default_root
            self._disabled = bool(disabled or cfg_disabled)
        if not isinstance(manager_name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", manager_name):
            _invalid()
        if max_resident_bytes is not None:
            if type(max_resident_bytes) is not int or not 1 <= max_resident_bytes <= 2048 * _MB:
                _invalid()
        if type(max_active_leases) is not int or not 1 <= max_active_leases <= _MAX_STAGING_LEASES_CAP:
            _invalid()
        if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, (int, float)) or not 0 < float(ttl_seconds) <= _MAX_LEASE_TTL_SECONDS:
            _invalid()
        self.manager_name = manager_name
        self.max_resident_bytes = max_resident_bytes
        self.max_active_leases = max_active_leases
        self.ttl_seconds = float(ttl_seconds)
        self.auto_reap = bool(auto_reap)
        self.instance_id = secrets.token_hex(12)
        self._inst_lock_name = f".inst-{self.instance_id}.lock"
        self._inst_lock_fd: int | None = None
        self._inst_lock_on_disk = False
        self._root_identity: tuple[int, int] | None = None
        self._lock = threading.Lock()
        self._leases: dict[str, UploadLease] = {}
        self._reserved_bytes = 0
        self._closed = False
        self._reap_timer: threading.Timer | None = None
        if register_atexit:
            atexit.register(_atexit_close_manager, weakref.ref(self))
        if auto_sweep and not self._disabled:
            self.sweep_orphans()

    @classmethod
    def from_env(
        cls,
        *,
        manager_name: str = "browser_hub",
        auto_sweep: bool = False,
        auto_reap: bool = True,
    ) -> UploadStagingManager:
        staging_root, cfg_disabled = _default_staging_root()
        max_res_mb = _env_optional_limit(
            "BROWSER_HUB_MAX_UPLOAD_RESIDENT_MB",
            "AGY_LIVE_BROWSER_MAX_UPLOAD_RESIDENT_MB",
            _MAX_RESIDENT_MB_CAP,
        )
        max_leases = _env_limit(
            "BROWSER_HUB_MAX_UPLOAD_LEASES",
            "AGY_LIVE_BROWSER_MAX_UPLOAD_LEASES",
            _DEFAULT_MAX_STAGING_LEASES,
            _MAX_STAGING_LEASES_CAP,
        )
        ttl_s = _env_limit(
            "BROWSER_HUB_UPLOAD_LEASE_TTL_SECONDS",
            "AGY_LIVE_BROWSER_UPLOAD_LEASE_TTL_SECONDS",
            _DEFAULT_LEASE_TTL_SECONDS,
            _MAX_LEASE_TTL_SECONDS,
        )
        return cls(
            staging_root=staging_root if not cfg_disabled else None,
            manager_name=manager_name,
            max_resident_bytes=(max_res_mb * _MB) if max_res_mb is not None else None,
            max_active_leases=max_leases,
            ttl_seconds=float(ttl_s),
            auto_sweep=auto_sweep,
            auto_reap=auto_reap,
            disabled=cfg_disabled,
        )

    def _ensure_initialized(self) -> tuple[int, tuple[int, int]]:
        if self._disabled or not self.staging_root:
            raise UploadError("UPLOAD_DISABLED")
        with self._lock:
            if self._closed:
                raise UploadError("UPLOAD_FAILED")
            root_fd, root_info = _open_dir_nofollow(
                self.staging_root,
                create=(self._root_identity is None),
                expected_identity=self._root_identity,
            )
            try:
                if self._root_identity is None:
                    self._root_identity = (root_info.st_dev, root_info.st_ino)
                if self._inst_lock_fd is None:
                    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
                    lock_fd = os.open(self._inst_lock_name, flags, 0o600, dir_fd=root_fd)
                    try:
                        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        meta = json.dumps(
                            {
                                "kind": "agy-upload-mgr",
                                "manager": self.manager_name,
                                "instance_id": self.instance_id,
                                "pid": os.getpid(),
                                "uid": os.getuid(),
                            },
                            separators=(",", ":"),
                        ).encode("utf-8")
                        os.write(lock_fd, meta)
                        self._inst_lock_fd = lock_fd
                        self._inst_lock_on_disk = True
                    except BaseException:
                        try:
                            os.close(lock_fd)
                        except OSError:
                            pass
                        try:
                            os.unlink(self._inst_lock_name, dir_fd=root_fd)
                        except OSError:
                            pass
                        raise
                return root_fd, self._root_identity
            except BaseException:
                os.close(root_fd)
                raise

    def sweep_orphans(self) -> int:
        """Safely remove orphan lease dirs provably owned by dead instances of this manager."""
        if self._disabled or not self.staging_root:
            return 0
        try:
            root_fd, _root_id = self._ensure_initialized()
        except (UploadError, OSError):
            return 0
        removed = 0
        dead_locks: dict[str, int] = {}
        live_ids: set[str] = {self.instance_id}
        uid = os.getuid()
        try:
            entries = os.listdir(root_fd)
            for entry in entries:
                match = _INST_LOCK_RE.fullmatch(entry)
                if not match:
                    continue
                inst_id = match.group(1)
                if inst_id == self.instance_id:
                    continue
                try:
                    l_fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=root_fd)
                except OSError:
                    continue
                try:
                    st = os.fstat(l_fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_uid != uid:
                        os.close(l_fd)
                        continue
                    with os.fdopen(os.dup(l_fd), "rb") as stream:
                        raw = stream.read(4096)
                    meta = json.loads(raw.decode("utf-8"))
                    if (
                        not isinstance(meta, dict)
                        or meta.get("kind") != "agy-upload-mgr"
                        or meta.get("manager") != self.manager_name
                        or meta.get("instance_id") != inst_id
                        or meta.get("uid") != uid
                    ):
                        os.close(l_fd)
                        continue
                    try:
                        fcntl.flock(l_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    except BlockingIOError:
                        live_ids.add(inst_id)
                        os.close(l_fd)
                        continue
                    dead_locks[inst_id] = l_fd
                except Exception:
                    try:
                        os.close(l_fd)
                    except OSError:
                        pass
            for entry in entries:
                lmatch = _LEASE_DIR_RE.fullmatch(entry)
                if not lmatch:
                    continue
                inst_id = lmatch.group(1)
                if inst_id in live_ids or inst_id not in dead_locks:
                    continue
                try:
                    sub_fd = os.open(entry, os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC, dir_fd=root_fd)
                except OSError:
                    continue
                verified_owner = False
                try:
                    sub_st = os.fstat(sub_fd)
                    if not stat.S_ISDIR(sub_st.st_mode) or sub_st.st_uid != uid:
                        continue
                    sub_entries = os.listdir(sub_fd)
                    if not sub_entries:
                        verified_owner = True
                    elif _STAGING_META_NAME in sub_entries:
                        try:
                            m_fd = os.open(_STAGING_META_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=sub_fd)
                        except OSError:
                            m_fd = -1
                        if m_fd >= 0:
                            try:
                                m_st = os.fstat(m_fd)
                                if stat.S_ISREG(m_st.st_mode) and m_st.st_uid == uid:
                                    with os.fdopen(os.dup(m_fd), "rb") as stream:
                                        lmeta = json.loads(stream.read(4096).decode("utf-8"))
                                    if (
                                        isinstance(lmeta, dict)
                                        and lmeta.get("kind") == "agy-upload-lease"
                                        and lmeta.get("manager") == self.manager_name
                                        and lmeta.get("instance_id") == inst_id
                                        and lmeta.get("uid") == uid
                                    ):
                                        verified_owner = True
                            except Exception:
                                pass
                            finally:
                                try:
                                    os.close(m_fd)
                                except OSError:
                                    pass
                finally:
                    os.close(sub_fd)
                if verified_owner and _safe_cleanup_lease_dir(self.staging_root, self._root_identity, entry):
                    removed += 1
            for inst_id, l_fd in list(dead_locks.items()):
                leftover = any(
                    (m := _LEASE_DIR_RE.fullmatch(e)) is not None and m.group(1) == inst_id
                    for e in os.listdir(root_fd)
                )
                if not leftover:
                    try:
                        os.unlink(f".inst-{inst_id}.lock", dir_fd=root_fd)
                    except OSError:
                        pass
                try:
                    os.close(l_fd)
                except OSError:
                    pass
                dead_locks.pop(inst_id, None)
        except OSError:
            pass
        finally:
            for l_fd in dead_locks.values():
                try:
                    os.close(l_fd)
                except OSError:
                    pass
            os.close(root_fd)
        return removed

    def stats(self) -> dict[str, int]:
        with self._lock:
            releasing = sum(1 for lease in self._leases.values() if lease.releasing)
            cleanup_pending = sum(1 for lease in self._leases.values() if lease.cleanup_pending)
            return {
                "active_leases": len(self._leases),
                "releasing_leases": releasing,
                "cleanup_pending_leases": cleanup_pending,
                "reserved_bytes": self._reserved_bytes,
                "max_active_leases": self.max_active_leases,
                "max_resident_bytes": self.max_resident_bytes or 0,
            }

    def _schedule_reaper_locked(self) -> None:
        if self._reap_timer is not None:
            self._reap_timer.cancel()
            self._reap_timer = None
        if not self.auto_reap or self._closed or not self._leases:
            return
        deadlines = [
            lease._cleanup_retry_at if lease.cleanup_pending else lease.expires_at
            for lease in self._leases.values()
            if not lease.releasing
        ]
        if not deadlines:
            return
        now = time.monotonic()
        soonest = min(deadlines)
        delay = max(0.01, soonest - now)
        timer = threading.Timer(delay, self._reap_callback)
        timer.daemon = True
        self._reap_timer = timer
        timer.start()

    def _reap_callback(self) -> None:
        try:
            self.prune_expired()
        except Exception:
            pass

    def _release_lease_obj(self, lease: UploadLease) -> bool:
        wait_ev: threading.Event | None = None
        release_ev: threading.Event | None = None
        with self._lock:
            if lease.released:
                return False
            if lease.releasing:
                wait_ev = lease._release_done
            else:
                lease.aborted = True
                lease.releasing = True
                release_ev = threading.Event()
                lease._release_done = release_ev
        if wait_ev is not None:
            wait_ev.wait()
            return False
        cleaned = False
        try:
            with lease._op_lock:
                cleaned = bool(
                    _safe_cleanup_lease_dir(self.staging_root, self._root_identity, lease.dir_name)
                )
        finally:
            with self._lock:
                if cleaned:
                    self._leases.pop(lease.lease_id, None)
                    self._reserved_bytes = max(0, self._reserved_bytes - lease.size_bytes)
                    lease.cleanup_pending = False
                    lease.released = True
                else:
                    lease.cleanup_pending = True
                    lease._cleanup_failures += 1
                    retry_delay = min(
                        _CLEANUP_RETRY_MAX_SECONDS,
                        _CLEANUP_RETRY_BASE_SECONDS * (2 ** min(lease._cleanup_failures - 1, 6)),
                    )
                    lease._cleanup_retry_at = time.monotonic() + retry_delay
                    lease.released = False
                lease.releasing = False
                if release_ev is not None:
                    release_ev.set()
                self._schedule_reaper_locked()
        return cleaned

    def _commit_lease(self, lease: UploadLease) -> None:
        with self._lock:
            if (
                self._closed
                or lease.aborted
                or lease.releasing
                or lease.released
                or lease.lease_id not in self._leases
                or time.monotonic() >= lease.expires_at
            ):
                expired_or_aborted = True
            else:
                expired_or_aborted = False
                lease.committed = True
                lease.expires_at = time.monotonic() + lease.ttl_seconds
                self._schedule_reaper_locked()
        if expired_or_aborted:
            self._release_lease_obj(lease)
            raise UploadError("UPLOAD_SESSION_CHANGED")

    def revoke_lease(self, lease_id: str) -> bool:
        with self._lock:
            lease = self._leases.get(lease_id)
        if lease is None:
            return False
        return self._release_lease_obj(lease)

    def revoke_where(self, predicate: Callable[[UploadLease], bool]) -> int:
        with self._lock:
            targets = [lease for lease in self._leases.values() if predicate(lease)]
        count = 0
        for lease in targets:
            if self._release_lease_obj(lease):
                count += 1
        return count

    def revoke_scope(self, scope: tuple[Any, ...]) -> int:
        target_scope = tuple(scope)
        return self.revoke_where(lambda lease: lease.scope == target_scope)

    def revoke_generation(self, session_gen: int) -> int:
        return self.revoke_where(lambda lease: lease.session_gen == session_gen)

    def revoke_other_generations(self, active_gen: int) -> int:
        return self.revoke_where(
            lambda lease: lease.session_gen is not None and lease.session_gen != active_gen
        )

    def revoke_page_token(self, page_token: str) -> int:
        return self.revoke_where(lambda lease: lease.page_token == page_token)

    def revoke_all(self) -> int:
        return self.revoke_where(lambda _lease: True)

    def prune_expired(self) -> int:
        now = time.monotonic()
        with self._lock:
            expired = [
                lease for lease in self._leases.values()
                if not lease.releasing and (lease.cleanup_pending or now >= lease.expires_at)
            ]
        count = 0
        for lease in expired:
            if self._release_lease_obj(lease):
                count += 1
        with self._lock:
            if not self._closed:
                self._schedule_reaper_locked()
        return count

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._reap_timer is not None:
                self._reap_timer.cancel()
                self._reap_timer = None
        self.revoke_all()
        with self._lock:
            has_leftover = bool(self._leases)
            inst_lock_fd = self._inst_lock_fd
            lock_on_disk = self._inst_lock_on_disk
            self._inst_lock_fd = None
        try:
            if not has_leftover and lock_on_disk and self.staging_root and self._root_identity is not None:
                try:
                    root_fd, _ = _open_dir_nofollow(
                        self.staging_root, create=False, expected_identity=self._root_identity
                    )
                    try:
                        os.unlink(self._inst_lock_name, dir_fd=root_fd)
                    except FileNotFoundError:
                        pass
                    finally:
                        os.close(root_fd)
                    with self._lock:
                        self._inst_lock_on_disk = False
                except (OSError, UploadError):
                    pass
        finally:
            if inst_lock_fd is not None:
                try:
                    os.close(inst_lock_fd)
                except OSError:
                    pass

    def acquire(
        self,
        policy: UploadPolicy,
        files: Any,
        *,
        scope: tuple[Any, ...] = (),
        ttl_seconds: float | None = None,
    ) -> UploadLease:
        """Atomically reserve quota, stage read-only copies under private root, and return an uncommitted lease."""
        if self._disabled:
            raise UploadError("UPLOAD_DISABLED")
        eff_ttl = self.ttl_seconds if ttl_seconds is None else ttl_seconds
        if (
            isinstance(eff_ttl, bool)
            or not isinstance(eff_ttl, (int, float))
            or not 0 < float(eff_ttl) <= _MAX_LEASE_TTL_SECONDS
        ):
            _invalid()
        eff_ttl = float(eff_ttl)
        eff_resident_limit = (
            self.max_resident_bytes
            if self.max_resident_bytes is not None
            else min(1280 * _MB, 2 * policy.max_total_bytes)
        )
        with policy._batch(files) as opened:
            policy._recheck_paths(opened)
            batch_bytes = sum(info.st_size for _, info, _ in opened)
            if batch_bytes > eff_resident_limit:
                raise UploadError("UPLOAD_LIMIT_EXCEEDED")
            self.prune_expired()
            root_fd, _ = self._ensure_initialized()
            try:
                lease_id = secrets.token_hex(12)
                dir_name = f"lease-{self.instance_id}-{lease_id}"
                now = time.monotonic()
                with self._lock:
                    if self._closed:
                        raise UploadError("UPLOAD_FAILED")
                    if len(self._leases) >= self.max_active_leases:
                        raise UploadError("UPLOAD_LIMIT_EXCEEDED")
                    if self._reserved_bytes + batch_bytes > eff_resident_limit:
                        raise UploadError("UPLOAD_LIMIT_EXCEEDED")
                    self._reserved_bytes += batch_bytes
                    lease = UploadLease(
                        manager=self,
                        lease_id=lease_id,
                        dir_name=dir_name,
                        scope=tuple(scope),
                        size_bytes=batch_bytes,
                        created_at=now,
                        expires_at=now + eff_ttl,
                        ttl_seconds=eff_ttl,
                    )
                    self._leases[lease_id] = lease
                try:
                    with lease._op_lock:
                        if lease.aborted:
                            raise UploadError("UPLOAD_SESSION_CHANGED")
                        try:
                            os.mkdir(dir_name, 0o700, dir_fd=root_fd)
                            sub_fd = os.open(
                                dir_name,
                                os.O_RDONLY | os.O_NOFOLLOW | os.O_DIRECTORY | os.O_CLOEXEC,
                                dir_fd=root_fd,
                            )
                        except OSError:
                            raise UploadError("UPLOAD_FAILED") from None
                        try:
                            sub_info = os.fstat(sub_fd)
                            if not stat.S_ISDIR(sub_info.st_mode) or sub_info.st_uid != os.getuid():
                                raise UploadError("UPLOAD_FAILED")
                            os.fchmod(sub_fd, 0o700)
                            meta_fd = os.open(
                                _STAGING_META_NAME,
                                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                0o600,
                                dir_fd=sub_fd,
                            )
                            with os.fdopen(meta_fd, "wb") as mstream:
                                mstream.write(
                                    json.dumps(
                                        {
                                            "kind": "agy-upload-lease",
                                            "manager": self.manager_name,
                                            "instance_id": self.instance_id,
                                            "lease_id": lease_id,
                                            "pid": os.getpid(),
                                            "uid": os.getuid(),
                                        },
                                        separators=(",", ":"),
                                    ).encode("utf-8")
                                )
                                mstream.flush()
                                os.fchmod(mstream.fileno(), 0o400)
                            snapshots: list[str] = []
                            total = 0
                            lease_dir_abs = os.path.join(self.staging_root, dir_name)
                            for index, (fd, info, name) in enumerate(opened, 1):
                                suffix = os.path.splitext(name)[1].lower()
                                if not re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
                                    suffix = ".bin"
                                fname = f"upload-{index}{suffix}"
                                target = os.path.join(lease_dir_abs, fname)
                                count = 0
                                out = os.open(
                                    fname,
                                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                                    0o600,
                                    dir_fd=sub_fd,
                                )
                                try:
                                    with os.fdopen(out, "wb") as stream:
                                        while True:
                                            chunk = os.read(
                                                fd,
                                                min(
                                                    64 * 1024,
                                                    policy.max_file_bytes - count + 1,
                                                    policy.max_total_bytes - total + 1,
                                                ),
                                            )
                                            if not chunk:
                                                break
                                            count += len(chunk)
                                            total += len(chunk)
                                            if count > policy.max_file_bytes or total > policy.max_total_bytes:
                                                raise UploadError("UPLOAD_LIMIT_EXCEEDED")
                                            stream.write(chunk)
                                        stream.flush()
                                        os.fchmod(stream.fileno(), 0o400)
                                    if count != info.st_size or _identity(os.fstat(fd)) != _identity(info):
                                        raise UploadError("UPLOAD_PATH_DENIED")
                                except OSError:
                                    raise UploadError("UPLOAD_FAILED") from None
                                snapshots.append(target)
                            # Sources validated earlier in the batch may have changed during later copies.
                            if any(_identity(os.fstat(fd)) != _identity(info) for fd, info, _ in opened):
                                raise UploadError("UPLOAD_PATH_DENIED")
                            policy._recheck_paths(opened)
                            lease.paths = snapshots
                        finally:
                            os.close(sub_fd)
                    with self._lock:
                        if self._closed or lease.aborted:
                            raise UploadError("UPLOAD_SESSION_CHANGED")
                        self._schedule_reaper_locked()
                    return lease
                except BaseException:
                    self._release_lease_obj(lease)
                    raise
            finally:
                os.close(root_fd)


_DEFAULT_STAGING_LOCK = threading.Lock()
_DEFAULT_STAGING_MANAGER: UploadStagingManager | None = None


def get_default_staging_manager() -> UploadStagingManager:
    global _DEFAULT_STAGING_MANAGER
    with _DEFAULT_STAGING_LOCK:
        if _DEFAULT_STAGING_MANAGER is None or _DEFAULT_STAGING_MANAGER._closed:
            _DEFAULT_STAGING_MANAGER = UploadStagingManager.from_env(
                manager_name="browser_hub_default",
                auto_sweep=False,
                auto_reap=True,
            )
        return _DEFAULT_STAGING_MANAGER


@dataclass(frozen=True)
class UploadPolicy:
    roots: tuple[str, ...] = ()
    max_files: int = 10
    max_file_bytes: int = 100 * _MB
    max_total_bytes: int = 200 * _MB

    deny_names: tuple[str, ...] = ()
    deny_paths: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not isinstance(self.roots, (tuple, list)) or any(not isinstance(root, str) for root in self.roots):
            _invalid()
        for root in self.roots:
            if root != "/":
                _components(root)
        if not isinstance(self.deny_names, (tuple, list)) or any(not _valid_component(x) for x in self.deny_names):
            _invalid()
        if not isinstance(self.deny_paths, (tuple, list)) or any(not isinstance(x, str) for x in self.deny_paths):
            _invalid()
        for path in self.deny_paths:
            _path_components(path)
        for value, cap in ((self.max_files, 50), (self.max_file_bytes, 1024 * _MB),
                           (self.max_total_bytes, 1024 * _MB)):
            if type(value) is not int or not 1 <= value <= cap:
                _invalid()
        object.__setattr__(self, "roots", tuple(self.roots))
        object.__setattr__(self, "deny_names", tuple(self.deny_names))
        object.__setattr__(self, "deny_paths", tuple(self.deny_paths))

    @classmethod
    def from_env(cls, *, config: Any = None) -> UploadPolicy:
        if "BROWSER_HUB_UPLOAD_ROOTS" in os.environ or "AGY_LIVE_BROWSER_UPLOAD_ROOTS" in os.environ:
            raw = os.environ.get("BROWSER_HUB_UPLOAD_ROOTS", os.environ.get("AGY_LIVE_BROWSER_UPLOAD_ROOTS", ""))
            roots = tuple(part for part in raw.split(os.pathsep) if part)
        elif config is not None:
            cfg_roots = getattr(config, "upload_roots", ()) or ()
            roots = tuple(cfg_roots) if isinstance(cfg_roots, (tuple, list)) else ("",)
        else:
            roots = ()
        # Validate lexical configuration without following links or reading files.
        try:
            for root in roots:
                if not isinstance(root, str) or not root:
                    raise UploadError("UPLOAD_PATH_DENIED")
                if root != "/":
                    _components(root)
        except UploadError:
            roots = ()
            _LOG.warning("Invalid upload roots configuration; uploads disabled")
        denied_names, malformed_names = _env_values(
            "BROWSER_HUB_UPLOAD_DENY_NAMES", "AGY_LIVE_BROWSER_UPLOAD_DENY_NAMES",
            separators=(",", os.pathsep),
        )
        denied_paths, malformed_paths = _env_values(
            "BROWSER_HUB_UPLOAD_DENY_PATHS", "AGY_LIVE_BROWSER_UPLOAD_DENY_PATHS",
            separators=(os.pathsep,),
        )
        cfg_deny_names: list[str] = []
        cfg_deny_paths: list[str] = []
        malformed_cfg = False
        if config is not None:
            raw_cfg_names = getattr(config, "upload_deny_names", ()) or ()
            raw_cfg_paths = getattr(config, "upload_deny_paths", ()) or ()
            if not isinstance(raw_cfg_names, (tuple, list)) or not isinstance(raw_cfg_paths, (tuple, list)):
                malformed_cfg = True
            else:
                for item in raw_cfg_names:
                    if not isinstance(item, str) or not item:
                        malformed_cfg = True
                    else:
                        cfg_deny_names.append(item)
                for item in raw_cfg_paths:
                    if not isinstance(item, str) or not item:
                        malformed_cfg = True
                    else:
                        cfg_deny_paths.append(item)
        denied_names.extend(cfg_deny_names)
        denied_paths.extend(cfg_deny_paths)
        pinned_names, pinned_paths, malformed_pinned = _profile_env_values()
        malformed = malformed_names or malformed_paths or malformed_pinned or malformed_cfg
        if any(not _valid_component(name) for name in denied_names):
            malformed = True
        for path in denied_paths:
            try:
                _path_components(path)
            except UploadError:
                malformed = True
        if malformed:
            roots = ()
            _LOG.warning("Invalid upload deny configuration; uploads disabled")

        def _limit(primary: str, legacy: str, cfg_attr: str, default: int, cap: int) -> int:
            if primary in os.environ or legacy in os.environ:
                return _env_limit(primary, legacy, default, cap)
            if config is not None:
                return _config_limit(getattr(config, cfg_attr, None), default, cap)
            return default

        return cls(
            roots=roots,
            deny_names=tuple(denied_names + pinned_names) if not malformed else (),
            deny_paths=tuple(denied_paths + pinned_paths) if not malformed else (),
            max_files=_limit("BROWSER_HUB_MAX_UPLOAD_FILES", "AGY_LIVE_BROWSER_MAX_UPLOAD_FILES",
                             "max_upload_files", 10, 50),
            max_file_bytes=_limit("BROWSER_HUB_MAX_UPLOAD_MB", "AGY_LIVE_BROWSER_MAX_UPLOAD_MB",
                                  "max_upload_mb", 100, 1024) * _MB,
            max_total_bytes=_limit("BROWSER_HUB_MAX_UPLOAD_TOTAL_MB", "AGY_LIVE_BROWSER_MAX_UPLOAD_TOTAL_MB",
                                   "max_upload_total_mb", 200, 1024) * _MB,
        )

    def _validated_parts(self, files: Any) -> tuple[list[str], list[tuple[str, ...]]]:
        names = _validate_files(files)
        if not self.roots:
            raise UploadError("UPLOAD_DISABLED")
        if len(names) > self.max_files:
            raise UploadError("UPLOAD_LIMIT_EXCEEDED")
        parts_list = []
        roots = [() if root == "/" else _components(root) for root in self.roots]
        for name in names:
            parts = _components(name)
            _deny_sensitive(parts, deny_names=self.deny_names, deny_paths=self.deny_paths)
            if not any(len(parts) > len(root) and parts[:len(root)] == root for root in roots):
                raise UploadError("UPLOAD_PATH_DENIED")
            parts_list.append(parts)
        return names, parts_list

    def validate_paths(self, files: Any) -> None:
        """Lexical-only validation: no opens, metadata reads or content reads."""
        self._validated_parts(files)

    @contextlib.contextmanager
    def _batch(self, files: Any) -> Iterator[list[tuple[int, os.stat_result, str]]]:
        # Reject the entire lexical batch before opening even the first source.
        names, parts_list = self._validated_parts(files)
        opened: list[tuple[int, os.stat_result, str]] = []
        try:
            total = 0
            for name, parts in zip(names, parts_list):
                fd, info = _open_regular(parts)
                opened.append((fd, info, name))
                total += info.st_size
                if info.st_size > self.max_file_bytes or total > self.max_total_bytes:
                    raise UploadError("UPLOAD_LIMIT_EXCEEDED")
            yield opened
        except OSError:
            raise UploadError("UPLOAD_PATH_DENIED") from None
        finally:
            for fd, _, _ in opened:
                os.close(fd)

    @staticmethod
    def _recheck_paths(opened: list[tuple[int, os.stat_result, str]]) -> None:
        for _, original, name in opened:
            try:
                fd, current = _open_regular(_components(name))
                try:
                    if _identity(current) != _identity(original):
                        raise UploadError("UPLOAD_PATH_DENIED")
                finally:
                    os.close(fd)
            except OSError:
                raise UploadError("UPLOAD_PATH_DENIED") from None

    def preflight(self, files: Any) -> dict[str, int]:
        """Check all sources and batch limits without reading any source content."""
        with self._batch(files) as opened:
            return {"count": len(opened), "total_bytes": sum(info.st_size for _, info, _ in opened)}

    def acquire_lease(
        self,
        files: Any,
        *,
        manager: UploadStagingManager | None = None,
        scope: tuple[Any, ...] = (),
        ttl_seconds: float | None = None,
    ) -> UploadLease:
        """Stage immutable read-only copies under a bounded lease (must be committed or revoked)."""
        eff_manager = manager if manager is not None else get_default_staging_manager()
        return eff_manager.acquire(self, files, scope=scope, ttl_seconds=ttl_seconds)

    @contextlib.contextmanager
    def snapshot(self, files: Any) -> Iterator[list[str]]:
        """Yield immutable-for-browser private copies, deleting them on every exit."""
        manager = UploadStagingManager(
            manager_name="upload_snapshot",
            max_resident_bytes=self.max_total_bytes,
            max_active_leases=1,
            auto_sweep=False,
            auto_reap=False,
            register_atexit=False,
        )
        try:
            lease = self.acquire_lease(files, manager=manager)
            try:
                yield list(lease.paths)
            finally:
                lease.revoke()
        finally:
            manager.close()


def require_local_hub(url: str) -> None:
    """Only literal loopback hosts are eligible; never resolve an arbitrary name."""
    try:
        if not isinstance(url, str) or any(ord(char) <= 32 or ord(char) == 127 for char in url):
            raise ValueError
        parts = urlsplit(url)
        host = parts.hostname
        if (parts.scheme not in {"http", "https"} or not host or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment
                or parts.path not in {"", "/"} or not parts.port):
            raise ValueError
        if host not in {"127.0.0.1", "::1"}:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise UploadError("REMOTE_HUB_UNSUPPORTED") from None


def scrub_upload_result(value: Any) -> Any:
    """Recursively redact paths, filenames, credentials and source/content fields."""
    if isinstance(value, str):
        clean = redact_secrets_and_paths(value)
        return _FILENAME_TEXT.sub("[REDACTED_FILE]", _PATH_TEXT.sub("[REDACTED_PATH]", clean))
    if isinstance(value, (list, tuple)):
        return [scrub_upload_result(item) for item in value]
    if isinstance(value, dict):
        return {
            scrub_upload_result(str(key)): (
                "[REDACTED]" if _SECRET_KEYS.search(str(key)) or _PATH_KEYS.search(str(key))
                else scrub_upload_result(item)
            )
            for key, item in value.items()
        }
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return "[REDACTED]"

"""Fail-closed host-file upload policy; no browser dependencies or content logging.

Source descriptors are opened component-by-component and retained across batch
validation. Only bounded, private snapshots may be handed to a browser.
"""
from __future__ import annotations

import contextlib
import logging
import os
import re
import stat
import tempfile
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


def _env_limit(name: str, fallback: str | None, default: int, cap: int) -> int:
    raw = os.environ.get(name, os.environ.get(fallback, str(default)) if fallback else str(default))
    if not re.fullmatch(r"[1-9][0-9]{0,8}", raw) or not 1 <= int(raw) <= cap:
        _LOG.warning("Invalid upload limit configuration; using safe default")
        return default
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
        for value, cap in ((self.max_files, 50), (self.max_file_bytes, 500 * _MB),
                           (self.max_total_bytes, 500 * _MB)):
            if type(value) is not int or not 1 <= value <= cap:
                _invalid()
        object.__setattr__(self, "roots", tuple(self.roots))
        object.__setattr__(self, "deny_names", tuple(self.deny_names))
        object.__setattr__(self, "deny_paths", tuple(self.deny_paths))

    @classmethod
    def from_env(cls) -> UploadPolicy:
        raw = os.environ.get("BROWSER_HUB_UPLOAD_ROOTS", os.environ.get("AGY_LIVE_BROWSER_UPLOAD_ROOTS", ""))
        roots = tuple(part for part in raw.split(os.pathsep) if part)
        # Validate lexical configuration without following links or reading files.
        try:
            for root in roots:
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
        pinned_names, pinned_paths, malformed_pinned = _profile_env_values()
        malformed = malformed_names or malformed_paths or malformed_pinned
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
        return cls(
            roots=roots,
            deny_names=tuple(denied_names + pinned_names) if not malformed else (),
            deny_paths=tuple(denied_paths + pinned_paths) if not malformed else (),
            max_files=_env_limit("BROWSER_HUB_MAX_UPLOAD_FILES", "AGY_LIVE_BROWSER_MAX_UPLOAD_FILES", 10, 50),
            max_file_bytes=_env_limit("BROWSER_HUB_MAX_UPLOAD_MB", "AGY_LIVE_BROWSER_MAX_UPLOAD_MB", 100, 500) * _MB,
            max_total_bytes=_env_limit(
                "BROWSER_HUB_MAX_UPLOAD_TOTAL_MB", "AGY_LIVE_BROWSER_MAX_UPLOAD_TOTAL_MB", 200, 500
            ) * _MB,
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

    @contextlib.contextmanager
    def snapshot(self, files: Any) -> Iterator[list[str]]:
        """Yield immutable-for-browser private copies, deleting them on every exit."""
        with self._batch(files) as opened:
            self._recheck_paths(opened)
            with tempfile.TemporaryDirectory(prefix="browser-upload-") as directory:
                os.chmod(directory, 0o700)
                snapshots = []
                total = 0
                for index, (fd, info, name) in enumerate(opened, 1):
                    suffix = os.path.splitext(name)[1].lower()
                    if not re.fullmatch(r"\.[a-z0-9]{1,10}", suffix):
                        suffix = ".bin"
                    target = os.path.join(directory, f"upload-{index}{suffix}")
                    count = 0
                    out = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
                    try:
                        with os.fdopen(out, "wb") as stream:
                            while True:
                                chunk = os.read(fd, min(64 * 1024, self.max_file_bytes - count + 1,
                                                        self.max_total_bytes - total + 1))
                                if not chunk:
                                    break
                                count += len(chunk)
                                total += len(chunk)
                                if count > self.max_file_bytes or total > self.max_total_bytes:
                                    raise UploadError("UPLOAD_LIMIT_EXCEEDED")
                                stream.write(chunk)
                        if count != info.st_size or _identity(os.fstat(fd)) != _identity(info):
                            raise UploadError("UPLOAD_PATH_DENIED")
                    except OSError:
                        raise UploadError("UPLOAD_FAILED") from None
                    snapshots.append(target)
                # Sources validated earlier in the batch may have changed during later copies.
                if any(_identity(os.fstat(fd)) != _identity(info) for fd, info, _ in opened):
                    raise UploadError("UPLOAD_PATH_DENIED")
                self._recheck_paths(opened)
                yield snapshots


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

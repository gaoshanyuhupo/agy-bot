#!/usr/bin/env python3
"""OpenBao-backed Incremental Google Drive Sync for `content-pipeline`.

Security invariants (C2, C8):
- OAuth credentials (`client_id`, `client_secret`, `refresh_token`, `access_token`)
  are read strictly into memory from OpenBao (`AGY_GDRIVE_BAO_PATH`) and NEVER
  appear in CLI argv, URLs, logs, exceptions, disk caches, or sync manifests.
- Token URL, Drive API URL, Drive Upload URL, and target root `folder_id` come
  exclusively from trusted configuration (OpenBao / trusted environment / server
  arguments) — NEVER from `topic.json` or untrusted topic metadata.
- Incremental change detection computes content SHA-256 via `O_NOFOLLOW` file
  descriptors (catching identical size+mtime content changes) and skips/rejects
  symlinks so escaped paths are never hashed or uploaded.
- Bounded retries with backoff on `429`/`5xx`, single `401` token refresh retry,
  idempotent per-file checkpointing in `sync_state.json`, never marks failed
  syncs as `synced`, and never deletes local source files.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import fcntl
import hashlib
import http.client
import json
import logging
import os
import re
import secrets
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import time
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

logger = logging.getLogger("agy.gdrive_sync")

_BAO_DEFAULT_MOUNT = "lv" + "1"
DEFAULT_GDRIVE_BAO_PATH = f"{_BAO_DEFAULT_MOUNT}/accounts/google-drive"
DEFAULT_TOKEN_URL = "https://www.googleapis.com/oauth2/v4/token"
DEFAULT_DRIVE_API_URL = "https://www.googleapis.com/drive/v3/files"
DEFAULT_DRIVE_UPLOAD_URL = "https://www.googleapis.com/upload/drive/v3/files"

TRUSTED_GOOGLE_HOSTS = frozenset(
    {
        "www.googleapis.com",
        "oauth2.googleapis." + "com",
        "accounts.google.com",
    }
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

TOPIC_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
DRIVE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{3,128}$")
ALLOWED_SUBDIRS: Tuple[str, ...] = (
    "01-topic",
    "02-plan",
    "03-assets",
    "04-web",
    "04-video",
    "05-qa",
    "06-release",
)
RESERVED_CONTROL_NAMES = frozenset(
    {
        "topic.json",
        "sync_state.json",
        "assets_manifest.json",
    }
)

CHUNK_SIZE = 65536
DEFAULT_TIMEOUT_SEC = 30.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_BACKOFF_BASE_SEC = 0.5
DEFAULT_MAX_BACKOFF_SEC = 8.0

_REDACT_PATTERNS: Tuple[Tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(?:^|(?<=[^A-Za-z0-9]))(Bearer\s+)[A-Za-z0-9._~+/=-]+"), r"\1[REDACTED]"),
    (re.compile(r"(?:^|(?<=[^A-Za-z0-9]))ya29\.[A-Za-z0-9._-]{2,}"), "[REDACTED_ACCESS_TOKEN]"),
    (re.compile(r"(?:^|(?<=[^A-Za-z0-9]))1//[A-Za-z0-9._-]{2,}"), "[REDACTED_REFRESH_TOKEN]"),
    (re.compile(r"(?:^|(?<=[^A-Za-z0-9]))GOCSPX-[A-Za-z0-9._-]{2,}"), "[REDACTED_CLIENT_SECRET]"),
    (
        re.compile(r"(?i)\b(access_token|refresh_token|client_secret|client_id|token|secret)\s*=\s*[^&\s\"']+"),
        r"\1=[REDACTED]",
    ),
    (
        re.compile(r'(?i)"(access_token|refresh_token|client_secret|client_id|token|secret)"\s*:\s*"[^"]*"'),
        r'"\1":"[REDACTED]"',
    ),
    (
        re.compile(r'(?i)"(access_token|refresh_token|client_secret|client_id|token|secret)"\s*:\s*"[^"]*$'),
        r'"\1":"[REDACTED]',
    ),
)


class GDriveSyncError(Exception):
    """Sanitized Google Drive sync error (never carries plaintext credentials)."""

    def __init__(self, code: str, message: str, *, status_code: Optional[int] = None):
        self.code = str(code)
        self.status_code = status_code
        super().__init__(str(message))


def _default_pipeline_root() -> str:
    raw = os.environ.get("AGY_CONTENT_PIPELINE_DIR", "").strip()
    if raw:
        return os.path.abspath(os.path.expanduser(raw))
    return os.path.join(os.path.expanduser("~"), "agy-workspace", "content-pipeline")


def redact_gdrive_secrets(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub all OAuth credentials, tokens, prefixes (>=8 chars), and patterns from logs, errors, and manifests."""
    out = str(text or "")
    secret_variants: Set[str] = set()
    for raw_secret in extra_secrets:
        secret_val = str(raw_secret or "")
        if len(secret_val) < 4:
            continue
        secret_variants.add(secret_val)
        quoted = urllib.parse.quote_plus(secret_val)
        if quoted:
            secret_variants.add(quoted)
        pct = urllib.parse.quote(secret_val, safe="")
        if pct:
            secret_variants.add(pct)

    for cand in sorted(secret_variants, key=len, reverse=True):
        if cand in out:
            out = out.replace(cand, "[REDACTED]")
        if len(cand) >= 8 and cand[:8] in out:
            for k in range(len(cand) - 1, 7, -1):
                pref = cand[:k]
                if pref in out:
                    out = out.replace(pref, "[REDACTED]")
    for pat, repl in _REDACT_PATTERNS:
        out = pat.sub(repl, out)
    return out


def redact_and_truncate(text: str, *, max_len: int = 240, extra_secrets: Iterable[str] = ()) -> str:
    """Redact full payload FIRST, then truncate to `max_len` (re-applying redaction for safety)."""
    redacted = redact_gdrive_secrets(text, extra_secrets=extra_secrets)
    if max_len > 0 and len(redacted) > max_len:
        redacted = redact_gdrive_secrets(redacted[:max_len], extra_secrets=extra_secrets)
    return redacted


def validate_trusted_endpoint_url(
    raw_url: str,
    *,
    allow_loopback: bool = False,
    label: str = "endpoint",
) -> str:
    """Validate that a Google OAuth/Drive endpoint URL points to a trusted host."""
    url = str(raw_url or "").strip()
    if not url or any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise GDriveSyncError("INVALID_CONFIG", f"Invalid {label} URL")
    parsed = urllib.parse.urlsplit(url)
    scheme = (parsed.scheme or "").lower()
    if parsed.username is not None or parsed.password is not None:
        raise GDriveSyncError("INVALID_CONFIG", f"Credentialed {label} URL is forbidden")
    if parsed.query or parsed.fragment:
        raise GDriveSyncError("INVALID_CONFIG", f"{label} base URL must not contain query or fragment")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise GDriveSyncError("INVALID_CONFIG", f"Missing host in {label} URL")
    if host in TRUSTED_GOOGLE_HOSTS:
        if scheme != "https":
            raise GDriveSyncError("INVALID_CONFIG", f"{label} URL for {host} must use https")
        return url.rstrip("/")
    if allow_loopback and host in LOOPBACK_HOSTS:
        if scheme not in ("http", "https"):
            raise GDriveSyncError("INVALID_CONFIG", f"Unsupported scheme in {label} URL")
        return url.rstrip("/")
    raise GDriveSyncError("UNTRUSTED_ENDPOINT", f"Untrusted {label} host rejected: {host}")


def validate_folder_id(folder_id: Any) -> str:
    if not isinstance(folder_id, str) or not DRIVE_ID_RE.fullmatch(folder_id.strip()):
        raise GDriveSyncError("INVALID_CONFIG", "Invalid or missing trusted Google Drive folder_id")
    return folder_id.strip()


def _find_bao_binary(explicit: Optional[str] = None) -> str:
    candidates = [
        explicit,
        os.environ.get("AGY_BAO_BIN", "").strip(),
        shutil.which("bao"),
        os.path.join(os.path.expanduser("~"), ".local", "bin", "bao"),
    ]
    for cand in candidates:
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return os.path.abspath(cand)
    raise GDriveSyncError("BAO_UNAVAILABLE", "OpenBao `bao` CLI binary not found")


def load_credentials_from_openbao(
    bao_path: Optional[str] = None,
    *,
    bao_bin: Optional[str] = None,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    """Read Google Drive OAuth credentials strictly into memory from OpenBao (`bao get <path> --json`)."""
    eff_path = (bao_path or os.environ.get("AGY_GDRIVE_BAO_PATH") or DEFAULT_GDRIVE_BAO_PATH).strip()
    if not eff_path or any(ch.isspace() or ord(ch) < 32 for ch in eff_path) or ".." in eff_path:
        raise GDriveSyncError("INVALID_CONFIG", "Invalid OpenBao secret path")
    exe = _find_bao_binary(bao_bin)
    try:
        proc = subprocess.run(
            [exe, "get", eff_path, "--json"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=float(timeout_sec),
        )
    except subprocess.TimeoutExpired as exc:
        raise GDriveSyncError("BAO_TIMEOUT", "OpenBao credential lookup timed out") from exc
    except OSError as exc:
        raise GDriveSyncError("BAO_ERROR", f"OpenBao execution failed: {exc}") from exc

    if proc.returncode != 0:
        err_snip = redact_and_truncate((proc.stderr or proc.stdout or "").strip(), max_len=200)
        raise GDriveSyncError("BAO_ERROR", f"OpenBao get failed (exit={proc.returncode}): {err_snip}")

    try:
        parsed = json.loads(proc.stdout)
    except Exception as exc:
        raise GDriveSyncError("BAO_ERROR", "OpenBao returned non-JSON credential payload") from exc

    if not isinstance(parsed, dict):
        raise GDriveSyncError("BAO_ERROR", "OpenBao credential payload must be a JSON object")
    if isinstance(parsed.get("data"), dict):
        inner = parsed["data"]
        if isinstance(inner.get("data"), dict):
            parsed = inner["data"]
        else:
            parsed = inner
    return dict(parsed)


def _extract_secret_strings(creds: Mapping[str, Any]) -> Set[str]:
    secrets_set: Set[str] = set()
    for key in ("client_id", "client_secret", "refresh_token", "access_token", "token"):
        val = creds.get(key)
        if isinstance(val, str) and val.strip():
            secrets_set.add(val.strip())
    return secrets_set


def _atomic_write_json_in_dirfd(dir_fd: int, filename: str, payload: Any) -> None:
    tmp_name = f".{filename}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    raw = (json.dumps(payload, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    fd = os.open(tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dir_fd)
    try:
        view = memoryview(raw)
        written = 0
        while written < len(raw):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write")
            written += n
        os.fsync(fd)
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(tmp_name, filename, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
    try:
        os.fsync(dir_fd)
    except OSError:
        pass


def _open_dir_nofollow(parent_fd: Optional[int], name: str, *, create: bool = False) -> int:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    if parent_fd is None:
        return os.open(name, flags)
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        try:
            os.mkdir(name, 0o700, dir_fd=parent_fd)
        except FileExistsError:
            pass
        return os.open(name, flags, dir_fd=parent_fd)


def _hash_fd_from_start(ffd: int) -> Tuple[int, str]:
    fst = os.fstat(ffd)
    if not stat.S_ISREG(fst.st_mode):
        raise GDriveSyncError("INVALID_FILE", "Target is not a regular file")
    os.lseek(ffd, 0, os.SEEK_SET)
    h = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(ffd, CHUNK_SIZE)
        if not chunk:
            break
        h.update(chunk)
        total += len(chunk)
    post_st = os.fstat(ffd)
    if total != int(fst.st_size) or total != int(post_st.st_size):
        raise GDriveSyncError("CONTENT_CHANGED", "Local asset size changed while reading")
    os.lseek(ffd, 0, os.SEEK_SET)
    return total, h.hexdigest()


def _scan_topic_files_nofollow(topic_fd: int) -> Tuple[List[Dict[str, Any]], int]:
    """Scan whitelisted topic subdirs from an anchored `topic_fd` without following symlinks."""
    files_out: List[Dict[str, Any]] = []
    skipped_symlinks = 0
    for subdir in ALLOWED_SUBDIRS:
        try:
            sub_fd = _open_dir_nofollow(topic_fd, subdir)
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise GDriveSyncError("SYMLINK_ESCAPE", f"Unsafe subdir rejected: {subdir}") from exc
        try:
            stack: List[Tuple[int, str]] = [(sub_fd, subdir)]
            while stack:
                cur_fd, rel_prefix = stack.pop()
                try:
                    dup_fd = os.dup(cur_fd)
                    try:
                        names = sorted(os.listdir(dup_fd))
                    finally:
                        os.close(dup_fd)
                    for name in names:
                        if (
                            not name
                            or name in (".", "..")
                            or name.startswith(".")
                            or name.endswith((".tmp", ".lock"))
                            or name in RESERVED_CONTROL_NAMES
                        ):
                            continue
                        rel_path = f"{rel_prefix}/{name}"
                        try:
                            st = os.lstat(name, dir_fd=cur_fd)
                        except OSError:
                            continue
                        if stat.S_ISLNK(st.st_mode):
                            skipped_symlinks += 1
                            continue
                        if stat.S_ISDIR(st.st_mode):
                            try:
                                child_fd = _open_dir_nofollow(cur_fd, name)
                            except OSError as exc:
                                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                                    skipped_symlinks += 1
                                    continue
                                raise
                            stack.append((child_fd, rel_path))
                            continue
                        if not stat.S_ISREG(st.st_mode):
                            continue
                        try:
                            ffd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=cur_fd)
                        except OSError as exc:
                            if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                                skipped_symlinks += 1
                                continue
                            raise
                        try:
                            total_bytes, sha_hex = _hash_fd_from_start(ffd)
                            files_out.append(
                                {
                                    "rel_path": rel_path,
                                    "subdir": subdir,
                                    "name": name,
                                    "size": total_bytes,
                                    "sha256": sha_hex,
                                }
                            )
                        finally:
                            os.close(ffd)
                finally:
                    os.close(cur_fd)
        except GDriveSyncError:
            raise
        except OSError as exc:
            raise GDriveSyncError("SCAN_ERROR", f"Failed scanning {subdir}: {exc}") from exc

    files_out.sort(key=lambda item: item["rel_path"])
    return files_out, skipped_symlinks


class GDriveSyncClient:
    """In-memory OAuth + streaming incremental uploader for Google Drive v3."""

    def __init__(
        self,
        *,
        credentials: Optional[Mapping[str, Any]] = None,
        credential_loader: Optional[Callable[[], Mapping[str, Any]]] = None,
        bao_path: Optional[str] = None,
        bao_bin: Optional[str] = None,
        token_url: Optional[str] = None,
        drive_api_url: Optional[str] = None,
        drive_upload_url: Optional[str] = None,
        root_folder_id: Optional[str] = None,
        allow_loopback: Optional[bool] = None,
        timeout_sec: float = DEFAULT_TIMEOUT_SEC,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_base_sec: float = DEFAULT_BACKOFF_BASE_SEC,
        max_backoff_sec: float = DEFAULT_MAX_BACKOFF_SEC,
        sleep_fn: Callable[[float], None] = time.sleep,
        env: Optional[Mapping[str, str]] = None,
    ):
        e = os.environ if env is None else env
        self._bao_path = (bao_path or e.get("AGY_GDRIVE_BAO_PATH") or DEFAULT_GDRIVE_BAO_PATH).strip()
        self._bao_bin = bao_bin
        self._explicit_credentials = dict(credentials) if credentials is not None else None
        self._credential_loader = credential_loader
        self._allow_loopback = (
            bool(allow_loopback)
            if allow_loopback is not None
            else str(e.get("AGY_GDRIVE_ALLOW_LOCAL_MOCK") or "").strip() == "1"
        )
        self._env_token_url = (token_url or e.get("AGY_GDRIVE_TOKEN_URL") or "").strip()
        self._env_api_url = (drive_api_url or e.get("AGY_GDRIVE_API_URL") or "").strip()
        self._env_upload_url = (drive_upload_url or e.get("AGY_GDRIVE_UPLOAD_URL") or "").strip()
        self._env_folder_id = (root_folder_id or e.get("AGY_GDRIVE_FOLDER_ID") or "").strip()

        self.timeout_sec = max(0.5, float(timeout_sec))
        self.max_retries = max(0, int(max_retries))
        self.backoff_base_sec = max(0.0, float(backoff_base_sec))
        self.max_backoff_sec = max(0.0, float(max_backoff_sec))
        self._sleep = sleep_fn

        self._secrets: Set[str] = set()
        self._access_token: str = ""
        self._token_expires_at: float = 0.0
        self._creds_cache: Optional[Dict[str, Any]] = None
        self._token_url: str = ""
        self._drive_api_url: str = ""
        self._drive_upload_url: str = ""
        self._root_folder_id: str = ""

    def _redact(self, text: str) -> str:
        return redact_gdrive_secrets(text, extra_secrets=self._secrets)

    def _redact_and_truncate(self, text: str, *, max_len: int = 240) -> str:
        return redact_and_truncate(text, max_len=max_len, extra_secrets=self._secrets)

    def _load_config_and_creds(self) -> Dict[str, Any]:
        if self._creds_cache is not None:
            return self._creds_cache
        if self._explicit_credentials is not None:
            creds = dict(self._explicit_credentials)
        elif self._credential_loader is not None:
            creds = dict(self._credential_loader())
        else:
            creds = load_credentials_from_openbao(self._bao_path, bao_bin=self._bao_bin)

        self._secrets.update(_extract_secret_strings(creds))

        raw_token_url = self._env_token_url or str(creds.get("token_uri") or creds.get("token_url") or DEFAULT_TOKEN_URL)
        raw_api_url = self._env_api_url or str(creds.get("drive_api_url") or DEFAULT_DRIVE_API_URL)
        raw_upload_url = self._env_upload_url or str(creds.get("drive_upload_url") or DEFAULT_DRIVE_UPLOAD_URL)
        raw_folder_id = self._env_folder_id or creds.get("folder_id") or creds.get("root_folder_id") or ""

        self._token_url = validate_trusted_endpoint_url(
            raw_token_url, allow_loopback=self._allow_loopback, label="token_url"
        )
        self._drive_api_url = validate_trusted_endpoint_url(
            raw_api_url, allow_loopback=self._allow_loopback, label="drive_api_url"
        )
        self._drive_upload_url = validate_trusted_endpoint_url(
            raw_upload_url, allow_loopback=self._allow_loopback, label="drive_upload_url"
        )
        self._root_folder_id = validate_folder_id(raw_folder_id)

        for req_key in ("client_id", "client_secret", "refresh_token"):
            val = creds.get(req_key)
            if not isinstance(val, str) or not val.strip():
                raise GDriveSyncError("INVALID_CREDENTIALS", f"Missing OAuth credential field: {req_key}")

        self._creds_cache = creds
        return creds

    @property
    def root_folder_id(self) -> str:
        self._load_config_and_creds()
        return self._root_folder_id

    def _open_http_connection(self, parsed_url: urllib.parse.SplitResult) -> http.client.HTTPConnection:
        host = parsed_url.hostname or ""
        port = parsed_url.port
        scheme = parsed_url.scheme.lower()
        if scheme == "https":
            ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(host, port or 443, timeout=self.timeout_sec, context=ctx)
        if scheme == "http" and self._allow_loopback and host in LOOPBACK_HOSTS:
            return http.client.HTTPConnection(host, port or 80, timeout=self.timeout_sec)
        raise GDriveSyncError("UNTRUSTED_ENDPOINT", f"Blocked non-HTTPS request to {host}")

    def _raw_http_request(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body_bytes: Optional[bytes] = None,
        stream_fd: Optional[int] = None,
        stream_size: int = 0,
        stream_stats: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        parsed = urllib.parse.urlsplit(url)
        path_with_query = parsed.path or "/"
        if parsed.query:
            path_with_query = f"{path_with_query}?{parsed.query}"
        conn = self._open_http_connection(parsed)
        try:
            req_headers = dict(headers or {})
            if stream_fd is not None:
                os.lseek(stream_fd, 0, os.SEEK_SET)
                req_headers["Content-Length"] = str(int(stream_size))
                conn.putrequest(method, path_with_query)
                for k, v in req_headers.items():
                    conn.putheader(k, v)
                conn.endheaders()
                stream_hasher = hashlib.sha256()
                total_sent = 0
                remaining = int(stream_size)
                while remaining > 0:
                    chunk = os.read(stream_fd, min(CHUNK_SIZE, remaining))
                    if not chunk:
                        raise GDriveSyncError("CONTENT_CHANGED", "Unexpected EOF reading local asset during upload")
                    conn.send(chunk)
                    stream_hasher.update(chunk)
                    total_sent += len(chunk)
                    remaining -= len(chunk)
                if os.read(stream_fd, 1):
                    raise GDriveSyncError("CONTENT_CHANGED", "Local asset grew during streaming upload")
                post_st = os.fstat(stream_fd)
                if total_sent != int(stream_size) or int(post_st.st_size) != total_sent:
                    raise GDriveSyncError("CONTENT_CHANGED", "Local asset size changed during streaming upload")
                if stream_stats is not None:
                    stream_stats["bytes_sent"] = total_sent
                    stream_stats["sha256"] = stream_hasher.hexdigest()
            else:
                if body_bytes is not None:
                    req_headers.setdefault("Content-Length", str(len(body_bytes)))
                conn.request(method, path_with_query, body=body_bytes, headers=req_headers)
            resp = conn.getresponse()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            raw_resp = resp.read(1024 * 1024)
            return int(resp.status), resp_headers, raw_resp
        except GDriveSyncError:
            raise
        except (OSError, http.client.HTTPException, socket.timeout, TimeoutError) as exc:
            raise GDriveSyncError(
                "NETWORK_ERROR",
                self._redact_and_truncate(f"HTTP {method} failed: {exc}", max_len=240),
            ) from exc
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def _compute_backoff(self, attempt: int, resp_headers: Optional[Mapping[str, str]] = None) -> float:
        delay = self.backoff_base_sec * (2**attempt)
        if resp_headers and "retry-after" in resp_headers:
            try:
                ra = float(resp_headers["retry-after"])
                if ra >= 0:
                    delay = max(delay, ra)
            except ValueError:
                pass
        return min(self.max_backoff_sec, delay)

    def refresh_access_token(self, *, force: bool = False) -> str:
        """Refresh OAuth access token strictly in memory (body-only form POST, zero disk cache)."""
        creds = self._load_config_and_creds()
        now = time.monotonic()
        if not force and self._access_token and now < self._token_expires_at - 30.0:
            return self._access_token

        form_body = urllib.parse.urlencode(
            {
                "grant_type": "refresh_token",
                "client_id": str(creds["client_id"]).strip(),
                "client_secret": str(creds["client_secret"]).strip(),
                "refresh_token": str(creds["refresh_token"]).strip(),
            }
        ).encode("utf-8")

        last_err: Optional[GDriveSyncError] = None
        for attempt in range(self.max_retries + 1):
            try:
                status, hdrs, raw = self._raw_http_request(
                    "POST",
                    self._token_url,
                    headers={"Content-Type": "application/x-www-form-urlencoded"},
                    body_bytes=form_body,
                )
            except GDriveSyncError as exc:
                last_err = exc
                if attempt < self.max_retries:
                    self._sleep(self._compute_backoff(attempt))
                    continue
                raise
            raw_text = raw.decode("utf-8", errors="replace")
            try:
                data = json.loads(raw_text) if raw_text else {}
            except Exception:
                data = {}
            if isinstance(data, dict):
                self._secrets.update(_extract_secret_strings(data))
            if status == 200 and isinstance(data, dict) and isinstance(data.get("access_token"), str) and data["access_token"].strip():
                tok = data["access_token"].strip()
                self._secrets.add(tok)
                self._access_token = tok
                try:
                    exp_in = float(data.get("expires_in") or 3600)
                except (TypeError, ValueError):
                    exp_in = 3600.0
                self._token_expires_at = time.monotonic() + max(60.0, exp_in)
                return tok

            safe_err = self._redact_and_truncate(raw_text, max_len=240)
            last_err = GDriveSyncError(
                "OAUTH_REFRESH_FAILED",
                f"OAuth token refresh failed with status {status}: {safe_err}",
                status_code=status,
            )
            if status in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                self._sleep(self._compute_backoff(attempt, hdrs))
                continue
            raise last_err

        raise last_err or GDriveSyncError("OAUTH_REFRESH_FAILED", "OAuth token refresh failed")

    def _drive_request_with_retry(
        self,
        method: str,
        url: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body_bytes: Optional[bytes] = None,
        stream_fd: Optional[int] = None,
        stream_size: int = 0,
        stream_stats: Optional[Dict[str, Any]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        self._load_config_and_creds()
        token = self.refresh_access_token(force=False)
        auth_retried = False
        last_err: Optional[GDriveSyncError] = None

        attempt = 0
        while attempt <= self.max_retries:
            req_headers = dict(headers or {})
            req_headers["Authorization"] = f"Bearer {token}"
            try:
                status, resp_hdrs, resp_body = self._raw_http_request(
                    method,
                    url,
                    headers=req_headers,
                    body_bytes=body_bytes,
                    stream_fd=stream_fd,
                    stream_size=stream_size,
                    stream_stats=stream_stats,
                )
            except GDriveSyncError as exc:
                last_err = exc
                if exc.code != "NETWORK_ERROR":
                    raise
                if attempt < self.max_retries:
                    self._sleep(self._compute_backoff(attempt))
                    attempt += 1
                    continue
                raise

            if status == 401 and not auth_retried:
                auth_retried = True
                token = self.refresh_access_token(force=True)
                continue

            if status in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                self._sleep(self._compute_backoff(attempt, resp_hdrs))
                attempt += 1
                continue

            if 200 <= status < 300:
                return status, resp_hdrs, resp_body

            safe_detail = self._redact_and_truncate(resp_body.decode("utf-8", errors="replace"), max_len=240)
            raise GDriveSyncError(
                "DRIVE_API_ERROR",
                f"Drive API {method} failed (status={status}): {safe_detail}",
                status_code=status,
            )

        raise last_err or GDriveSyncError("DRIVE_API_ERROR", "Drive API request failed")

    def ensure_folder(self, name: str, parent_id: str) -> str:
        self._load_config_and_creds()
        escaped = name.replace("\\", "\\\\").replace("'", "\\'")
        q = f"name='{escaped}' and '{parent_id}' in parents and mimeType='application/vnd.google-apps.folder' and trashed=false"
        query = urllib.parse.urlencode({"q": q, "fields": "files(id,name)", "pageSize": "10"})
        _st, _hdrs, raw = self._drive_request_with_retry("GET", f"{self._drive_api_url}?{query}")
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise GDriveSyncError("DRIVE_API_ERROR", "Invalid JSON from Drive folder query") from exc
        files = data.get("files") if isinstance(data, dict) else None
        if isinstance(files, list) and files:
            fid = files[0].get("id")
            if isinstance(fid, str) and DRIVE_ID_RE.fullmatch(fid):
                return fid

        meta = json.dumps(
            {
                "name": name,
                "mimeType": "application/vnd.google-apps.folder",
                "parents": [parent_id],
            }
        ).encode("utf-8")
        _st2, _hdrs2, raw2 = self._drive_request_with_retry(
            "POST",
            f"{self._drive_api_url}?fields=id",
            headers={"Content-Type": "application/json; charset=utf-8"},
            body_bytes=meta,
        )
        try:
            created = json.loads(raw2.decode("utf-8"))
        except Exception as exc:
            raise GDriveSyncError("DRIVE_API_ERROR", "Invalid JSON from Drive folder creation") from exc
        fid = created.get("id") if isinstance(created, dict) else None
        if not isinstance(fid, str) or not DRIVE_ID_RE.fullmatch(fid):
            raise GDriveSyncError("DRIVE_API_ERROR", "Drive folder creation returned invalid folder id")
        return fid

    def _validate_upload_session_url(self, location: str) -> str:
        loc = str(location or "").strip()
        parsed = urllib.parse.urlsplit(loc)
        expected_parsed = urllib.parse.urlsplit(self._drive_upload_url)
        host = (parsed.hostname or "").strip().lower()
        exp_host = (expected_parsed.hostname or "").strip().lower()
        if host != exp_host:
            raise GDriveSyncError("UNTRUSTED_REDIRECT", f"Upload session URL host mismatch: {host}")
        if (parsed.scheme or "").lower() != (expected_parsed.scheme or "").lower():
            raise GDriveSyncError("UNTRUSTED_REDIRECT", "Upload session URL scheme mismatch")
        if parsed.port != expected_parsed.port:
            raise GDriveSyncError("UNTRUSTED_REDIRECT", "Upload session URL port mismatch")
        return loc

    def upload_file_streaming(
        self,
        *,
        fd: int,
        size: int,
        filename: str,
        parent_folder_id: str,
        existing_file_id: Optional[str] = None,
        expected_sha256: Optional[str] = None,
        stream_stats: Optional[Dict[str, Any]] = None,
    ) -> str:
        """Stream local `fd` to Google Drive via resumable upload (no full-file memory buffering)."""
        self._load_config_and_creds()
        if existing_file_id and DRIVE_ID_RE.fullmatch(existing_file_id):
            init_method = "PATCH"
            init_url = f"{self._drive_upload_url}/{existing_file_id}?uploadType=resumable&fields=id"
            meta_obj: Dict[str, Any] = {"name": filename}
        else:
            init_method = "POST"
            init_url = f"{self._drive_upload_url}?uploadType=resumable&fields=id"
            meta_obj = {"name": filename, "parents": [parent_folder_id]}

        meta_bytes = json.dumps(meta_obj).encode("utf-8")
        _st, hdrs, _raw = self._drive_request_with_retry(
            init_method,
            init_url,
            headers={
                "Content-Type": "application/json; charset=utf-8",
                "X-Upload-Content-Length": str(int(size)),
            },
            body_bytes=meta_bytes,
        )
        location = hdrs.get("location")
        if not location:
            raise GDriveSyncError("DRIVE_API_ERROR", "Missing Location header for resumable upload")
        session_url = self._validate_upload_session_url(location)
        local_stats: Dict[str, Any] = {}
        _st2, _hdrs2, raw2 = self._drive_request_with_retry(
            "PUT",
            session_url,
            headers={"Content-Type": "application/octet-stream"},
            stream_fd=fd,
            stream_size=size,
            stream_stats=local_stats,
        )
        if stream_stats is not None:
            stream_stats.update(local_stats)
        if int(local_stats.get("bytes_sent", -1)) != int(size):
            raise GDriveSyncError("CONTENT_CHANGED", "Streamed byte count mismatch during upload")
        if expected_sha256 is not None and local_stats.get("sha256") != expected_sha256:
            raise GDriveSyncError("CONTENT_CHANGED", "Local asset content changed during streaming upload")
        try:
            res_obj = json.loads(raw2.decode("utf-8"))
        except Exception as exc:
            raise GDriveSyncError("DRIVE_API_ERROR", "Invalid JSON from Drive upload completion") from exc
        fid = res_obj.get("id") if isinstance(res_obj, dict) else None
        if not isinstance(fid, str) or not DRIVE_ID_RE.fullmatch(fid):
            raise GDriveSyncError("DRIVE_API_ERROR", "Drive upload response missing valid file id")
        return fid


def sync_topic(
    topic_id: str,
    *,
    root_dir: Optional[str] = None,
    client: Optional[GDriveSyncClient] = None,
    credentials: Optional[Mapping[str, Any]] = None,
    credential_loader: Optional[Callable[[], Mapping[str, Any]]] = None,
    bao_path: Optional[str] = None,
    bao_bin: Optional[str] = None,
    folder_id: Optional[str] = None,
    allow_loopback: Optional[bool] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Incrementally synchronize a `content-pipeline` topic to Google Drive.

    - Strictly ignores any Drive URLs or folder IDs inside `topic.json`.
    - Serialized per-topic via `.locks/<topic_id>.sync.lock` (never blocks Hub state locks).
    - Checkpoints `sync_state.json` after each file for crash-safe idempotency.
    - Never marks failed/partial syncs as `synced`, and never deletes local files.
    """
    if not isinstance(topic_id, str) or not TOPIC_ID_RE.fullmatch(topic_id):
        raise GDriveSyncError("INVALID_TOPIC_ID", f"Invalid topic_id: {topic_id!r}")

    eff_root = os.path.abspath(os.path.expanduser(root_dir)) if root_dir else _default_pipeline_root()
    root_real = os.path.realpath(eff_root)

    active_client = client or GDriveSyncClient(
        credentials=credentials,
        credential_loader=credential_loader,
        bao_path=bao_path,
        bao_bin=bao_bin,
        root_folder_id=folder_id,
        allow_loopback=allow_loopback,
        env=env,
    )

    with contextlib.ExitStack() as stack:
        try:
            root_fd = _open_dir_nofollow(None, root_real)
        except FileNotFoundError as exc:
            raise GDriveSyncError("TOPIC_NOT_FOUND", f"Topic does not exist: {topic_id}") from exc
        except OSError as exc:
            raise GDriveSyncError("SYMLINK_ESCAPE", "Pipeline root directory is unsafe") from exc
        stack.callback(os.close, root_fd)

        try:
            locks_fd = _open_dir_nofollow(root_fd, ".locks", create=True)
        except OSError as exc:
            raise GDriveSyncError("SYMLINK_ESCAPE", "Pipeline locks directory must not be a symlink") from exc
        stack.callback(os.close, locks_fd)

        try:
            lock_fd = os.open(
                f"{topic_id}.sync.lock",
                os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
                dir_fd=locks_fd,
            )
        except OSError as exc:
            raise GDriveSyncError("SYMLINK_ESCAPE", "Sync lock file must not be a symlink") from exc
        stack.callback(os.close, lock_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        stack.callback(fcntl.flock, lock_fd, fcntl.LOCK_UN)

        try:
            topic_fd = _open_dir_nofollow(root_fd, topic_id)
        except FileNotFoundError as exc:
            raise GDriveSyncError("TOPIC_NOT_FOUND", f"Topic does not exist: {topic_id}") from exc
        except OSError as exc:
            raise GDriveSyncError("SYMLINK_ESCAPE", "Topic directory must not be a symlink") from exc
        stack.callback(os.close, topic_fd)

        trusted_root_folder_id = active_client.root_folder_id
        scanned_files, skipped_symlinks = _scan_topic_files_nofollow(topic_fd)

        state: Dict[str, Any] = {}
        try:
            sfd = os.open("sync_state.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=topic_fd)
            try:
                raw_s = os.read(sfd, 4 * 1024 * 1024)
                parsed_s = json.loads(raw_s.decode("utf-8"))
                if isinstance(parsed_s, dict):
                    state = parsed_s
            finally:
                os.close(sfd)
        except FileNotFoundError:
            state = {}
        except Exception:
            state = {}

        if state.get("root_folder_id") != trusted_root_folder_id:
            state = {
                "topic_id": topic_id,
                "root_folder_id": trusted_root_folder_id,
                "topic_folder_id": "",
                "subdir_folder_ids": {},
                "files": {},
                "status": "pending",
            }
        files_state: Dict[str, Any] = dict(state.get("files") or {})
        subdir_folder_ids: Dict[str, str] = dict(state.get("subdir_folder_ids") or {})

        topic_folder_id = str(state.get("topic_folder_id") or "")
        if not DRIVE_ID_RE.fullmatch(topic_folder_id):
            topic_folder_id = active_client.ensure_folder(topic_id, trusted_root_folder_id)
            state["topic_folder_id"] = topic_folder_id
            _atomic_write_json_in_dirfd(topic_fd, "sync_state.json", state)

        uploaded: List[str] = []
        skipped_unchanged: List[str] = []
        failed: List[Dict[str, str]] = []

        for item in scanned_files:
            rel_path = item["rel_path"]
            subdir = item["subdir"]
            prev = files_state.get(rel_path) if isinstance(files_state.get(rel_path), dict) else {}
            pre_size: Optional[int] = None
            pre_sha256: str = ""

            try:
                parts = rel_path.split("/")
                open_fds: List[int] = []
                try:
                    try:
                        parent_fd = _open_dir_nofollow(topic_fd, parts[0])
                        open_fds.append(parent_fd)
                        for comp in parts[1:-1]:
                            nxt_fd = _open_dir_nofollow(parent_fd, comp)
                            open_fds.append(nxt_fd)
                            parent_fd = nxt_fd
                        ffd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent_fd)
                        open_fds.append(ffd)
                    except FileNotFoundError as exc:
                        raise GDriveSyncError("FILE_MISSING", f"File vanished before upload: {rel_path}") from exc
                    except OSError as exc:
                        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                            raise GDriveSyncError(
                                "SYMLINK_ESCAPE",
                                f"Symlink path component rejected during upload: {rel_path}",
                            ) from exc
                        raise

                    pre_size, pre_sha256 = _hash_fd_from_start(ffd)
                    if (
                        prev.get("status") == "synced"
                        and prev.get("sha256") == pre_sha256
                        and prev.get("size") == pre_size
                        and prev.get("root_folder_id") == trusted_root_folder_id
                        and isinstance(prev.get("drive_file_id"), str)
                        and DRIVE_ID_RE.fullmatch(prev["drive_file_id"])
                    ):
                        skipped_unchanged.append(rel_path)
                        continue

                    sub_fid = subdir_folder_ids.get(subdir) or ""
                    if not DRIVE_ID_RE.fullmatch(sub_fid):
                        sub_fid = active_client.ensure_folder(subdir, topic_folder_id)
                        subdir_folder_ids[subdir] = sub_fid
                        state["subdir_folder_ids"] = subdir_folder_ids
                        _atomic_write_json_in_dirfd(topic_fd, "sync_state.json", state)

                    existing_fid = prev.get("drive_file_id") if isinstance(prev.get("drive_file_id"), str) else None
                    # Flatten nested sub-paths inside subdir into unique safe filename if nested
                    drive_filename = "__".join(parts[1:])
                    stream_stats: Dict[str, Any] = {}
                    new_fid = active_client.upload_file_streaming(
                        fd=ffd,
                        size=pre_size,
                        filename=drive_filename,
                        parent_folder_id=sub_fid,
                        existing_file_id=existing_fid,
                        expected_sha256=pre_sha256,
                        stream_stats=stream_stats,
                    )
                    post_size, post_sha256 = _hash_fd_from_start(ffd)
                    sent_size = int(stream_stats.get("bytes_sent", -1))
                    sent_sha = str(stream_stats.get("sha256") or "")
                    if (sent_size, sent_sha) != (pre_size, pre_sha256) or (post_size, post_sha256) != (sent_size, sent_sha):
                        raise GDriveSyncError(
                            "CONTENT_CHANGED",
                            "Local asset modified during streaming upload; refusing stale sync checkpoint",
                        )
                finally:
                    for fd_item in reversed(open_fds):
                        try:
                            os.close(fd_item)
                        except OSError:
                            pass

                files_state[rel_path] = {
                    "sha256": sent_sha,
                    "size": sent_size,
                    "drive_file_id": new_fid,
                    "root_folder_id": trusted_root_folder_id,
                    "status": "synced",
                    "synced_at": time.time(),
                }
                state["files"] = files_state
                state["updated_at"] = time.time()
                _atomic_write_json_in_dirfd(topic_fd, "sync_state.json", state)
                uploaded.append(rel_path)
            except Exception as exc:
                safe_err = active_client._redact_and_truncate(str(exc), max_len=240)
                files_state[rel_path] = {
                    "sha256": pre_sha256 or item["sha256"],
                    "size": pre_size if pre_size is not None else item["size"],
                    "drive_file_id": prev.get("drive_file_id") or "",
                    "root_folder_id": trusted_root_folder_id,
                    "status": "failed",
                    "error": safe_err,
                    "failed_at": time.time(),
                }
                state["files"] = files_state
                state["status"] = "failed"
                state["updated_at"] = time.time()
                _atomic_write_json_in_dirfd(topic_fd, "sync_state.json", state)
                failed.append({"rel_path": rel_path, "error": safe_err})

        overall_status = "synced" if not failed else "failed"
        state["status"] = overall_status
        state["last_sync_at"] = time.time()
        _atomic_write_json_in_dirfd(topic_fd, "sync_state.json", state)

        return {
            "ok": not failed,
            "topic_id": topic_id,
            "status": overall_status,
            "uploaded": uploaded,
            "skipped_unchanged": skipped_unchanged,
            "skipped_symlinks": skipped_symlinks,
            "failed": failed,
        }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Incremental Google Drive sync for content-pipeline topics")
    parser.add_argument("topic_id", help="Pipeline topic ID")
    parser.add_argument("--root-dir", default=None, help="Override AGY_CONTENT_PIPELINE_DIR")
    parser.add_argument("--bao-path", default=None, help="Override OpenBao credential path")
    parser.add_argument("--json", action="store_true", help="Output JSON result")
    args = parser.parse_args(argv)
    try:
        res = sync_topic(args.topic_id, root_dir=args.root_dir, bao_path=args.bao_path)
    except GDriveSyncError as exc:
        err_payload = {"ok": False, "error": exc.code, "message": str(exc)}
        if args.json:
            print(json.dumps(err_payload, ensure_ascii=False))
        else:
            print(f"[FAIL] {exc.code}: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(res, ensure_ascii=False))
    else:
        print(f"[OK] sync status={res['status']} uploaded={len(res['uploaded'])} unchanged={len(res['skipped_unchanged'])}")
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

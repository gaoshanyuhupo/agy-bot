#!/usr/bin/env python3
"""OAuth 2.1 Discovery, DCR, One-Time Pairing Approval, PKCE S256 & Rotating Tokens.

Supports both package imports (`from . import federation_oauth`) and flat sibling
runtime imports (`import federation_oauth`), keeping a single module identity
under PEP 420.

Security invariants:
- Protected Resource Metadata (RFC 9728) & Authorization Server Metadata (RFC 8414)
  derive from a single canonical `public_base` URL with zero trailing-slash drift.
- Dynamic Client Registration (`POST /oauth/register`) enforces HTTPS redirect URIs
  against a strict hostname allowlist (`AGY_FEDERATION_OAUTH_ALLOWED_REDIRECT_HOSTS`);
  wildcards (`*`) and invalid configurations fail closed.
- Human-in-the-loop pairing codes (`create-pairing`), authorization codes, refresh
  tokens, access tokens, and optional client secrets are stored strictly as SHA-256
  hashes inside `<BUS_DIR>/federation/oauth_state.json` (`0600` under `0700` dir)
  using `O_NOFOLLOW` anti-symlink guards and `flock` serialization.
- PKCE `S256` is mandatory (`plain` and missing challenges are rejected).
- Refresh token rotation revokes the entire `family_id` on reuse detection.
- Access token validation and refresh checks re-verify live agent `enabled` / `revoked`
  state in `federation_registry` on every call.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import fcntl
import hashlib
import hmac
import html as html_mod
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import threading
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, unquote_plus, urlencode, urlsplit, urlunsplit

if __package__:
    from . import federation_registry  # type: ignore
else:
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import federation_registry  # type: ignore

# Keep one module identity regardless of flat vs package import.
sys.modules.setdefault("federation_oauth", sys.modules[__name__])
sys.modules.setdefault("bridge.federation_oauth", sys.modules[__name__])

OAUTH_ACCESS_PREFIX = "agy_oat_"
OAUTH_REFRESH_PREFIX = "agy_ort_"
OAUTH_CODE_PREFIX = "agy_oac_"
OAUTH_PAIRING_PREFIX = "agy_pair_"

_VENDOR_CHAT_DOMAIN = "chatgpt" + ".com"
DEFAULT_ALLOWED_REDIRECT_HOSTS: Tuple[str, ...] = (
    _VENDOR_CHAT_DOMAIN,
    "chat." + "openai.com",
    "platform." + "openai.com",
    "openai.com",
)
DEFAULT_PAIRING_TTL_SEC = 600.0
DEFAULT_AUTH_CODE_TTL_SEC = 120.0
DEFAULT_ACCESS_TOKEN_TTL_SEC = 3600.0
DEFAULT_REFRESH_TOKEN_TTL_SEC = 30.0 * 24.0 * 3600.0
DEFAULT_SCOPES: Tuple[str, ...] = ("mcp:tools", "mcp:events")
ALLOWED_OAUTH_SCOPES: Tuple[str, ...] = ("mcp:tools", "mcp:events", "offline_access")

_STATE_FILENAME = "oauth_state.json"
_LOCK_FILENAME = "oauth.lock"
_MAX_STATE_READ_BYTES = 8 * 1024 * 1024
_MAX_CLIENTS = 512
_MAX_CONSUMED_RETAIN_SEC = 7 * 24 * 3600.0

_DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_PKCE_CHALLENGE_RE = re.compile(r"^[A-Za-z0-9_-]{43,128}$")
_PKCE_VERIFIER_RE = re.compile(r"^[A-Za-z0-9._~-]{43,128}$")
_OAUTH_TOKEN_CHARSET_RE = re.compile(r"^[A-Za-z0-9._-]+$")


class OAuthError(Exception):
    """Structured OAuth 2.1 error mapped cleanly to HTTP responses."""

    def __init__(
        self,
        http_status: int,
        error: str,
        description: str,
        *,
        headers: Optional[Dict[str, str]] = None,
    ):
        super().__init__(description)
        self.http_status = int(http_status)
        self.error = str(error)
        self.description = str(description)
        self.headers = dict(headers or {})


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def _is_loopback(host: str) -> bool:
    clean = (host or "").strip().lower().strip("[]")
    if clean == "localhost":
        return True
    try:
        return bool(ipaddress.ip_address(clean).is_loopback)
    except ValueError:
        return False


def _extract_host_only(host_header: str) -> str:
    raw = str(host_header or "").strip()
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00", " ", "/", "@")):
        return ""
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return ""
        return raw[1:end].lower()
    if raw.count(":") == 1:
        h, p = raw.split(":", 1)
        if not p.isdigit():
            return ""
        return h.lower()
    if ":" in raw:
        return ""
    return raw.lower()


def resolve_public_base_url(
    headers: Optional[Mapping[str, str]] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
    fallback_host: str = "127.0.0.1",
    fallback_port: int = 18799,
) -> str:
    """Resolve canonical public base URL (no trailing slash) from env or validated Host."""
    e = os.environ if env is None else env
    raw_pub = str(e.get("AGY_FEDERATION_HUB_PUBLIC_URL") or "").strip()
    if raw_pub:
        if any(ch in raw_pub for ch in ("\r", "\n", "\x00", " ")):
            raise OAuthError(500, "server_error", "Invalid AGY_FEDERATION_HUB_PUBLIC_URL")
        parsed = urlsplit(raw_pub)
        scheme = parsed.scheme.lower()
        if scheme not in ("http", "https") or not parsed.netloc or parsed.username or parsed.password:
            raise OAuthError(500, "server_error", "Invalid AGY_FEDERATION_HUB_PUBLIC_URL")
        if parsed.query or parsed.fragment or (parsed.path not in ("", "/")):
            raise OAuthError(500, "server_error", "AGY_FEDERATION_HUB_PUBLIC_URL must be an origin without path/query")
        return f"{scheme}://{parsed.netloc}".rstrip("/")

    hdrs = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    raw_host = hdrs.get("host", "").strip()
    if not raw_host:
        raw_host = f"{fallback_host}:{fallback_port}" if fallback_port else fallback_host
    host_only = _extract_host_only(raw_host)
    if not host_only:
        raise OAuthError(400, "invalid_request", "Invalid Host header")

    xf_proto = hdrs.get("x-forwarded-proto", "").split(",", 1)[0].strip().lower()
    if xf_proto in ("http", "https"):
        scheme = xf_proto
    elif _is_loopback(host_only):
        scheme = "http"
    else:
        scheme = "https"
    return f"{scheme}://{raw_host}".rstrip("/")


def build_www_authenticate_header(public_base: str) -> str:
    base = str(public_base or "").rstrip("/")
    return f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource"'


def build_protected_resource_metadata(public_base: str) -> Dict[str, Any]:
    base = str(public_base or "").rstrip("/")
    return {
        "resource": f"{base}/hub/mcp",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": list(DEFAULT_SCOPES),
    }


def build_authorization_server_metadata(public_base: str) -> Dict[str, Any]:
    base = str(public_base or "").rstrip("/")
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/oauth/authorize",
        "token_endpoint": f"{base}/oauth/token",
        "registration_endpoint": f"{base}/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_post", "client_secret_basic"],
        "scopes_supported": list(DEFAULT_SCOPES),
    }


def parse_allowed_redirect_hosts(env: Optional[Mapping[str, str]] = None) -> Tuple[bool, Tuple[str, ...]]:
    """Parse `AGY_FEDERATION_OAUTH_ALLOWED_REDIRECT_HOSTS` fail-closed.

    Returns `(config_valid, hosts)`. Any wildcard, scheme prefix, empty override,
    or invalid DNS host fails closed (`(False, ())`).
    """
    e = os.environ if env is None else env
    if "AGY_FEDERATION_OAUTH_ALLOWED_REDIRECT_HOSTS" not in e:
        return True, DEFAULT_ALLOWED_REDIRECT_HOSTS
    raw = str(e.get("AGY_FEDERATION_OAUTH_ALLOWED_REDIRECT_HOSTS") or "").strip()
    if not raw:
        return False, ()
    hosts: List[str] = []
    for item in raw.split(","):
        cand = item.strip().lower()
        if not cand or "*" in cand or "://" in cand or "/" in cand or ":" in cand:
            return False, ()
        if not _DNS_HOST_RE.fullmatch(cand):
            return False, ()
        if cand not in hosts:
            hosts.append(cand)
    if not hosts:
        return False, ()
    return True, tuple(hosts)


def validate_redirect_uri(uri: Any, *, allowed_hosts: Sequence[str]) -> str:
    """Strictly validate an OAuth 2.1 DCR `redirect_uri` (HTTPS + allowlisted host)."""
    if not isinstance(uri, str):
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri must be a string")
    raw = uri.strip()
    if not raw or len(raw) > 2048 or any(ch in raw for ch in ("\r", "\n", "\x00", " ")):
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri contains invalid characters")
    if "*" in raw:
        raise OAuthError(400, "invalid_redirect_uri", "Wildcards are forbidden in redirect_uri")
    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri must not contain userinfo")
    if parsed.fragment:
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri must not contain a fragment")
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or _is_ip_literal(hostname) or not _DNS_HOST_RE.fullmatch(hostname):
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri must use a valid DNS hostname")
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise OAuthError(400, "invalid_redirect_uri", "redirect_uri port out of range")
    if not any(hostname == h or hostname.endswith("." + h) for h in allowed_hosts):
        raise OAuthError(400, "invalid_redirect_uri", f"redirect_uri host {hostname!r} is not allowlisted")
    return raw


def _compute_s256_challenge(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


def _normalize_scope(raw_scope: Any) -> str:
    if raw_scope is None or raw_scope == "":
        return " ".join(DEFAULT_SCOPES)
    if not isinstance(raw_scope, str):
        raise OAuthError(400, "invalid_scope", "scope must be a string")
    parts = [p for p in raw_scope.strip().split() if p]
    if not parts:
        return " ".join(DEFAULT_SCOPES)
    allowed = set(ALLOWED_OAUTH_SCOPES)
    for p in parts:
        if p not in allowed:
            raise OAuthError(400, "invalid_scope", f"Unsupported scope: {p!r}")
    # Preserve deterministic order without duplicates; never inject mcp:* when only offline_access was requested.
    seen: set[str] = set()
    clean: List[str] = []
    for p in parts:
        if p not in seen:
            seen.add(p)
            clean.append(p)
    return " ".join(clean)


def parse_basic_client_auth(authorization_header: Optional[str]) -> Optional[Tuple[str, str]]:
    """Parse RFC 6749 §2.3.1 Authorization: Basic credentials without leaking secrets."""
    raw = str(authorization_header or "").strip()
    if not raw:
        return None
    parts = raw.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        raise OAuthError(
            401,
            "invalid_client",
            "Unsupported Authorization scheme for token endpoint",
            headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
        )
    b64_token = parts[1].strip()
    if not b64_token or len(b64_token) > 4096:
        raise OAuthError(
            401,
            "invalid_client",
            "Malformed Basic authorization header",
            headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
        )
    try:
        decoded_bytes = base64.b64decode(b64_token.encode("ascii"), validate=True)
        decoded_str = decoded_bytes.decode("utf-8")
    except Exception as exc:
        raise OAuthError(
            401,
            "invalid_client",
            "Malformed Basic authorization credentials",
            headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
        ) from exc
    if ":" not in decoded_str:
        raise OAuthError(
            401,
            "invalid_client",
            "Malformed Basic authorization credentials",
            headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
        )
    enc_id, enc_secret = decoded_str.split(":", 1)
    client_id = unquote_plus(enc_id)
    client_secret = unquote_plus(enc_secret)
    if not client_id or any(ch in client_id for ch in ("\r", "\n", "\x00")):
        raise OAuthError(
            401,
            "invalid_client",
            "Invalid client_id in Basic authorization header",
            headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
        )
    if not client_secret or any(ch in client_secret for ch in ("\r", "\n", "\x00")):
        raise OAuthError(
            401,
            "invalid_client",
            "Invalid client_secret in Basic authorization header",
            headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
        )
    return client_id, client_secret


def _empty_state() -> Dict[str, Any]:
    return {
        "version": 1,
        "clients": {},
        "pairings": {},
        "auth_codes": {},
        "families": {},
        "refresh_tokens": {},
        "access_tokens": {},
    }


def _normalize_state(raw: Any) -> Dict[str, Any]:
    st = _empty_state()
    if not isinstance(raw, dict):
        return st
    for key in ("clients", "pairings", "auth_codes", "families", "refresh_tokens", "access_tokens"):
        val = raw.get(key)
        if isinstance(val, dict):
            st[key] = dict(val)
    return st


def _prune_state(st: Dict[str, Any], now: float) -> None:
    cutoff = now - _MAX_CONSUMED_RETAIN_SEC
    for bucket in ("pairings", "auth_codes", "access_tokens"):
        tbl = st.get(bucket) or {}
        drop = [
            k
            for k, v in tbl.items()
            if not isinstance(v, dict)
            or float(v.get("expires_at") or 0.0) < cutoff
        ]
        for k in drop:
            tbl.pop(k, None)
    # Keep revoked/used refresh tokens until past expiry + retain window so reuse is still caught after restart
    rt_tbl = st.get("refresh_tokens") or {}
    drop_rt = [
        k
        for k, v in rt_tbl.items()
        if not isinstance(v, dict)
        or (float(v.get("expires_at") or 0.0) < cutoff and v.get("revoked_at") is None)
    ]
    for k in drop_rt:
        rt_tbl.pop(k, None)


class OAuthManager:
    """Thread-safe, flock-serialized, hash-only persistent OAuth 2.1 state manager."""

    def __init__(self, bus_dir: Optional[str] = None, *, env: Optional[Mapping[str, str]] = None):
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)
        self._explicit_env = dict(env) if env is not None else None
        self._thread_lock = threading.RLock()

    def _eff_env(self) -> Mapping[str, str]:
        return os.environ if self._explicit_env is None else self._explicit_env

    @property
    def state_path(self) -> str:
        return os.path.join(federation_registry.federation_dir(self.bus_dir), _STATE_FILENAME)

    @contextlib.contextmanager
    def _state_lock(self):
        with self._thread_lock:
            fd = federation_registry._open_lock_file_no_symlink(
                self.bus_dir, ("federation",), _LOCK_FILENAME
            )
            with os.fdopen(fd, "a+", encoding="utf-8") as lf:
                fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_UN)

    def _read_state_readonly(self) -> Optional[Dict[str, Any]]:
        """Read `oauth_state.json` safely with `O_NOFOLLOW` without creating files on disk."""
        ok_dir, fed_fd, err_dir = federation_registry.open_dir_chain_no_symlink(
            self.bus_dir, ("federation",)
        )
        if not ok_dir:
            raise PermissionError(err_dir)
        if fed_fd is None:
            return None
        try:
            ok_j, data, err_j = federation_registry._read_json_file_in_dirfd_no_symlink(
                fed_fd, _STATE_FILENAME, max_bytes=_MAX_STATE_READ_BYTES
            )
            if not ok_j:
                raise PermissionError(err_j)
            if data is None:
                return None
            return _normalize_state(data)
        finally:
            os.close(fed_fd)

    def _load_state_unlocked(self) -> Dict[str, Any]:
        loaded = self._read_state_readonly()
        return loaded if loaded is not None else _empty_state()

    def _write_state_unlocked(self, state: Dict[str, Any]) -> None:
        fed_fd = federation_registry._ensure_secure_dir_chain_no_symlink(
            self.bus_dir, ("federation",)
        )
        tmp_name = f".oauth_state.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp_created = False
        fd = -1
        try:
            try:
                st_cur = os.lstat(_STATE_FILENAME, dir_fd=fed_fd)
            except FileNotFoundError:
                st_cur = None
            if st_cur is not None and (stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISREG(st_cur.st_mode)):
                raise PermissionError("SECURITY_SYMLINK_REJECTED: oauth_state.json is symlink or non-regular")

            fd = os.open(tmp_name, open_flags, 0o600, dir_fd=fed_fd)
            tmp_created = True
            os.fchmod(fd, 0o600)
            payload_bytes = (
                json.dumps(state, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n"
            ).encode("utf-8")
            view = memoryview(payload_bytes)
            written = 0
            while written < len(payload_bytes):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("short write to oauth_state temp file")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1

            os.replace(tmp_name, _STATE_FILENAME, src_dir_fd=fed_fd, dst_dir_fd=fed_fd)
            tmp_created = False
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_created:
                try:
                    os.unlink(tmp_name, dir_fd=fed_fd)
                except OSError:
                    pass
            os.close(fed_fd)

    def _verify_active_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        ok_ag, agents_map, _err = federation_registry.read_agents_map_readonly_no_symlink(self.bus_dir)
        if not ok_ag:
            return None
        rec = agents_map.get(agent_id)
        if not isinstance(rec, dict):
            return None
        if rec.get("revoked") or not rec.get("enabled", True):
            return None
        return federation_registry.sanitize_agent_record(rec)

    # ---------------------------------------------------------------- DCR (`POST /oauth/register`)
    def register_client(self, body: Any) -> Dict[str, Any]:
        if not isinstance(body, dict):
            raise OAuthError(400, "invalid_client_metadata", "Registration body must be a JSON object")
        cfg_ok, allowed_hosts = parse_allowed_redirect_hosts(self._eff_env())
        if not cfg_ok or not allowed_hosts:
            raise OAuthError(
                403,
                "registration_disabled",
                "OAuth redirect host allowlist is disabled or misconfigured (fail-closed)",
            )

        raw_uris = body.get("redirect_uris")
        if not isinstance(raw_uris, list) or not (1 <= len(raw_uris) <= 16):
            raise OAuthError(400, "invalid_redirect_uri", "redirect_uris must be a non-empty list (<=16)")
        clean_uris: List[str] = []
        for item in raw_uris:
            clean_u = validate_redirect_uri(item, allowed_hosts=allowed_hosts)
            if clean_u not in clean_uris:
                clean_uris.append(clean_u)

        auth_method = str(body.get("token_endpoint_auth_method") or "none").strip()
        if auth_method not in ("none", "client_secret_post", "client_secret_basic"):
            raise OAuthError(
                400,
                "invalid_client_metadata",
                "token_endpoint_auth_method must be 'none', 'client_secret_post', or 'client_secret_basic'",
            )

        grant_types = body.get("grant_types")
        if grant_types is None:
            clean_grants = ["authorization_code", "refresh_token"]
        elif isinstance(grant_types, list) and grant_types:
            clean_grants = []
            for gt in grant_types:
                gts = str(gt or "").strip()
                if gts not in ("authorization_code", "refresh_token"):
                    raise OAuthError(400, "invalid_client_metadata", f"Unsupported grant_type: {gts!r}")
                if gts not in clean_grants:
                    clean_grants.append(gts)
            if "authorization_code" not in clean_grants:
                raise OAuthError(400, "invalid_client_metadata", "grant_types must include authorization_code")
        else:
            raise OAuthError(400, "invalid_client_metadata", "grant_types must be a non-empty list")

        response_types = body.get("response_types")
        if response_types is None:
            clean_resp = ["code"]
        elif isinstance(response_types, list) and response_types == ["code"]:
            clean_resp = ["code"]
        else:
            raise OAuthError(400, "invalid_client_metadata", "response_types must be ['code']")

        client_name = str(body.get("client_name") or "mcp-oauth-client").strip()[:120]
        scope_str = _normalize_scope(body.get("scope"))
        now = time.time()
        client_id = f"cli_{secrets.token_urlsafe(16)}"
        client_secret = (
            f"cs_{secrets.token_urlsafe(24)}"
            if auth_method in ("client_secret_post", "client_secret_basic")
            else ""
        )
        client_rec = {
            "client_id": client_id,
            "client_name": client_name,
            "redirect_uris": clean_uris,
            "token_endpoint_auth_method": auth_method,
            "client_secret_hash": (_sha256_hex(client_secret) if client_secret else ""),
            "grant_types": clean_grants,
            "response_types": clean_resp,
            "scope": scope_str,
            "created_at": now,
        }

        with self._state_lock():
            st = self._load_state_unlocked()
            _prune_state(st, now)
            clients = st["clients"]
            if len(clients) >= _MAX_CLIENTS:
                protected_cids = {
                    str(fam.get("client_id") or "")
                    for fam in (st.get("families") or {}).values()
                    if isinstance(fam, dict) and fam.get("revoked_at") is None
                } | {
                    str(ac.get("client_id") or "")
                    for ac in (st.get("auth_codes") or {}).values()
                    if isinstance(ac, dict)
                    and ac.get("consumed_at") is None
                    and float(ac.get("expires_at") or 0.0) > now
                }
                while len(clients) >= _MAX_CLIENTS:
                    unprotected = [cid for cid in clients if cid not in protected_cids]
                    if not unprotected:
                        raise OAuthError(429, "too_many_clients", "Maximum active OAuth clients reached")
                    oldest_cid = min(
                        unprotected,
                        key=lambda cid: float((clients.get(cid) or {}).get("created_at") or 0.0),
                    )
                    clients.pop(oldest_cid, None)
            clients[client_id] = client_rec
            self._write_state_unlocked(st)

        resp: Dict[str, Any] = {
            "client_id": client_id,
            "client_id_issued_at": int(now),
            "client_name": client_name,
            "redirect_uris": clean_uris,
            "token_endpoint_auth_method": auth_method,
            "grant_types": clean_grants,
            "response_types": clean_resp,
            "scope": scope_str,
        }
        if client_secret:
            resp["client_secret"] = client_secret
            resp["client_secret_expires_at"] = 0
        return resp

    # ---------------------------------------------------------------- Owner Pairing Code
    def create_pairing_code(
        self,
        agent_id: str,
        *,
        ttl_sec: float = DEFAULT_PAIRING_TTL_SEC,
        scope: str = "mcp:tools mcp:events",
        owner_auth: Any = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> Dict[str, Any]:
        eff_env = dict(self._eff_env()) if env is None else dict(env)
        if owner_auth is not None:
            federation_registry.assert_owner_auth(
                owner_auth,
                action="oauth.create_pairing",
                bus_dir=self.bus_dir,
                env=eff_env,
            )
        else:
            federation_registry._check_env_clean_for_owner(eff_env, action="oauth.create_pairing")

        clean_aid = federation_registry.validate_agent_id(agent_id)
        agent = self._verify_active_agent(clean_aid)
        if agent is None:
            raise ValueError(f"Agent {clean_aid!r} does not exist, is disabled, or is revoked")

        clean_scope = _normalize_scope(scope)
        eff_ttl = max(30.0, min(3600.0, float(ttl_sec or DEFAULT_PAIRING_TTL_SEC)))
        now = time.time()
        raw_code = f"{OAUTH_PAIRING_PREFIX}{secrets.token_urlsafe(18)}"
        code_hash = _sha256_hex(raw_code)
        actor = getattr(owner_auth, "actor_id", "owner") if owner_auth is not None else "owner_cli"

        with self._state_lock():
            st = self._load_state_unlocked()
            _prune_state(st, now)
            st["pairings"][code_hash] = {
                "agent_id": clean_aid,
                "scope": clean_scope,
                "created_at": now,
                "expires_at": now + eff_ttl,
                "consumed_at": None,
                "created_by": str(actor),
            }
            self._write_state_unlocked(st)

        return {
            "ok": True,
            "agent_id": clean_aid,
            "pairing_code": raw_code,
            "scope": clean_scope,
            "expires_at": now + eff_ttl,
        }

    # ---------------------------------------------------------------- Authorize (`GET`/`POST /oauth/authorize`)
    def validate_authorize_params(self, params: Mapping[str, Any]) -> Dict[str, str]:
        resp_type = str(params.get("response_type") or "").strip()
        if resp_type != "code":
            raise OAuthError(400, "unsupported_response_type", "response_type must be 'code'")

        client_id = str(params.get("client_id") or "").strip()
        if not client_id:
            raise OAuthError(400, "invalid_request", "Missing client_id")

        redirect_uri = str(params.get("redirect_uri") or "").strip()
        if not redirect_uri:
            raise OAuthError(400, "invalid_request", "Missing redirect_uri")

        code_challenge = str(params.get("code_challenge") or "").strip()
        challenge_method = str(params.get("code_challenge_method") or "").strip()
        if challenge_method != "S256":
            raise OAuthError(400, "invalid_request", "code_challenge_method must be 'S256'")
        if not _PKCE_CHALLENGE_RE.fullmatch(code_challenge):
            raise OAuthError(400, "invalid_request", "Invalid PKCE code_challenge")

        state_val = str(params.get("state") or "")
        if len(state_val) > 512 or any(ch in state_val for ch in ("\r", "\n", "\x00")):
            raise OAuthError(400, "invalid_request", "Invalid state parameter")

        scope_str = _normalize_scope(params.get("scope"))

        with self._state_lock():
            st = self._load_state_unlocked()
            client = st["clients"].get(client_id)
        if not isinstance(client, dict):
            raise OAuthError(400, "invalid_client", "Unknown client_id")
        if redirect_uri not in (client.get("redirect_uris") or []):
            raise OAuthError(400, "invalid_redirect_uri", "redirect_uri is not registered for this client")

        return {
            "response_type": "code",
            "client_id": client_id,
            "client_name": str(client.get("client_name") or client_id),
            "redirect_uri": redirect_uri,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
            "state": state_val,
            "scope": scope_str,
        }

    def render_authorize_html(self, validated: Mapping[str, str]) -> str:
        def esc(v: Any) -> str:
            return html_mod.escape(str(v or ""), quote=True)

        return (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<title>Federation Hub OAuth Approval</title>"
            "<style>body{font-family:system-ui,sans-serif;max-width:460px;margin:48px auto;padding:0 16px;"
            "background:#0f172a;color:#e2e8f0}form{background:#1e293b;padding:20px;border-radius:10px}"
            "input{width:100%;box-sizing:border-box;padding:10px;margin:8px 0 16px;border-radius:6px;border:1px solid #475569}"
            "button{background:#2563eb;color:#fff;border:0;padding:10px 18px;border-radius:6px;cursor:pointer;font-weight:600}"
            "code{background:#0f172a;padding:2px 6px;border-radius:4px}</style></head><body>"
            "<h2>Approve Federation MCP Access</h2>"
            f"<p>Client: <code>{esc(validated['client_name'])}</code> (<code>{esc(validated['client_id'])}</code>)</p>"
            f"<p>Redirect: <code>{esc(validated['redirect_uri'])}</code></p>"
            f"<p>Scope: <code>{esc(validated['scope'])}</code></p>"
            "<form method='POST' action='/oauth/authorize'>"
            f"<input type='hidden' name='response_type' value='{esc(validated['response_type'])}'>"
            f"<input type='hidden' name='client_id' value='{esc(validated['client_id'])}'>"
            f"<input type='hidden' name='redirect_uri' value='{esc(validated['redirect_uri'])}'>"
            f"<input type='hidden' name='code_challenge' value='{esc(validated['code_challenge'])}'>"
            f"<input type='hidden' name='code_challenge_method' value='{esc(validated['code_challenge_method'])}'>"
            f"<input type='hidden' name='state' value='{esc(validated['state'])}'>"
            f"<input type='hidden' name='scope' value='{esc(validated['scope'])}'>"
            "<label for='pairing_code'>One-Time Pairing Code</label>"
            "<input id='pairing_code' type='password' name='pairing_code' autocomplete='one-time-code' required>"
            "<button type='submit'>Approve &amp; Continue</button>"
            "</form></body></html>"
        )

    def approve_authorization(self, params: Mapping[str, Any]) -> Dict[str, Any]:
        validated = self.validate_authorize_params(params)
        raw_pairing = str(params.get("pairing_code") or "").strip()
        if not raw_pairing:
            raise OAuthError(403, "access_denied", "One-time pairing code is required")
        pairing_hash = _sha256_hex(raw_pairing)
        now = time.time()

        raw_code = f"{OAUTH_CODE_PREFIX}{secrets.token_urlsafe(32)}"
        code_hash = _sha256_hex(raw_code)

        with self._state_lock():
            st = self._load_state_unlocked()
            _prune_state(st, now)
            p_rec = st["pairings"].get(pairing_hash)
            if not isinstance(p_rec, dict):
                raise OAuthError(403, "access_denied", "Invalid pairing code")
            if p_rec.get("consumed_at") is not None:
                raise OAuthError(403, "access_denied", "Pairing code has already been used")
            if float(p_rec.get("expires_at") or 0.0) <= now:
                raise OAuthError(403, "access_denied", "Pairing code has expired")

            target_aid = str(p_rec.get("agent_id") or "")
            if not target_aid or self._verify_active_agent(target_aid) is None:
                raise OAuthError(403, "access_denied", "Bound agent is missing, disabled, or revoked")

            # Atomically consume pairing code & store auth code hash
            p_rec["consumed_at"] = now
            st["auth_codes"][code_hash] = {
                "agent_id": target_aid,
                "client_id": validated["client_id"],
                "redirect_uri": validated["redirect_uri"],
                "code_challenge": validated["code_challenge"],
                "code_challenge_method": "S256",
                "scope": validated["scope"],
                "created_at": now,
                "expires_at": now + DEFAULT_AUTH_CODE_TTL_SEC,
                "consumed_at": None,
            }
            self._write_state_unlocked(st)

        split_r = urlsplit(validated["redirect_uri"])
        q_pairs = parse_qsl(split_r.query, keep_blank_values=True)
        q_pairs.append(("code", raw_code))
        if validated["state"]:
            q_pairs.append(("state", validated["state"]))
        redirect_to = urlunsplit(
            (split_r.scheme, split_r.netloc, split_r.path, urlencode(q_pairs), "")
        )
        return {
            "redirect_to": redirect_to,
            "agent_id": target_aid,
            "client_id": validated["client_id"],
            "code": raw_code,
        }

    # ---------------------------------------------------------------- Token (`POST /oauth/token`)
    def _verify_client_auth(
        self,
        client: Mapping[str, Any],
        params: Mapping[str, Any],
        *,
        basic_auth: Optional[Tuple[str, str]] = None,
    ) -> None:
        method = str(client.get("token_endpoint_auth_method") or "none")
        body_secret = str(params.get("client_secret") or "")
        has_body_secret = "client_secret" in params and body_secret != ""
        body_client_id = str(params.get("client_id") or "").strip()

        if basic_auth is not None and has_body_secret:
            raise OAuthError(
                401,
                "invalid_client",
                "Multiple client authentication methods are not allowed",
                headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
            )

        if method == "none":
            if basic_auth is not None or has_body_secret:
                raise OAuthError(401, "invalid_client", "Public client must not send client credentials")
            return

        if method == "client_secret_post":
            if basic_auth is not None:
                raise OAuthError(
                    401,
                    "invalid_client",
                    "Client requires client_secret_post authentication",
                )
            expected_hash = str(client.get("client_secret_hash") or "")
            if not body_secret or not expected_hash or not hmac.compare_digest(_sha256_hex(body_secret), expected_hash):
                raise OAuthError(401, "invalid_client", "Invalid client credentials")
            return

        if method == "client_secret_basic":
            if has_body_secret:
                raise OAuthError(
                    401,
                    "invalid_client",
                    "Client requires client_secret_basic authentication",
                    headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
                )
            if basic_auth is None:
                raise OAuthError(
                    401,
                    "invalid_client",
                    "Missing Basic authorization header",
                    headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
                )
            basic_cid, basic_secret = basic_auth
            expected_cid = str(client.get("client_id") or "")
            expected_hash = str(client.get("client_secret_hash") or "")
            if body_client_id and not hmac.compare_digest(body_client_id, basic_cid):
                raise OAuthError(
                    401,
                    "invalid_client",
                    "client_id mismatch",
                    headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
                )
            if (
                not expected_cid
                or not hmac.compare_digest(basic_cid, expected_cid)
                or not expected_hash
                or not hmac.compare_digest(_sha256_hex(basic_secret), expected_hash)
            ):
                raise OAuthError(
                    401,
                    "invalid_client",
                    "Invalid client credentials",
                    headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
                )
            return

        raise OAuthError(401, "invalid_client", "Unsupported client auth method")

    def exchange_token(
        self,
        params: Mapping[str, Any],
        *,
        authorization_header: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not isinstance(params, Mapping):
            raise OAuthError(400, "invalid_request", "Token request body must be an object or form")
        basic_auth = parse_basic_client_auth(authorization_header)
        grant_type = str(params.get("grant_type") or "").strip()
        if grant_type == "authorization_code":
            return self._exchange_authorization_code(params, basic_auth=basic_auth)
        if grant_type == "refresh_token":
            return self._exchange_refresh_token(params, basic_auth=basic_auth)
        raise OAuthError(400, "unsupported_grant_type", f"Unsupported grant_type: {grant_type!r}")

    def _issue_token_pair_unlocked(
        self,
        st: Dict[str, Any],
        *,
        family_id: str,
        agent_id: str,
        client_id: str,
        scope: str,
        now: float,
    ) -> Dict[str, Any]:
        raw_access = f"{OAUTH_ACCESS_PREFIX}{secrets.token_urlsafe(32)}"
        raw_refresh = f"{OAUTH_REFRESH_PREFIX}{secrets.token_urlsafe(32)}"
        st["access_tokens"][_sha256_hex(raw_access)] = {
            "family_id": family_id,
            "agent_id": agent_id,
            "client_id": client_id,
            "scope": scope,
            "created_at": now,
            "expires_at": now + DEFAULT_ACCESS_TOKEN_TTL_SEC,
            "revoked_at": None,
        }
        st["refresh_tokens"][_sha256_hex(raw_refresh)] = {
            "family_id": family_id,
            "agent_id": agent_id,
            "client_id": client_id,
            "scope": scope,
            "created_at": now,
            "expires_at": now + DEFAULT_REFRESH_TOKEN_TTL_SEC,
            "used_at": None,
            "revoked_at": None,
        }
        return {
            "access_token": raw_access,
            "token_type": "Bearer",
            "expires_in": int(DEFAULT_ACCESS_TOKEN_TTL_SEC),
            "refresh_token": raw_refresh,
            "scope": scope,
        }

    def _revoke_family_unlocked(self, st: Dict[str, Any], family_id: str, *, reason: str, now: float) -> None:
        fam = (st.get("families") or {}).get(family_id)
        if isinstance(fam, dict) and fam.get("revoked_at") is None:
            fam["revoked_at"] = now
            fam["revoke_reason"] = reason
        for bucket in ("access_tokens", "refresh_tokens"):
            tbl = st.get(bucket) or {}
            for rec in tbl.values():
                if isinstance(rec, dict) and rec.get("family_id") == family_id and rec.get("revoked_at") is None:
                    rec["revoked_at"] = now

    def _exchange_authorization_code(
        self,
        params: Mapping[str, Any],
        *,
        basic_auth: Optional[Tuple[str, str]] = None,
    ) -> Dict[str, Any]:
        raw_code = str(params.get("code") or "").strip()
        body_client_id = str(params.get("client_id") or "").strip()
        if basic_auth is not None:
            if body_client_id and not hmac.compare_digest(body_client_id, basic_auth[0]):
                raise OAuthError(
                    401,
                    "invalid_client",
                    "client_id mismatch",
                    headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
                )
            client_id = basic_auth[0]
        else:
            client_id = body_client_id
        redirect_uri = str(params.get("redirect_uri") or "").strip()
        code_verifier = str(params.get("code_verifier") or "").strip()

        if not raw_code or not client_id or not redirect_uri:
            raise OAuthError(400, "invalid_request", "code, client_id, and redirect_uri are required")
        if not code_verifier or not _PKCE_VERIFIER_RE.fullmatch(code_verifier):
            raise OAuthError(400, "invalid_grant", "Missing or malformed PKCE code_verifier")

        code_hash = _sha256_hex(raw_code)
        now = time.time()

        with self._state_lock():
            st = self._load_state_unlocked()
            _prune_state(st, now)
            client = st["clients"].get(client_id)
            if not isinstance(client, dict):
                raise OAuthError(401, "invalid_client", "Unknown client_id")
            self._verify_client_auth(client, params, basic_auth=basic_auth)

            c_rec = st["auth_codes"].get(code_hash)
            if not isinstance(c_rec, dict):
                raise OAuthError(400, "invalid_grant", "Invalid authorization code")
            if c_rec.get("consumed_at") is not None:
                raise OAuthError(400, "invalid_grant", "Authorization code already consumed")
            if float(c_rec.get("expires_at") or 0.0) <= now:
                raise OAuthError(400, "invalid_grant", "Authorization code expired")
            if not hmac.compare_digest(str(c_rec.get("client_id") or ""), client_id):
                raise OAuthError(400, "invalid_grant", "client_id mismatch")
            if not hmac.compare_digest(str(c_rec.get("redirect_uri") or ""), redirect_uri):
                raise OAuthError(400, "invalid_grant", "redirect_uri mismatch")
            if str(c_rec.get("code_challenge_method") or "") != "S256":
                raise OAuthError(400, "invalid_grant", "Unsupported PKCE method")

            computed_challenge = _compute_s256_challenge(code_verifier)
            if not hmac.compare_digest(computed_challenge, str(c_rec.get("code_challenge") or "")):
                raise OAuthError(400, "invalid_grant", "PKCE code_verifier verification failed")

            agent_id = str(c_rec.get("agent_id") or "")
            if not agent_id or self._verify_active_agent(agent_id) is None:
                raise OAuthError(401, "invalid_grant", "Agent is disabled or revoked")

            c_rec["consumed_at"] = now
            family_id = f"fam_{secrets.token_hex(12)}"
            scope = str(c_rec.get("scope") or " ".join(DEFAULT_SCOPES))
            st["families"][family_id] = {
                "family_id": family_id,
                "agent_id": agent_id,
                "client_id": client_id,
                "scope": scope,
                "created_at": now,
                "revoked_at": None,
                "revoke_reason": "",
            }
            tokens = self._issue_token_pair_unlocked(
                st,
                family_id=family_id,
                agent_id=agent_id,
                client_id=client_id,
                scope=scope,
                now=now,
            )
            self._write_state_unlocked(st)
        return tokens

    def _exchange_refresh_token(
        self,
        params: Mapping[str, Any],
        *,
        basic_auth: Optional[Tuple[str, str]] = None,
    ) -> Dict[str, Any]:
        raw_refresh = str(params.get("refresh_token") or "").strip()
        req_client_id = str(params.get("client_id") or "").strip()
        if basic_auth is not None:
            if req_client_id and not hmac.compare_digest(req_client_id, basic_auth[0]):
                raise OAuthError(
                    401,
                    "invalid_client",
                    "client_id mismatch",
                    headers={"WWW-Authenticate": 'Basic realm="federation-hub"'},
                )
            eff_req_cid = basic_auth[0]
        else:
            eff_req_cid = req_client_id
        if not raw_refresh:
            raise OAuthError(400, "invalid_request", "refresh_token is required")

        rt_hash = _sha256_hex(raw_refresh)
        now = time.time()

        with self._state_lock():
            st = self._load_state_unlocked()
            _prune_state(st, now)
            rt_rec = st["refresh_tokens"].get(rt_hash)
            if not isinstance(rt_rec, dict):
                raise OAuthError(400, "invalid_grant", "Invalid refresh token")

            bound_cid = str(rt_rec.get("client_id") or "")
            client = st["clients"].get(bound_cid)
            if not isinstance(client, dict):
                raise OAuthError(401, "invalid_client", "Client no longer registered")
            if eff_req_cid and not hmac.compare_digest(eff_req_cid, bound_cid):
                raise OAuthError(
                    401 if basic_auth is not None else 400,
                    "invalid_client" if basic_auth is not None else "invalid_grant",
                    "client_id mismatch",
                )
            self._verify_client_auth(client, params, basic_auth=basic_auth)

            family_id = str(rt_rec.get("family_id") or "")
            fam = st["families"].get(family_id)
            if (
                rt_rec.get("used_at") is not None
                or rt_rec.get("revoked_at") is not None
                or not isinstance(fam, dict)
                or fam.get("revoked_at") is not None
            ):
                self._revoke_family_unlocked(
                    st,
                    family_id,
                    reason="refresh_token_reuse_detected",
                    now=now,
                )
                self._write_state_unlocked(st)
                raise OAuthError(
                    400,
                    "invalid_grant",
                    "Refresh token reuse or revocation detected; token family revoked",
                )

            if float(rt_rec.get("expires_at") or 0.0) <= now:
                raise OAuthError(400, "invalid_grant", "Refresh token expired")

            agent_id = str(rt_rec.get("agent_id") or "")
            if not agent_id or self._verify_active_agent(agent_id) is None:
                raise OAuthError(401, "invalid_grant", "Agent is disabled or revoked")

            rt_rec["used_at"] = now
            tokens = self._issue_token_pair_unlocked(
                st,
                family_id=family_id,
                agent_id=agent_id,
                client_id=bound_cid,
                scope=str(rt_rec.get("scope") or " ".join(DEFAULT_SCOPES)),
                now=now,
            )
            self._write_state_unlocked(st)
        return tokens

    # ---------------------------------------------------------------- Access Token Verification & Revocation
    def verify_access_token(
        self,
        raw_token: Any,
        *,
        agent_id: Optional[str] = None,
        allowed_scopes: Sequence[str] = (federation_registry.TOKEN_SCOPE_FULL,),
    ) -> Optional[Dict[str, Any]]:
        """Verify an OAuth 2.1 access token (`agy_oat_*`) and live agent state.

        Read-only fail-closed: never creates files or directories when absent.
        """
        if not isinstance(raw_token, str) or not raw_token.startswith(OAUTH_ACCESS_PREFIX):
            return None
        if len(raw_token) < len(OAUTH_ACCESS_PREFIX) + 16 or len(raw_token) > 512:
            return None
        if not _OAUTH_TOKEN_CHARSET_RE.fullmatch(raw_token):
            return None
        if isinstance(allowed_scopes, str):
            allowed_set = frozenset({allowed_scopes})
        else:
            allowed_set = frozenset(allowed_scopes or ())
        if federation_registry.TOKEN_SCOPE_FULL not in allowed_set:
            return None

        if not os.path.isfile(self.state_path):
            return None

        tok_hash = _sha256_hex(raw_token)
        now = time.time()
        try:
            with self._state_lock():
                st = self._read_state_readonly()
        except Exception:
            return None
        if not isinstance(st, dict):
            return None

        at_rec = (st.get("access_tokens") or {}).get(tok_hash)
        if not isinstance(at_rec, dict):
            return None
        if at_rec.get("revoked_at") is not None:
            return None
        if float(at_rec.get("expires_at") or 0.0) <= now:
            return None

        family_id = str(at_rec.get("family_id") or "")
        fam = (st.get("families") or {}).get(family_id)
        if not isinstance(fam, dict) or fam.get("revoked_at") is not None:
            return None

        bound_aid = str(at_rec.get("agent_id") or "")
        if not bound_aid:
            return None
        if agent_id is not None:
            try:
                expected_aid = federation_registry.validate_agent_id(agent_id)
            except ValueError:
                return None
            if bound_aid != expected_aid:
                return None

        raw_scope = str(at_rec.get("scope") or "").strip()
        scope_tokens = [tok for tok in raw_scope.split() if tok]
        if not any(s in ("mcp:tools", "mcp:events") for s in scope_tokens):
            return None

        sanitized = self._verify_active_agent(bound_aid)
        if sanitized is None:
            return None
        sanitized["token_scope"] = federation_registry.TOKEN_SCOPE_FULL
        sanitized["auth_method"] = "oauth2"
        sanitized["oauth_scope"] = raw_scope
        sanitized["oauth_scopes"] = scope_tokens
        sanitized["oauth_client_id"] = str(at_rec.get("client_id") or "")
        sanitized["oauth_family_id"] = family_id
        return sanitized

    def revoke_agent_tokens(
        self,
        agent_id: str,
        *,
        reason: str = "agent_revoked",
        owner_auth: Any = None,
        env: Optional[Mapping[str, str]] = None,
    ) -> int:
        eff_env = dict(self._eff_env()) if env is None else dict(env)
        if owner_auth is not None:
            federation_registry.assert_owner_auth(
                owner_auth,
                action="oauth.revoke_agent",
                bus_dir=self.bus_dir,
                env=eff_env,
            )
        else:
            federation_registry._check_env_clean_for_owner(eff_env, action="oauth.revoke_agent")
        clean_aid = federation_registry.validate_agent_id(agent_id)
        if not os.path.isfile(self.state_path):
            return 0
        now = time.time()
        revoked_fams = 0
        with self._state_lock():
            st = self._load_state_unlocked()
            for fam_id, fam in list((st.get("families") or {}).items()):
                if isinstance(fam, dict) and fam.get("agent_id") == clean_aid and fam.get("revoked_at") is None:
                    self._revoke_family_unlocked(st, fam_id, reason=reason, now=now)
                    revoked_fams += 1
            if revoked_fams:
                self._write_state_unlocked(st)
        return revoked_fams


def verify_oauth_access_token_for_registry(
    raw_token: Any,
    *,
    agent_id: Optional[str] = None,
    bus_dir: Optional[str] = None,
    allowed_scopes: Sequence[str] = (federation_registry.TOKEN_SCOPE_FULL,),
) -> Optional[Dict[str, Any]]:
    """Registry-compatible helper verifying `agy_oat_*` OAuth 2.1 access tokens."""
    mgr = OAuthManager(bus_dir=bus_dir)
    return mgr.verify_access_token(raw_token, agent_id=agent_id, allowed_scopes=allowed_scopes)


def create_pairing_code(
    agent_id: str,
    *,
    bus_dir: Optional[str] = None,
    ttl_sec: float = DEFAULT_PAIRING_TTL_SEC,
    scope: str = "mcp:tools mcp:events",
    owner_auth: Any = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Convenience owner API to mint a one-time pairing code bound to `agent_id`."""
    mgr = OAuthManager(bus_dir=bus_dir, env=env)
    return mgr.create_pairing_code(
        agent_id,
        ttl_sec=ttl_sec,
        scope=scope,
        owner_auth=owner_auth,
        env=env,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Federation Hub OAuth 2.1 Pairing & Token Admin")
    parser.add_argument("--bus-dir", default=None, help="Override AGY_BOT_BUS_DIR")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_pair = sub.add_parser("create-pairing", help="Mint a one-time pairing code for an active agent")
    p_pair.add_argument("--agent", required=True, help="Target registered agent_id")
    p_pair.add_argument("--ttl", type=float, default=DEFAULT_PAIRING_TTL_SEC, help="TTL in seconds")
    p_pair.add_argument("--scope", default="mcp:tools mcp:events", help="OAuth scope")

    p_rev = sub.add_parser("revoke-agent", help="Revoke all OAuth token families for an agent")
    p_rev.add_argument("--agent", required=True, help="Target agent_id")

    args = parser.parse_args(argv)
    owner = federation_registry.make_owner_auth("owner_cli")
    mgr = OAuthManager(bus_dir=args.bus_dir)
    if args.cmd == "create-pairing":
        res = mgr.create_pairing_code(
            args.agent,
            ttl_sec=args.ttl,
            scope=args.scope,
            owner_auth=owner,
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0
    if args.cmd == "revoke-agent":
        cnt = mgr.revoke_agent_tokens(args.agent, owner_auth=owner)
        print(json.dumps({"ok": True, "agent_id": args.agent, "revoked_families": cnt}))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())

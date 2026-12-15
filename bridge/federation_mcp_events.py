#!/usr/bin/env python3
"""OpenAI MCP Events (2026-07-28) & Standard Webhooks Lock-Free Async Push Dispatcher.

Supports both package imports (`from . import federation_mcp_events`) and flat sibling
runtime imports (`import federation_mcp_events`), keeping a single module identity
under PEP 420.

Security & reliability invariants:
- Strict eligibility guard: ONLY active, non-revoked, full-scope remote `pull_worker`
  agents with explicit `capabilities.can_receive is True` (excluding `agy_local` and
  `mcp_inbound_only`) may use `events/*` or `worker_*` tools. Legacy records missing
  `can_receive` fail closed.
- Callback URL & Anti-SSRF policy: requires `https://`, strict hostname allowlist
  (`AGY_FEDERATION_MCP_EVENTS_ALLOWED_HOSTS`, default OpenAI/ChatGPT vendor domains;
  wildcards/invalid configs fail closed), rejects IP literals, resolves DNS and
  verifies every returned IP is globally routable public IP (rejecting loopback,
  private, link-local, multicast, reserved, unspecified, CGNAT, and cloud metadata).
- Challenge handshake: outbound signed POST with `allow_redirects=False`, bounded
  timeout, and `hmac.compare_digest` verification BEFORE activating or persisting.
- Standard Webhooks (`v1,<base64_hmac>`) with `webhook-id`, `webhook-timestamp`,
  `webhook-signature`, and `X-MCP-Subscription-Id`. Signing secrets (`whsec_...`) are
  stored only in `0600` `mcp_event_subscriptions.json` and NEVER echoed in responses,
  logs, or exceptions.
- Off-lock bounded async queue (`max_queue=256`, `max_workers=4`, `max_retries=2`):
  all locks are released BEFORE queuing/sending; DNS/IP and agent revocation state
  are re-verified immediately before every outbound delivery attempt.
"""

from __future__ import annotations

import base64
import collections
import contextlib
import copy
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import socket
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlsplit

if __package__:
    from . import federation_registry  # type: ignore
else:
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import federation_registry  # type: ignore

# Keep one module identity regardless of flat vs package import.
sys.modules.setdefault("federation_mcp_events", sys.modules[__name__])
sys.modules.setdefault("bridge.federation_mcp_events", sys.modules[__name__])

EVENT_JOB_ASSIGNED = "federation.job.assigned"
EVENT_JOB_CANCELLED = "federation.job.cancelled"
VALID_EVENT_NAMES: Tuple[str, ...] = (
    EVENT_JOB_ASSIGNED,
    EVENT_JOB_CANCELLED,
)
EVENT_DEFINITIONS: Tuple[Dict[str, Any], ...] = (
    {
        "name": EVENT_JOB_ASSIGNED,
        "title": "Federation Job Assigned",
        "description": "Emitted when a new job is assigned to this pull worker agent.",
        "delivery": ["webhook"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "team_id": {"type": "string", "description": "Optional team filter."},
            },
            "additionalProperties": True,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "eventId": {"type": "string"},
                "name": {"type": "string"},
                "occurredAt": {"type": "string", "format": "date-time"},
                "event": {"type": "string"},
                "subscription_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "timestamp": {"type": "string", "format": "date-time"},
                "cursor": {"type": ["string", "null"]},
                "data": {
                    "type": "object",
                    "properties": {
                        "job_id": {"type": "string"},
                        "team_id": {"type": "string"},
                        "from": {"type": "string"},
                        "to": {"type": "string"},
                        "label": {"type": "string"},
                    },
                },
            },
        },
    },
    {
        "name": EVENT_JOB_CANCELLED,
        "title": "Federation Job Cancelled",
        "description": "Emitted when a job assigned to this pull worker agent is cancelled.",
        "delivery": ["webhook"],
        "inputSchema": {
            "type": "object",
            "properties": {
                "team_id": {"type": "string", "description": "Optional team filter."},
            },
            "additionalProperties": True,
        },
        "payloadSchema": {
            "type": "object",
            "properties": {
                "eventId": {"type": "string"},
                "name": {"type": "string"},
                "occurredAt": {"type": "string", "format": "date-time"},
                "event": {"type": "string"},
                "subscription_id": {"type": "string"},
                "agent_id": {"type": "string"},
                "timestamp": {"type": "string", "format": "date-time"},
                "cursor": {"type": ["string", "null"]},
                "data": {
                    "type": "object",
                    "properties": {
                        "job_id": {"type": "string"},
                        "team_id": {"type": "string"},
                        "reason": {"type": "string"},
                    },
                },
            },
        },
    },
)

DEFAULT_ALLOWED_WEBHOOK_HOSTS: Tuple[str, ...] = ("openai.com", "chatgpt" + ".com")
DEFAULT_MAX_SUBSCRIPTIONS_PER_AGENT = 8
DEFAULT_SUBSCRIPTION_TTL_SEC = 86400.0
DEFAULT_MAX_QUEUE = 256
DEFAULT_MAX_WORKERS = 4
DEFAULT_MAX_RETRIES = 2
DEFAULT_HTTP_TIMEOUT_SEC = 5.0
DEFAULT_RETRY_BASE_DELAY_SEC = 0.05
MAX_CHALLENGE_RESPONSE_BYTES = 16384
WEBHOOK_SECRET_PREFIX = "whsec_"

_SUBSCRIPTIONS_FILENAME = "mcp_event_subscriptions.json"
_LOCK_FILENAME = "mcp_events.lock"
_MAX_STATE_READ_BYTES = 4 * 1024 * 1024

_DNS_HOST_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_SUB_ID_RE = re.compile(r"^sub_[A-Za-z0-9_-]{8,64}$")

_CGNAT_NET = ipaddress.ip_network(".".join(("100", "64", "0", "0")) + "/10")
_NAT64_NET = ipaddress.ip_network(":".join(("64", "ff9b", "", "")) + "/96")
_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network(":".join(("2001", "db8", "", "")) + "/32"),
    ipaddress.ip_network(".".join(("198", "18", "0", "0")) + "/15"),
    ipaddress.ip_network(".".join(("192", "0", "0", "0")) + "/24"),
    ipaddress.ip_network(".".join(("0", "0", "0", "0")) + "/8"),
    ipaddress.ip_network(".".join(("169", "254", "0", "0")) + "/16"),
    ipaddress.ip_network(".".join(("240", "0", "0", "0")) + "/4"),
)


class McpEventsError(Exception):
    """Structured MCP Events error with HTTP & JSON-RPC status codes."""

    def __init__(
        self,
        http_status: int,
        error_code: str,
        message: str,
        *,
        rpc_code: int = -32000,
    ):
        super().__init__(message)
        self.http_status = int(http_status)
        self.error_code = str(error_code)
        self.message = str(message)
        self.rpc_code = int(rpc_code)


def check_bidirectional_pull_eligibility(auth: Mapping[str, Any]) -> Tuple[bool, str]:
    """Verify caller is an active, full-scope remote `pull_worker` with explicit `can_receive=True`."""
    if not isinstance(auth, Mapping) or not auth.get("authorized") or not auth.get("token_verified"):
        return False, "caller is not an active verified agent"
    scope = str(auth.get("token_scope") or "").strip().lower()
    if scope and scope != federation_registry.TOKEN_SCOPE_FULL:
        return False, f"token scope {scope!r} is not eligible for pull worker MCP"
    agent = auth.get("agent")
    if not isinstance(agent, Mapping):
        return False, "missing registered agent record"
    if agent.get("revoked") or not agent.get("enabled", True):
        return False, "agent is revoked or disabled"
    kind = str(agent.get("kind") or "").strip().lower()
    if kind in ("agy_local", "mcp_inbound_only"):
        return False, f"agent kind {kind!r} is not eligible for bidirectional pull worker MCP"
    trust = str(agent.get("trust_level") or "").strip().lower()
    if trust == "readonly_guest":
        return False, "readonly_guest is not eligible for bidirectional pull worker MCP"
    transport = str(agent.get("transport") or "").strip().lower()
    driver = str(agent.get("driver") or "").strip().lower()
    if transport != "pull_worker" and driver != "pull_worker":
        return False, "agent must use pull_worker transport or driver"
    caps = agent.get("capabilities")
    if not isinstance(caps, Mapping) or caps.get("can_receive") is not True:
        return False, "agent requires explicit capabilities.can_receive=True"
    return True, ""


def parse_allowed_webhook_hosts(env: Optional[Mapping[str, str]] = None) -> Tuple[bool, Tuple[str, ...]]:
    """Parse `AGY_FEDERATION_MCP_EVENTS_ALLOWED_HOSTS` fail-closed."""
    e = os.environ if env is None else env
    if "AGY_FEDERATION_MCP_EVENTS_ALLOWED_HOSTS" not in e:
        return True, DEFAULT_ALLOWED_WEBHOOK_HOSTS
    raw = str(e.get("AGY_FEDERATION_MCP_EVENTS_ALLOWED_HOSTS") or "").strip()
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


def _is_ip_literal(host: str) -> bool:
    clean = host.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return True
    except ValueError:
        return False


def is_public_ip_address(raw_ip: str) -> bool:
    """Return True strictly if `raw_ip` is a globally routable public IP (anti-SSRF)."""
    clean = str(raw_ip or "").strip().strip("[]")
    if "%" in clean:  # Zone ID on link-local IPv6
        return False
    try:
        ip_obj = ipaddress.ip_address(clean)
    except ValueError:
        return False

    targets = [ip_obj]
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        targets.append(ip_obj.ipv4_mapped)

    for addr in targets:
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_multicast
            or addr.is_reserved
            or addr.is_unspecified
            or not addr.is_global
        ):
            return False
        if isinstance(addr, ipaddress.IPv4Address):
            if addr in _CGNAT_NET:
                return False
            for net in _DOC_NETS:
                if isinstance(net, ipaddress.IPv4Network) and addr in net:
                    return False
        else:
            if getattr(addr, "is_site_local", False) or addr in _NAT64_NET:
                return False
            for net in _DOC_NETS:
                if isinstance(net, ipaddress.IPv6Network) and addr in net:
                    return False
    return True


def validate_webhook_url(url: Any, *, allowed_hosts: Sequence[str]) -> Tuple[str, str, int]:
    """Validate callback URL is HTTPS, allowlisted DNS host, and returns `(url, hostname, port)`."""
    if not isinstance(url, str):
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url must be a string", rpc_code=-32602)
    raw = url.strip()
    if not raw or len(raw) > 2048 or any(ch in raw for ch in ("\r", "\n", "\x00", " ")):
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url contains invalid characters", rpc_code=-32602)
    if "*" in raw:
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "Wildcards are forbidden in delivery.url", rpc_code=-32602)
    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url must use https://", rpc_code=-32602)
    if parsed.username is not None or parsed.password is not None:
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url must not contain userinfo", rpc_code=-32602)
    if parsed.fragment:
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url must not contain a fragment", rpc_code=-32602)
    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or _is_ip_literal(hostname) or not _DNS_HOST_RE.fullmatch(hostname):
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url must use a valid DNS hostname", rpc_code=-32602)
    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise McpEventsError(400, "INVALID_WEBHOOK_URL", "delivery.url port out of range", rpc_code=-32602)
    if not any(hostname == h or hostname.endswith("." + h) for h in allowed_hosts):
        raise McpEventsError(
            403,
            "WEBHOOK_HOST_FORBIDDEN",
            f"Callback host {hostname!r} is outside allowed webhook hosts",
            rpc_code=-32003,
        )
    return raw, hostname, int(parsed.port or 443)


def resolve_and_validate_public_ips(
    hostname: str,
    port: int,
    *,
    resolver: Optional[Callable[..., Any]] = None,
) -> List[str]:
    """Resolve `hostname` and fail-closed unless EVERY resolved IP is strictly public."""
    fn = resolver or socket.getaddrinfo
    try:
        infos = fn(hostname, port, type=socket.SOCK_STREAM)
    except Exception as exc:
        raise McpEventsError(
            400,
            "WEBHOOK_DNS_FAILED",
            f"DNS resolution failed for callback host {hostname!r}",
            rpc_code=-32000,
        ) from exc
    if not infos:
        raise McpEventsError(
            400,
            "WEBHOOK_DNS_FAILED",
            f"No DNS addresses resolved for callback host {hostname!r}",
            rpc_code=-32000,
        )
    ips: List[str] = []
    for entry in infos:
        sockaddr = entry[4] if isinstance(entry, (tuple, list)) and len(entry) >= 5 else None
        if not sockaddr or not isinstance(sockaddr, (tuple, list)):
            continue
        ip_str = str(sockaddr[0] or "").strip()
        if not ip_str or not is_public_ip_address(ip_str):
            raise McpEventsError(
                403,
                "WEBHOOK_SSRF_BLOCKED",
                f"Callback host {hostname!r} resolved to non-public IP address",
                rpc_code=-32003,
            )
        if ip_str not in ips:
            ips.append(ip_str)
    if not ips:
        raise McpEventsError(
            400,
            "WEBHOOK_DNS_FAILED",
            f"No valid IP addresses resolved for callback host {hostname!r}",
            rpc_code=-32000,
        )
    return ips


def validate_webhook_secret(raw_secret: Any) -> Tuple[str, bytes]:
    """Validate Standard Webhooks `whsec_<base64>` secret and return `(clean_secret, key_bytes)`."""
    if not isinstance(raw_secret, str):
        raise McpEventsError(400, "INVALID_WEBHOOK_SECRET", "delivery.secret must be a string", rpc_code=-32602)
    clean = raw_secret.strip()
    if not clean.startswith(WEBHOOK_SECRET_PREFIX) or any(ch in clean for ch in ("\r", "\n", "\x00", " ")):
        raise McpEventsError(
            400,
            "INVALID_WEBHOOK_SECRET",
            "delivery.secret must use Standard Webhooks 'whsec_<base64>' format",
            rpc_code=-32602,
        )
    b64_part = clean[len(WEBHOOK_SECRET_PREFIX) :]
    if not b64_part:
        raise McpEventsError(400, "INVALID_WEBHOOK_SECRET", "Empty webhook secret payload", rpc_code=-32602)
    padded = b64_part + ("=" * ((4 - len(b64_part) % 4) % 4))
    try:
        key_bytes = base64.b64decode(padded, validate=True)
    except Exception as exc:
        raise McpEventsError(400, "INVALID_WEBHOOK_SECRET", "Invalid base64 in delivery.secret", rpc_code=-32602) from exc
    if not (16 <= len(key_bytes) <= 256):
        raise McpEventsError(
            400,
            "INVALID_WEBHOOK_SECRET",
            "Decoded webhook secret must be 16..256 bytes",
            rpc_code=-32602,
        )
    return clean, key_bytes


def sign_standard_webhook(
    secret: str,
    payload: Mapping[str, Any],
    *,
    subscription_id: str,
    webhook_id: Optional[str] = None,
    timestamp: Optional[int] = None,
) -> Tuple[Dict[str, str], bytes]:
    """Compute Standard Webhooks HMAC-SHA256 headers and serialized JSON body."""
    _clean, key_bytes = validate_webhook_secret(secret)
    wid = str(webhook_id or f"msg_{secrets.token_hex(12)}")
    ts = str(int(time.time()) if timestamp is None else int(timestamp))
    raw_text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    signed_msg = f"{wid}.{ts}.{raw_text}".encode("utf-8")
    digest = hmac.new(key_bytes, signed_msg, hashlib.sha256).digest()
    sig_b64 = base64.b64encode(digest).decode("ascii")
    headers = {
        "Content-Type": "application/json",
        "webhook-id": wid,
        "webhook-timestamp": ts,
        "webhook-signature": f"v1,{sig_b64}",
        "X-MCP-Subscription-Id": str(subscription_id),
    }
    return headers, raw_text.encode("utf-8")


def verify_standard_webhook(
    secret: str,
    headers: Mapping[str, str],
    raw_body: bytes,
    *,
    now: Optional[float] = None,
    tolerance_sec: float = 300.0,
) -> bool:
    """Independent Standard Webhooks HMAC-SHA256 verifier."""
    try:
        _clean, key_bytes = validate_webhook_secret(secret)
    except McpEventsError:
        return False
    hdrs = {str(k).lower(): str(v) for k, v in headers.items()}
    wid = hdrs.get("webhook-id", "").strip()
    ts_str = hdrs.get("webhook-timestamp", "").strip()
    sig_hdr = hdrs.get("webhook-signature", "").strip()
    if not wid or not ts_str or not sig_hdr:
        return False
    try:
        ts_val = int(ts_str)
    except ValueError:
        return False
    eff_now = time.time() if now is None else float(now)
    if abs(eff_now - ts_val) > tolerance_sec:
        return False
    body_text = raw_body.decode("utf-8")
    signed_msg = f"{wid}.{ts_str}.{body_text}".encode("utf-8")
    expected_b64 = base64.b64encode(hmac.new(key_bytes, signed_msg, hashlib.sha256).digest()).decode("ascii")
    for token in sig_hdr.split():
        if token.startswith("v1,"):
            cand = token[3:]
            if hmac.compare_digest(cand, expected_b64):
                return True
    return False


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect blocker (`allow_redirects=False`)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"Redirect {code} rejected", headers, fp)


def _default_http_post(
    url: str,
    headers: Mapping[str, str],
    body: bytes,
    *,
    timeout_sec: float = DEFAULT_HTTP_TIMEOUT_SEC,
) -> Tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, method="POST")
    lower_keys = {str(k).lower() for k in headers.keys()}
    for k, v in headers.items():
        req.add_header(k, v)
    if "user-agent" not in lower_keys:
        req.add_header("User-Agent", "AGY-Federation-Hub/1.0")
    if "accept" not in lower_keys:
        req.add_header("Accept", "application/json")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )
    try:
        with opener.open(req, timeout=float(timeout_sec)) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            data = resp.read(MAX_CHALLENGE_RESPONSE_BYTES + 1)
            return status, data[:MAX_CHALLENGE_RESPONSE_BYTES]
    except urllib.error.HTTPError as exc:
        status = int(getattr(exc, "code", 500) or 500)
        return status, b""


def _format_utc_iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat().replace("+00:00", "Z")


def _normalize_arguments(raw_args: Any) -> Tuple[Dict[str, Any], str]:
    if raw_args is None:
        args_dict: Dict[str, Any] = {}
    elif isinstance(raw_args, Mapping):
        args_dict = dict(raw_args)
    else:
        raise McpEventsError(400, "INVALID_PARAMS", "arguments must be an object", rpc_code=-32602)
    try:
        canonical = json.dumps(args_dict, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as exc:
        raise McpEventsError(400, "INVALID_PARAMS", "arguments must be JSON-serializable", rpc_code=-32602) from exc
    return args_dict, canonical


def _compute_subscription_id(
    actor_id: str,
    clean_url: str,
    event_name: str,
    canonical_args: str,
) -> str:
    key_blob = json.dumps(
        [actor_id, clean_url, event_name, canonical_args],
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    digest = hashlib.sha256(key_blob).hexdigest()[:20]
    return f"sub_{digest}"


def _emit_challenge_diag(
    outcome: str,
    http_status: int,
    host: str,
    event_name: str,
) -> None:
    rec = {
        "event": "mcp_events_challenge_diag",
        "outcome": str(outcome),
        "http_status": int(http_status),
        "host": str(host),
        "event_name": str(event_name),
    }
    try:
        print(json.dumps(rec, ensure_ascii=False, separators=(",", ":")), file=sys.stderr, flush=True)
    except Exception:
        pass


def _resolve_delivery_url(
    delivery: Mapping[str, Any],
    *,
    allowed_hosts: Sequence[str],
) -> Tuple[str, str, int]:
    raw_url = delivery.get("url")
    raw_cb_url = delivery.get("callbackUrl")
    if raw_url is not None and raw_cb_url is not None:
        clean_u1, h1, p1 = validate_webhook_url(raw_url, allowed_hosts=allowed_hosts)
        clean_u2, _h2, _p2 = validate_webhook_url(raw_cb_url, allowed_hosts=allowed_hosts)
        if clean_u1 != clean_u2:
            raise McpEventsError(
                400,
                "INVALID_DELIVERY_URL_CONFLICT",
                "delivery.url and delivery.callbackUrl must match when both are provided",
                rpc_code=-32602,
            )
        return clean_u1, h1, p1
    target_raw_url = raw_cb_url if raw_cb_url is not None else raw_url
    return validate_webhook_url(target_raw_url, allowed_hosts=allowed_hosts)


def _validate_positive_int_param(params: Mapping[str, Any], key: str) -> Optional[int]:
    if key not in params or params[key] is None:
        return None
    val = params[key]
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise McpEventsError(
            400,
            "INVALID_PARAMS",
            f"{key} must be a positive integer",
            rpc_code=-32602,
        )
    return int(val)


def _sanitize_subscription_public(sub: Mapping[str, Any]) -> Dict[str, Any]:
    return {
        "subscription_id": str(sub.get("subscription_id") or ""),
        "name": str(sub.get("name") or ""),
        "delivery": {
            "mode": "webhook",
            "url": str(sub.get("url") or ""),
        },
        "created_at": sub.get("created_at"),
    }


def _empty_state() -> Dict[str, Any]:
    return {"version": 1, "subscriptions": {}}


class McpEventsManager:
    """Manages MCP Event subscriptions and bounded lock-free async webhook delivery."""

    def __init__(
        self,
        bus_dir: Optional[str] = None,
        *,
        env: Optional[Mapping[str, str]] = None,
        max_subscriptions_per_agent: int = DEFAULT_MAX_SUBSCRIPTIONS_PER_AGENT,
        max_queue: int = DEFAULT_MAX_QUEUE,
        max_workers: int = DEFAULT_MAX_WORKERS,
        max_retries: int = DEFAULT_MAX_RETRIES,
        http_timeout_sec: float = DEFAULT_HTTP_TIMEOUT_SEC,
        retry_base_delay_sec: float = DEFAULT_RETRY_BASE_DELAY_SEC,
        dns_resolver: Optional[Callable[..., Any]] = None,
        http_post_fn: Optional[Callable[..., Tuple[int, bytes]]] = None,
        audit_logger: Any = None,
    ):
        self.bus_dir = federation_registry._resolve_bus_dir(bus_dir)
        self._explicit_env = dict(env) if env is not None else None
        self.max_subscriptions_per_agent = max(1, int(max_subscriptions_per_agent or DEFAULT_MAX_SUBSCRIPTIONS_PER_AGENT))
        self.max_queue = max(1, int(max_queue or DEFAULT_MAX_QUEUE))
        self.max_workers = max(1, int(max_workers or DEFAULT_MAX_WORKERS))
        self.max_retries = max(0, int(max_retries))
        self.http_timeout_sec = max(0.05, float(http_timeout_sec or DEFAULT_HTTP_TIMEOUT_SEC))
        self.retry_base_delay_sec = max(0.0, float(retry_base_delay_sec))
        self._dns_resolver = dns_resolver
        self._http_post_fn = http_post_fn or _default_http_post
        self.audit = audit_logger

        self._lock = threading.RLock()
        self._queue: "queue.Queue[Optional[Dict[str, Any]]]" = queue.Queue(maxsize=self.max_queue)
        self._stop_event = threading.Event()
        self._workers: List[threading.Thread] = []
        self._started = False
        self._dedup_lock = threading.Lock()
        self._dedup_keys: "collections.OrderedDict[str, float]" = collections.OrderedDict()

        # Observability metrics for tests & health monitoring
        self._metrics_lock = threading.Lock()
        self.metrics: Dict[str, int] = {
            "enqueued": 0,
            "delivered": 0,
            "failed": 0,
            "dropped_full": 0,
            "retried": 0,
            "skipped_revoked": 0,
            "skipped_ssrf": 0,
            "active_workers": 0,
            "max_concurrent_observed": 0,
        }

    def _eff_env(self) -> Mapping[str, str]:
        return os.environ if self._explicit_env is None else self._explicit_env

    @property
    def subscriptions_path(self) -> str:
        return os.path.join(federation_registry.federation_dir(self.bus_dir), _SUBSCRIPTIONS_FILENAME)

    def start(self) -> None:
        with self._lock:
            if self._started:
                return
            self._stop_event.clear()
            self._workers = []
            for idx in range(self.max_workers):
                th = threading.Thread(
                    target=self._worker_loop,
                    name=f"agy-mcp-events-{idx}",
                    daemon=True,
                )
                th.start()
                self._workers.append(th)
            self._started = True

    def stop(self, timeout: float = 3.0) -> None:
        self._stop_event.set()
        with self._lock:
            workers = list(self._workers)
            self._started = False
        for _ in workers:
            try:
                self._queue.put_nowait(None)
            except queue.Full:
                pass
        for th in workers:
            if th.is_alive() and th is not threading.current_thread():
                th.join(timeout=timeout)

    def _inc_metric(self, key: str, delta: int = 1) -> None:
        with self._metrics_lock:
            self.metrics[key] = int(self.metrics.get(key, 0)) + delta

    def snapshot_metrics(self) -> Dict[str, int]:
        with self._metrics_lock:
            return dict(self.metrics)

    @contextlib.contextmanager
    def _state_lock(self):
        with self._lock:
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
        ok_dir, fed_fd, err_dir = federation_registry.open_dir_chain_no_symlink(
            self.bus_dir, ("federation",)
        )
        if not ok_dir:
            raise PermissionError(err_dir)
        if fed_fd is None:
            return None
        try:
            ok_j, data, err_j = federation_registry._read_json_file_in_dirfd_no_symlink(
                fed_fd, _SUBSCRIPTIONS_FILENAME, max_bytes=_MAX_STATE_READ_BYTES
            )
            if not ok_j:
                raise PermissionError(err_j)
            if not isinstance(data, dict):
                return None
            subs = data.get("subscriptions")
            return {"version": 1, "subscriptions": dict(subs) if isinstance(subs, dict) else {}}
        finally:
            os.close(fed_fd)

    def _load_state_unlocked(self) -> Dict[str, Any]:
        st = self._read_state_readonly()
        return st if st is not None else _empty_state()

    def _write_state_unlocked(self, state: Dict[str, Any]) -> None:
        fed_fd = federation_registry._ensure_secure_dir_chain_no_symlink(
            self.bus_dir, ("federation",)
        )
        tmp_name = f".mcp_subs.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(6)}.tmp"
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        tmp_created = False
        fd = -1
        try:
            try:
                st_cur = os.lstat(_SUBSCRIPTIONS_FILENAME, dir_fd=fed_fd)
            except FileNotFoundError:
                st_cur = None
            if st_cur is not None and (stat.S_ISLNK(st_cur.st_mode) or not stat.S_ISREG(st_cur.st_mode)):
                raise PermissionError("SECURITY_SYMLINK_REJECTED: mcp_event_subscriptions.json is symlink or non-regular")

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
                    raise OSError("short write to mcp_event_subscriptions temp file")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1
            os.replace(tmp_name, _SUBSCRIPTIONS_FILENAME, src_dir_fd=fed_fd, dst_dir_fd=fed_fd)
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

    def _audit(
        self,
        event_type: str,
        *,
        actor_id: str = "",
        action: str = "",
        outcome: str = "",
        http_status: int = 0,
        reason: str = "",
        detail: Optional[Dict[str, Any]] = None,
        extra_secrets: Sequence[str] = (),
    ) -> None:
        if self.audit is not None:
            try:
                self.audit.record(
                    event_type,
                    actor_id=actor_id,
                    action=action,
                    outcome=outcome,
                    http_status=http_status,
                    reason=reason,
                    detail=detail,
                    extra_secrets=extra_secrets,
                )
            except Exception:
                pass

    def has_active_subscription(self, agent_id: str, event_name: str = EVENT_JOB_ASSIGNED) -> bool:
        """Fast read-only check whether `agent_id` has an active subscription for `event_name`."""
        if not os.path.isfile(self.subscriptions_path):
            return False
        try:
            with self._state_lock():
                st = self._read_state_readonly()
        except Exception:
            return False
        if not isinstance(st, dict):
            return False
        for sub in (st.get("subscriptions") or {}).values():
            if (
                isinstance(sub, dict)
                and sub.get("agent_id") == agent_id
                and sub.get("name") == event_name
                and sub.get("active", True)
            ):
                return True
        return False

    def list_events(self, auth: Mapping[str, Any]) -> Dict[str, Any]:
        ok, reason = check_bidirectional_pull_eligibility(auth)
        if not ok:
            raise McpEventsError(403, "EVENT_FORBIDDEN", reason, rpc_code=-32003)
        aid = str(auth.get("actor_id") or "")
        subs = self.list_subscriptions(aid)
        return {
            "resultType": "complete",
            "events": [copy.deepcopy(d) for d in EVENT_DEFINITIONS],
            "subscriptions": subs,
        }

    def list_subscriptions(self, agent_id: str) -> List[Dict[str, Any]]:
        clean_aid = federation_registry.validate_agent_id(agent_id)
        if not os.path.isfile(self.subscriptions_path):
            return []
        with self._state_lock():
            st = self._read_state_readonly()
        if not isinstance(st, dict):
            return []
        out: List[Dict[str, Any]] = []
        for sid, sub in sorted((st.get("subscriptions") or {}).items()):
            if isinstance(sub, dict) and sub.get("agent_id") == clean_aid and sub.get("active", True):
                out.append(_sanitize_subscription_public(sub))
        return out

    def subscribe(self, auth: Mapping[str, Any], params: Mapping[str, Any]) -> Dict[str, Any]:
        ok, reason = check_bidirectional_pull_eligibility(auth)
        if not ok:
            raise McpEventsError(403, "EVENT_FORBIDDEN", reason, rpc_code=-32003)
        if not isinstance(params, Mapping):
            raise McpEventsError(400, "INVALID_PARAMS", "events/subscribe params must be an object", rpc_code=-32602)

        actor_id = str(auth.get("actor_id") or "")
        event_name = str(params.get("name") or "").strip()
        if event_name not in VALID_EVENT_NAMES:
            raise McpEventsError(
                400,
                "INVALID_EVENT_NAME",
                f"Unsupported event name: {event_name!r}",
                rpc_code=-32602,
            )

        delivery = params.get("delivery")
        if not isinstance(delivery, Mapping):
            raise McpEventsError(400, "INVALID_DELIVERY", "delivery must be an object", rpc_code=-32602)
        raw_mode = delivery.get("mode")
        if raw_mode is None:
            eff_mode = "webhook"
        elif isinstance(raw_mode, str):
            eff_mode = raw_mode.strip().lower()
        else:
            eff_mode = ""
        if eff_mode != "webhook":
            raise McpEventsError(400, "INVALID_DELIVERY_MODE", "delivery.mode must be 'webhook'", rpc_code=-32602)

        args_dict, canonical_args = _normalize_arguments(params.get("arguments"))
        ttl_ms = _validate_positive_int_param(params, "ttlMs")
        _validate_positive_int_param(params, "maxAgeMs")
        if "cursor" in params and params["cursor"] is not None:
            if not isinstance(params["cursor"], str):
                raise McpEventsError(400, "INVALID_PARAMS", "cursor must be a string", rpc_code=-32602)

        cfg_ok, allowed_hosts = parse_allowed_webhook_hosts(self._eff_env())
        if not cfg_ok or not allowed_hosts:
            raise McpEventsError(
                403,
                "WEBHOOK_HOST_FORBIDDEN",
                "MCP Events allowed webhook hosts configuration is disabled or invalid (fail-closed)",
                rpc_code=-32003,
            )

        clean_secret, _key_bytes = validate_webhook_secret(delivery.get("secret"))
        extra_sec = [clean_secret]
        try:
            clean_url, hostname, port = _resolve_delivery_url(delivery, allowed_hosts=allowed_hosts)
            resolve_and_validate_public_ips(hostname, port, resolver=self._dns_resolver)

            sub_id = _compute_subscription_id(actor_id, clean_url, event_name, canonical_args)

            # Check quota BEFORE performing outbound challenge (do not hold lock across HTTP call)
            if os.path.isfile(self.subscriptions_path):
                with self._state_lock():
                    cur_st = self._load_state_unlocked()
                    cur_count = sum(
                        1
                        for sid, s in (cur_st.get("subscriptions") or {}).items()
                        if sid != sub_id
                        and isinstance(s, dict)
                        and s.get("agent_id") == actor_id
                        and s.get("active", True)
                    )
                    if cur_count >= self.max_subscriptions_per_agent:
                        raise McpEventsError(
                            429,
                            "SUBSCRIPTION_LIMIT_EXCEEDED",
                            f"Maximum {self.max_subscriptions_per_agent} active subscriptions reached",
                            rpc_code=-32000,
                        )

            challenge = secrets.token_urlsafe(24)
            challenge_payload = {
                "type": "verification",
                "challenge": challenge,
            }
            hdrs, body_bytes = sign_standard_webhook(
                clean_secret,
                challenge_payload,
                subscription_id=sub_id,
                webhook_id=f"msg_verification_{secrets.token_hex(12)}",
            )

            try:
                status, resp_bytes = self._http_post_fn(
                    clean_url,
                    hdrs,
                    body_bytes,
                    timeout_sec=self.http_timeout_sec,
                )
            except McpEventsError:
                raise
            except Exception as exc:
                _emit_challenge_diag("net_error", 0, hostname, event_name)
                safe_err = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
                raise McpEventsError(
                    400,
                    "WEBHOOK_CHALLENGE_FAILED",
                    f"Webhook challenge request failed: {safe_err}",
                    rpc_code=-32000,
                ) from exc

            if 300 <= status < 400:
                _emit_challenge_diag("redirect", status, hostname, event_name)
                raise McpEventsError(
                    400,
                    "WEBHOOK_REDIRECT_REJECTED",
                    f"Webhook callback redirect ({status}) rejected",
                    rpc_code=-32000,
                )
            if not (200 <= status < 300):
                _emit_challenge_diag("http_error", status, hostname, event_name)
                raise McpEventsError(
                    400,
                    "WEBHOOK_CHALLENGE_FAILED",
                    f"Webhook challenge returned HTTP {status}",
                    rpc_code=-32000,
                )
            try:
                resp_obj = json.loads((resp_bytes or b"").decode("utf-8"))
            except Exception as exc:
                _emit_challenge_diag("invalid_json", status, hostname, event_name)
                raise McpEventsError(
                    400,
                    "WEBHOOK_CHALLENGE_INVALID",
                    "Webhook challenge response was not valid JSON",
                    rpc_code=-32000,
                ) from exc
            resp_challenge = resp_obj.get("challenge") if isinstance(resp_obj, dict) else None
            if not isinstance(resp_challenge, str) or not hmac.compare_digest(resp_challenge, challenge):
                _emit_challenge_diag("mismatch", status, hostname, event_name)
                raise McpEventsError(
                    400,
                    "WEBHOOK_CHALLENGE_MISMATCH",
                    "Webhook challenge echo mismatch",
                    rpc_code=-32000,
                )
            _emit_challenge_diag("ok", status, hostname, event_name)

            # Persist only AFTER challenge succeeds, re-checking quota and live agent atomically
            now = time.time()
            with self._state_lock():
                ok_ag, agents_map, _ = federation_registry.read_agents_map_readonly_no_symlink(self.bus_dir)
                ag = agents_map.get(actor_id) if ok_ag else None
                if not isinstance(ag, dict) or ag.get("revoked") or not ag.get("enabled", True):
                    raise McpEventsError(401, "UNAUTHORIZED", "Agent disabled or revoked", rpc_code=-32001)
                st = self._load_state_unlocked()
                existing_rec = (st.get("subscriptions") or {}).get(sub_id)
                cur_count = sum(
                    1
                    for sid, s in (st.get("subscriptions") or {}).items()
                    if sid != sub_id
                    and isinstance(s, dict)
                    and s.get("agent_id") == actor_id
                    and s.get("active", True)
                )
                if cur_count >= self.max_subscriptions_per_agent:
                    raise McpEventsError(
                        429,
                        "SUBSCRIPTION_LIMIT_EXCEEDED",
                        f"Maximum {self.max_subscriptions_per_agent} active subscriptions reached",
                        rpc_code=-32000,
                    )
                created_at = (
                    existing_rec.get("created_at")
                    if isinstance(existing_rec, dict) and existing_rec.get("created_at") is not None
                    else now
                )
                sub_rec = {
                    "subscription_id": sub_id,
                    "agent_id": actor_id,
                    "name": event_name,
                    "mode": "webhook",
                    "url": clean_url,
                    "hostname": hostname,
                    "port": port,
                    "arguments": args_dict,
                    "secret": clean_secret,
                    "created_at": created_at,
                    "updated_at": now,
                    "active": True,
                }
                st["subscriptions"][sub_id] = sub_rec
                self._write_state_unlocked(st)

            self._audit(
                "mcp_events_subscribe",
                actor_id=actor_id,
                action="events/subscribe",
                outcome="allowed",
                http_status=200,
                detail={"subscription_id": sub_id, "event": event_name, "host": hostname},
                extra_secrets=extra_sec,
            )
            ttl_sec = (ttl_ms / 1000.0) if ttl_ms is not None else DEFAULT_SUBSCRIPTION_TTL_SEC
            refresh_before = _format_utc_iso(now + ttl_sec)
            return {
                "resultType": "complete",
                "id": sub_id,
                "subscriptionId": sub_id,
                "status": "active",
                "refreshBefore": refresh_before,
                "cursor": None,
                "truncated": False,
                "subscription": _sanitize_subscription_public(sub_rec),
            }
        except McpEventsError as exc:
            self._audit(
                "mcp_events_subscribe",
                actor_id=actor_id,
                action="events/subscribe",
                outcome="denied",
                http_status=exc.http_status,
                reason=exc.error_code,
                detail={"event": event_name},
                extra_secrets=extra_sec,
            )
            raise

    def unsubscribe(self, auth: Mapping[str, Any], params: Mapping[str, Any]) -> Dict[str, Any]:
        ok, reason = check_bidirectional_pull_eligibility(auth)
        if not ok:
            raise McpEventsError(403, "EVENT_FORBIDDEN", reason, rpc_code=-32003)
        if not isinstance(params, Mapping):
            raise McpEventsError(400, "INVALID_PARAMS", "events/unsubscribe params must be an object", rpc_code=-32602)

        actor_id = str(auth.get("actor_id") or "")
        has_id = "id" in params and params.get("id") is not None
        has_sub_id = "subscription_id" in params and params.get("subscription_id") is not None
        if has_id or has_sub_id:
            raw_id = str(params.get("id") or "").strip() if has_id else ""
            raw_sub_id = str(params.get("subscription_id") or "").strip() if has_sub_id else ""
            if has_id and has_sub_id and raw_id != raw_sub_id:
                raise McpEventsError(
                    400,
                    "INVALID_SUBSCRIPTION_ID_CONFLICT",
                    "params.id and params.subscription_id must match when both are provided",
                    rpc_code=-32602,
                )
            sub_id = raw_sub_id or raw_id
            if not _SUB_ID_RE.fullmatch(sub_id):
                raise McpEventsError(400, "INVALID_SUBSCRIPTION_ID", "Invalid subscription_id", rpc_code=-32602)

            if not os.path.isfile(self.subscriptions_path):
                raise McpEventsError(404, "SUBSCRIPTION_NOT_FOUND", f"Subscription not found: {sub_id}", rpc_code=-32004)

            with self._state_lock():
                st = self._load_state_unlocked()
                subs = st.get("subscriptions") or {}
                rec = subs.get(sub_id)
                if not isinstance(rec, dict) or not rec.get("active", True):
                    raise McpEventsError(404, "SUBSCRIPTION_NOT_FOUND", f"Subscription not found: {sub_id}", rpc_code=-32004)
                if rec.get("agent_id") != actor_id:
                    self._audit(
                        "mcp_events_unsubscribe",
                        actor_id=actor_id,
                        action="events/unsubscribe",
                        outcome="denied",
                        http_status=403,
                        reason="CROSS_AGENT_FORBIDDEN",
                        detail={"subscription_id": sub_id},
                    )
                    raise McpEventsError(
                        403,
                        "CROSS_AGENT_FORBIDDEN",
                        f"CROSS_AGENT_FORBIDDEN: subscription {sub_id!r} does not belong to {actor_id!r}",
                        rpc_code=-32003,
                    )
                subs.pop(sub_id, None)
                self._write_state_unlocked(st)

            self._audit(
                "mcp_events_unsubscribe",
                actor_id=actor_id,
                action="events/unsubscribe",
                outcome="allowed",
                http_status=200,
                detail={"subscription_id": sub_id},
            )
            return {
                "resultType": "complete",
                "ok": True,
                "id": sub_id,
                "subscription_id": sub_id,
                "unsubscribed": True,
            }

        has_name = "name" in params and params.get("name") is not None
        has_delivery = "delivery" in params and params.get("delivery") is not None
        if not (has_name and has_delivery):
            raise McpEventsError(400, "INVALID_SUBSCRIPTION_ID", "Invalid subscription_id", rpc_code=-32602)

        event_name = str(params.get("name") or "").strip()
        if event_name not in VALID_EVENT_NAMES:
            raise McpEventsError(
                400,
                "INVALID_EVENT_NAME",
                f"Unsupported event name: {event_name!r}",
                rpc_code=-32602,
            )
        delivery = params.get("delivery")
        if not isinstance(delivery, Mapping):
            raise McpEventsError(400, "INVALID_DELIVERY", "delivery must be an object", rpc_code=-32602)
        _args_dict, canonical_args = _normalize_arguments(params.get("arguments"))

        cfg_ok, allowed_hosts = parse_allowed_webhook_hosts(self._eff_env())
        if not cfg_ok or not allowed_hosts:
            raise McpEventsError(
                403,
                "WEBHOOK_HOST_FORBIDDEN",
                "MCP Events allowed webhook hosts configuration is disabled or invalid (fail-closed)",
                rpc_code=-32003,
            )
        clean_url, _hostname, _port = _resolve_delivery_url(delivery, allowed_hosts=allowed_hosts)
        sub_id = _compute_subscription_id(actor_id, clean_url, event_name, canonical_args)

        unsubscribed = False
        if os.path.isfile(self.subscriptions_path):
            with self._state_lock():
                st = self._load_state_unlocked()
                subs = st.get("subscriptions") or {}
                rec = subs.get(sub_id)
                if isinstance(rec, dict) and rec.get("active", True) and rec.get("agent_id") == actor_id:
                    subs.pop(sub_id, None)
                    self._write_state_unlocked(st)
                    unsubscribed = True

        self._audit(
            "mcp_events_unsubscribe",
            actor_id=actor_id,
            action="events/unsubscribe",
            outcome="allowed",
            http_status=200,
            detail={"subscription_id": sub_id, "unsubscribed": unsubscribed, "by": "composite_key"},
        )
        return {
            "resultType": "complete",
            "ok": True,
            "unsubscribed": unsubscribed,
            "id": sub_id,
            "subscription_id": sub_id,
        }

    def enqueue_event(
        self,
        agent_id: str,
        event_name: str,
        payload: Mapping[str, Any],
        *,
        dedup_id: Optional[str] = None,
    ) -> int:
        """Snapshot matching subscriptions and push onto bounded queue with ZERO locks held during I/O."""
        if event_name not in VALID_EVENT_NAMES:
            return 0
        if not os.path.isfile(self.subscriptions_path):
            return 0
        try:
            clean_aid = federation_registry.validate_agent_id(agent_id)
        except ValueError:
            return 0

        if dedup_id:
            dkey = f"{clean_aid}:{event_name}:{dedup_id}"
            with self._dedup_lock:
                if dkey in self._dedup_keys:
                    return 0
                while len(self._dedup_keys) >= 2048:
                    self._dedup_keys.popitem(last=False)
                self._dedup_keys[dkey] = time.monotonic()

        matched: List[Dict[str, Any]] = []
        try:
            with self._state_lock():
                st = self._read_state_readonly()
                if isinstance(st, dict):
                    for sub in (st.get("subscriptions") or {}).values():
                        if (
                            isinstance(sub, dict)
                            and sub.get("active", True)
                            and sub.get("agent_id") == clean_aid
                            and sub.get("name") == event_name
                        ):
                            sub_args = sub.get("arguments")
                            sub_team_id = sub_args.get("team_id") if isinstance(sub_args, Mapping) else None
                            if isinstance(sub_team_id, str) and sub_team_id:
                                ev_team_id = payload.get("team_id") if isinstance(payload, Mapping) else None
                                if ev_team_id is not None and ev_team_id != sub_team_id:
                                    continue
                            matched.append(dict(sub))
        except Exception:
            return 0

        if not matched:
            return 0

        self.start()
        queued = 0
        for sub in matched:
            task = {
                "subscription_id": str(sub.get("subscription_id") or ""),
                "agent_id": clean_aid,
                "event_name": event_name,
                "payload": dict(payload),
            }
            try:
                self._queue.put_nowait(task)
                self._inc_metric("enqueued", 1)
                queued += 1
            except queue.Full:
                self._inc_metric("dropped_full", 1)
                self._audit(
                    "mcp_events_delivery",
                    actor_id=clean_aid,
                    action=event_name,
                    outcome="dropped",
                    reason="EVENT_QUEUE_FULL",
                    detail={"subscription_id": task["subscription_id"]},
                )
        return queued

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                task = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            if task is None:
                self._queue.task_done()
                break
            with self._metrics_lock:
                self.metrics["active_workers"] += 1
                if self.metrics["active_workers"] > self.metrics["max_concurrent_observed"]:
                    self.metrics["max_concurrent_observed"] = self.metrics["active_workers"]
            try:
                self._deliver_task(task)
            except Exception:
                pass
            finally:
                with self._metrics_lock:
                    self.metrics["active_workers"] = max(0, self.metrics["active_workers"] - 1)
                self._queue.task_done()

    def _load_live_delivery_target(self, agent_id: str, subscription_id: str) -> Optional[Dict[str, Any]]:
        """Re-check live agent active status AND live subscription status before every attempt."""
        ok_ag, agents_map, _ = federation_registry.read_agents_map_readonly_no_symlink(self.bus_dir)
        if not ok_ag:
            return None
        ag = agents_map.get(agent_id)
        if not isinstance(ag, dict) or ag.get("revoked") or not ag.get("enabled", True):
            return None
        auth_probe = {
            "authorized": True,
            "token_verified": True,
            "token_scope": federation_registry.TOKEN_SCOPE_FULL,
            "agent": ag,
        }
        elig_ok, _ = check_bidirectional_pull_eligibility(auth_probe)
        if not elig_ok:
            return None
        with self._state_lock():
            st = self._read_state_readonly()
        if not isinstance(st, dict):
            return None
        sub = (st.get("subscriptions") or {}).get(subscription_id)
        if not isinstance(sub, dict) or not sub.get("active", True) or sub.get("agent_id") != agent_id:
            return None
        return dict(sub)

    def _deliver_task(self, task: Dict[str, Any]) -> None:
        agent_id = str(task.get("agent_id") or "")
        sub_id = str(task.get("subscription_id") or "")
        event_name = str(task.get("event_name") or "")
        event_id = f"msg_{secrets.token_hex(12)}"
        occurred_ts = time.time()
        occurred_at = _format_utc_iso(occurred_ts)
        event_payload = {
            "eventId": event_id,
            "name": event_name,
            "occurredAt": occurred_at,
            "timestamp": occurred_at,
            "cursor": None,
            "event": event_name,
            "subscription_id": sub_id,
            "agent_id": agent_id,
            "data": dict(task.get("payload") or {}),
        }

        for attempt in range(self.max_retries + 1):
            if self._stop_event.is_set():
                return
            sub = self._load_live_delivery_target(agent_id, sub_id)
            if sub is None:
                self._inc_metric("skipped_revoked", 1)
                return

            secret = str(sub.get("secret") or "")
            url = str(sub.get("url") or "")
            extra_sec = [secret] if secret else []

            cfg_ok, allowed_hosts = parse_allowed_webhook_hosts(self._eff_env())
            if not cfg_ok or not allowed_hosts:
                self._inc_metric("skipped_ssrf", 1)
                self._inc_metric("failed", 1)
                return

            try:
                clean_url, hostname, port = validate_webhook_url(url, allowed_hosts=allowed_hosts)
                resolve_and_validate_public_ips(hostname, port, resolver=self._dns_resolver)
            except McpEventsError as exc:
                self._inc_metric("skipped_ssrf", 1)
                self._inc_metric("failed", 1)
                self._audit(
                    "mcp_events_delivery",
                    actor_id=agent_id,
                    action=event_name,
                    outcome="denied",
                    http_status=exc.http_status,
                    reason=exc.error_code,
                    detail={"subscription_id": sub_id},
                    extra_secrets=extra_sec,
                )
                return

            try:
                hdrs, body_bytes = sign_standard_webhook(
                    secret,
                    event_payload,
                    subscription_id=sub_id,
                    webhook_id=event_id,
                )
                status, _resp = self._http_post_fn(
                    clean_url,
                    hdrs,
                    body_bytes,
                    timeout_sec=self.http_timeout_sec,
                )
                if 200 <= status < 300:
                    self._inc_metric("delivered", 1)
                    self._audit(
                        "mcp_events_delivery",
                        actor_id=agent_id,
                        action=event_name,
                        outcome="delivered",
                        http_status=status,
                        detail={"subscription_id": sub_id, "attempt": attempt + 1},
                        extra_secrets=extra_sec,
                    )
                    return
                if 300 <= status < 400:
                    # Do not retry rejected redirects
                    self._inc_metric("failed", 1)
                    self._audit(
                        "mcp_events_delivery",
                        actor_id=agent_id,
                        action=event_name,
                        outcome="denied",
                        http_status=status,
                        reason="WEBHOOK_REDIRECT_REJECTED",
                        detail={"subscription_id": sub_id},
                        extra_secrets=extra_sec,
                    )
                    return
            except Exception as exc:
                safe_err = federation_registry.redact_secrets(str(exc), extra_secrets=extra_sec)
                self._audit(
                    "mcp_events_delivery",
                    actor_id=agent_id,
                    action=event_name,
                    outcome="error",
                    reason="DELIVERY_EXCEPTION",
                    detail={"subscription_id": sub_id, "attempt": attempt + 1, "error": safe_err},
                    extra_secrets=extra_sec,
                )

            if attempt < self.max_retries:
                self._inc_metric("retried", 1)
                if self.retry_base_delay_sec > 0:
                    self._stop_event.wait(self.retry_base_delay_sec * (2**attempt))

        self._inc_metric("failed", 1)

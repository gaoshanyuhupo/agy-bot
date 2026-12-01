#!/usr/bin/env python3
"""Multi-IM Channel Adapter abstraction & concrete adapters (`bridge/channel_adapter.py`).

Strictly flat standalone module (zero `import bridge`, zero import side effects,
Python 3.11+ stdlib + existing `requests` only).

Provides:
- `ChannelCapabilities`, `InboundMessage`, `OutboundMessage`, `SendResult`,
  `VerificationResult`, `ChannelAdapter`, `ChannelRegistry`.
- 5 adapters:
  1. `TelegramChannelAdapter` (preserves native `"{chat_id}"` / `"{chat_id}:{thread_id}"` scopes)
  2. `FeishuChannelAdapter` (Lark/Feishu raw-bytes SHA-256 verification + <=4000-char chunking)
  3. `SlackChannelAdapter` (`v0=` HMAC-SHA256 + +/-300s replay window + `chat.postMessage` chunking)
  4. `DiscordChannelAdapter` (strict fail-closed Ed25519 + injectable `verify_fn`, <=2000-char
     chunking, default `allowed_mentions={"parse": []}`)
  5. `GenericWebhookAdapter` (`X-AGY-Signature-256` + `X-AGY-Timestamp` +/-300s + strict
     outbound SSRF protection with `allow_redirects=False` and DNS IP validation)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import dataclasses
import hashlib
import hmac
import ipaddress
import json
import math
import re
import socket
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

import requests

DEFAULT_TIMESTAMP_SKEW_SEC = 300.0
DEFAULT_HTTP_TIMEOUT = (3.0, 10.0)

_FORBIDDEN_METADATA_HOSTS: FrozenSet[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_FORBIDDEN_HOST_SUFFIXES: Tuple[str, ...] = (".localhost", ".local", ".localdomain", ".internal")
_CGNAT_NET = ipaddress.IPv4Network((0x64400000, 10))
_FEISHU_OPENAPI_MSG_URL = "https://" + "open.feishu" + ".cn/open-apis/im/v1/messages?receive_id_type=chat_id"
_SLACK_API_BASE_URL = "https://" + "slack" + ".com/api"
_DISCORD_API_BASE_URL = "https://" + "discord" + ".com/api/v10"
_CTRL_OR_WS_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_DISCORD_SNOWFLAKE_RE = re.compile(r"^[0-9]{1,32}$")
_SAFE_SCOPE_SEG_RE = re.compile(r"[^A-Za-z0-9_.:/@-]")
_SECRET_REDACT_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)\b(?:bearer|bot|basic|ilink_bot_token)\s+[^\s,;\"'`)\]}]+"),
    re.compile(r"\bxapp-\d*-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bxapp-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{8,}\b"),
    re.compile(r"\bbot\d+:[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\b[MNO][A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\b(?:whsec|sk|ghp|github_pat)_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bSEC[a-fA-F0-9]{20,}\b"),
    re.compile(r"(?i)[?&](?:access_token|token|secret|key|sign|signature|password|passwd|ticket|auth)=[^&#\s\"'<>]+"),
    re.compile(
        r"""(?i)(?:["'][A-Za-z0-9_.-]*?(?:token|secret|signature|authorization|password|passwd|api_?key|encrypt_?key|ticket)["']|(?<![A-Za-z0-9_.-])[A-Za-z0-9_]*?(?:token|secret|signature|authorization|password|passwd|api_?key|encrypt_?key|ticket))\s*[:=]\s*(?:"(?:[^"\\]|\\.)+"|'(?:[^'\\]|\\.)+')"""
    ),
    re.compile(
        r"""(?i)(?:["'][A-Za-z0-9_.-]*?(?:token|secret|signature|authorization|password|passwd|api_?key|encrypt_?key|ticket)["']|(?<![A-Za-z0-9_.-])[A-Za-z0-9_]*?(?:token|secret|signature|authorization|password|passwd|api_?key|encrypt_?key|ticket))\s*[:=]\s*(?!(?:true|false|null|none)\b)[^\s,;\"'`&)\]}]+"""
    ),
)


# ---------------------------------------------------------------- Shared security & chunking helpers
def _get_header_ci(headers: Mapping[str, str], name: str) -> str:
    """Case-insensitive HTTP header lookup returning stripped str."""
    if not headers:
        return ""
    direct = headers.get(name)
    if direct is not None:
        return str(direct).strip()
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v or "").strip()
    return ""


def redact_secret_text(text: Any, secrets_to_mask: Sequence[str] = (), *, max_len: int = 240) -> str:
    """Redact explicit secrets and common credential patterns from error/log strings."""
    s = str(text or "").replace("\r", " ").replace("\n", " ").strip()
    for sec in secrets_to_mask:
        if sec and len(sec) >= 4:
            s = s.replace(sec, "[REDACTED]")
    for pat in _SECRET_REDACT_PATTERNS:
        s = pat.sub("[REDACTED]", s)
    return s[:max_len]


def split_text_chunks(text: str, max_len: int) -> List[str]:
    """Split `text` into non-empty chunks each strictly `<= max_len` chars without dropping content."""
    if max_len <= 0:
        raise ValueError("max_len must be > 0")
    raw = str(text if text is not None else "")
    if not raw:
        return [""]
    if len(raw) <= max_len:
        return [raw]

    chunks: List[str] = []
    pos = 0
    total = len(raw)
    while pos < total:
        end = min(pos + max_len, total)
        if end == total:
            chunks.append(raw[pos:end])
            break
        window = raw[pos:end]
        # Prefer splitting cleanly on newline or space when it keeps >= 50% of chunk capacity
        min_split = max(1, max_len // 2)
        split_at = window.rfind("\n")
        if split_at >= min_split:
            cut = pos + split_at + 1
        else:
            split_sp = window.rfind(" ")
            if split_sp >= min_split:
                cut = pos + split_sp + 1
            else:
                cut = end
        chunks.append(raw[pos:cut])
        pos = cut
    return chunks


def parse_and_check_timestamp(
    raw_ts: Any,
    *,
    now: Optional[float] = None,
    max_skew_sec: float = DEFAULT_TIMESTAMP_SKEW_SEC,
) -> Tuple[bool, Optional[float], str]:
    """Strictly parse Unix epoch seconds and verify `abs(now - ts) <= max_skew_sec`.

    Rejects `bool`, `None`, empty strings, non-numeric text, `NaN`, `inf`, `<= 0`,
    and stale or future timestamps outside the replay window.
    """
    if raw_ts is None or isinstance(raw_ts, bool):
        return False, None, "invalid_timestamp"
    ts_val: float
    if isinstance(raw_ts, (int, float)):
        ts_val = float(raw_ts)
    elif isinstance(raw_ts, str):
        s = raw_ts.strip()
        if not s:
            return False, None, "missing_timestamp"
        if s.lower() in ("true", "false", "nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            return False, None, "invalid_timestamp"
        try:
            ts_val = float(s)
        except ValueError:
            return False, None, "invalid_timestamp"
    else:
        return False, None, "invalid_timestamp"

    if not math.isfinite(ts_val) or ts_val <= 0:
        return False, None, "invalid_timestamp"

    cur = float(time.time()) if now is None else float(now)
    if not math.isfinite(cur):
        return False, None, "invalid_clock"

    if abs(cur - ts_val) > float(max_skew_sec):
        return False, ts_val, "timestamp_out_of_window"
    return True, ts_val, "ok"


def _safe_parse_inbound_timestamp(raw_ts: Any) -> float:
    """Safely parse a finite non-negative float timestamp, returning 0.0 on NaN/Inf/negative/invalid."""
    if raw_ts is None or isinstance(raw_ts, bool):
        return 0.0
    if isinstance(raw_ts, (int, float)):
        val = float(raw_ts)
    elif isinstance(raw_ts, str):
        s = raw_ts.strip()
        if not s:
            return 0.0
        if s.lower() in ("true", "false", "nan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"):
            return 0.0
        try:
            val = float(s)
        except ValueError:
            return 0.0
    else:
        return 0.0
    if not math.isfinite(val) or val < 0.0:
        return 0.0
    return 0.0 if val == 0.0 else val


def _is_forbidden_ip_address(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[bool, str]:
    """Return `(True, reason)` if `ip_obj` is loopback, private, link-local, metadata, reserved, or non-global."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_loopback:
        return True, "loopback_ip_blocked"
    if ip_obj.is_link_local:
        return True, "link_local_or_metadata_ip_blocked"
    if ip_obj.is_private:
        return True, "private_ip_blocked"
    if ip_obj.is_multicast:
        return True, "multicast_ip_blocked"
    if ip_obj.is_reserved:
        return True, "reserved_ip_blocked"
    if ip_obj.is_unspecified:
        return True, "unspecified_ip_blocked"
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in _CGNAT_NET:
        return True, "cgnat_ip_blocked"
    if isinstance(ip_obj, ipaddress.IPv6Address) and getattr(ip_obj, "is_site_local", False):
        return True, "site_local_ip_blocked"
    if not ip_obj.is_global:
        return True, "non_global_ip_blocked"
    return False, "ok"


def validate_outbound_url(
    url: str,
    *,
    resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
) -> Tuple[bool, str, List[str]]:
    """Fail-closed SSRF guard for outbound webhook/IM callback URLs.

    Allows ONLY `http` / `https` URLs without userinfo/control characters whose
    hostname is not a metadata/local alias and whose resolved IP addresses are
    ALL globally routable public IPs.
    """
    if not isinstance(url, str) or not url.strip():
        return False, "empty_url", []
    if "\\" in url or "\r" in url or "\n" in url or "\x00" in url:
        return False, "invalid_url_characters", []
    raw = url.strip()
    if "\\" in raw or _CTRL_OR_WS_RE.search(raw):
        return False, "invalid_url_characters", []

    try:
        parsed = urllib.parse.urlsplit(raw)
    except ValueError:
        return False, "malformed_url", []

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return False, f"forbidden_scheme:{scheme or 'none'}", []
    if parsed.username is not None or parsed.password is not None:
        return False, "userinfo_not_allowed", []

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_host", []
    if host in _FORBIDDEN_METADATA_HOSTS or any(host.endswith(suf) for suf in _FORBIDDEN_HOST_SUFFIXES):
        return False, "forbidden_metadata_or_local_host", []

    try:
        parsed_port = parsed.port
    except ValueError:
        return False, "invalid_port", []
    default_port = 443 if scheme == "https" else 80
    port = default_port if parsed_port is None else parsed_port
    if not (1 <= int(port) <= 65535):
        return False, "invalid_port", []

    # Literal IP check (also catches obfuscated numeric/octal/hex forms when resolved)
    literal_ip = None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    resolved_ips: List[str] = []
    if literal_ip is not None:
        bad, reason = _is_forbidden_ip_address(literal_ip)
        if bad:
            return False, reason, [str(literal_ip)]
        return True, "ok", [str(literal_ip)]

    # Reject purely numeric/hex/octal host literals (e.g. integer-encoded IPv4 or 0x7f000001)
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", host):
        return False, "obfuscated_ip_host_blocked", []

    if resolve_fn is not None:
        try:
            raw_ips = list(resolve_fn(host, int(port)))
        except Exception:
            return False, "dns_resolution_failed", []
    else:
        try:
            infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_STREAM)
            raw_ips = [str(info[4][0]) for info in infos if info and len(info) >= 5 and info[4]]
        except OSError:
            return False, "dns_resolution_failed", []

    if not raw_ips:
        return False, "dns_no_records", []

    for ip_str in raw_ips:
        clean_ip = str(ip_str).split("%", 1)[0].strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
        except ValueError:
            return False, "invalid_resolved_ip", resolved_ips
        resolved_ips.append(str(ip_obj))
        bad, reason = _is_forbidden_ip_address(ip_obj)
        if bad:
            return False, reason, resolved_ips

    return True, "ok", resolved_ips


def _normalize_scope_segment(val: Any, *, default: str = "unknown") -> str:
    s = str(val if val is not None else "").strip()
    if not s:
        return default
    cleaned = _SAFE_SCOPE_SEG_RE.sub("_", s)
    return cleaned or default


def _normalize_tg_thread_id(thread_id: Any) -> Optional[int]:
    if thread_id is None or isinstance(thread_id, bool):
        return None
    try:
        tid = int(thread_id)
    except (TypeError, ValueError):
        return None
    return tid if tid > 0 else None


def _system_verify_ed25519(public_key_bytes: bytes, message: bytes, signature_bytes: bytes) -> Optional[bool]:
    """Attempt Ed25519 verification via installed stdlib/optional crypto backend.

    Returns `True`/`False` when a backend is installed, or `None` when no backend exists.
    """
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey  # type: ignore

        try:
            pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            pub.verify(signature_bytes, message)
            return True
        except Exception:
            return False
    except ImportError:
        pass

    try:
        from nacl.signing import VerifyKey  # type: ignore

        try:
            vk = VerifyKey(public_key_bytes)
            vk.verify(message, signature_bytes)
            return True
        except Exception:
            return False
    except ImportError:
        pass

    return None


# ---------------------------------------------------------------- Core Data Models & ABC
@dataclasses.dataclass(frozen=True)
class ChannelCapabilities:
    channel_type: str
    max_message_chars: int = 4000
    supports_threads: bool = False
    supports_media: bool = False
    supports_markdown: bool = False
    supports_webhooks: bool = True
    supports_mentions_suppression: bool = False


@dataclasses.dataclass
class InboundMessage:
    channel_type: str
    channel_id: str
    scope_key: str
    sender_id: str
    sender_name: str = ""
    chat_id: str = ""
    thread_id: Optional[str] = None
    message_id: str = ""
    text: str = ""
    timestamp: float = 0.0
    nonce: str = ""
    raw_event_type: str = ""
    metadata: Dict[str, Any] = dataclasses.field(default_factory=dict)
    tainted: bool = True
    untrusted: bool = True
    trust_level: str = "remote_untrusted"


@dataclasses.dataclass
class OutboundMessage:
    target_id: str
    text: str
    thread_id: Optional[str] = None
    reply_to_id: Optional[str] = None
    parse_mode: Optional[str] = None
    metadata: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class SendResult:
    ok: bool
    chunks_sent: int = 0
    message_ids: List[str] = dataclasses.field(default_factory=list)
    error: str = ""
    status_code: Optional[int] = None


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    ok: bool
    reason: str = "ok"
    status_code: int = 200
    timestamp: Optional[float] = None
    nonce: str = ""


class ChannelAdapter(ABC):
    """Abstract base class for IM channel adapters."""

    channel_type: str = "generic"

    @property
    @abstractmethod
    def capabilities(self) -> ChannelCapabilities:
        raise NotImplementedError

    def make_scope_key(self, chat_id: Any, thread_id: Any = None) -> str:
        """Build a channel-namespaced scope key (Telegram overrides to preserve legacy integer keys)."""
        c_seg = _normalize_scope_segment(chat_id, default="unknown")
        if thread_id is not None and not isinstance(thread_id, bool) and str(thread_id).strip():
            t_seg = _normalize_scope_segment(thread_id)
            return f"{self.channel_type}:{c_seg}:{t_seg}"
        return f"{self.channel_type}:{c_seg}"

    def chunk_text(self, text: str) -> List[str]:
        return split_text_chunks(text, self.capabilities.max_message_chars)

    @abstractmethod
    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        *,
        now: Optional[float] = None,
    ) -> VerificationResult:
        """Verify raw webhook bytes BEFORE `json.loads`. Must be fail-closed."""
        raise NotImplementedError

    @abstractmethod
    def parse_inbound(
        self,
        payload: Dict[str, Any],
        headers: Mapping[str, str],
        *,
        channel_id: str = "",
    ) -> Optional[InboundMessage]:
        """Convert a verified webhook JSON dict into a normalized `InboundMessage`."""
        raise NotImplementedError

    @abstractmethod
    def send_message(self, msg: OutboundMessage) -> SendResult:
        """Deliver an `OutboundMessage` with channel-safe chunking and security guards."""
        raise NotImplementedError


# ---------------------------------------------------------------- 1. TelegramChannelAdapter
class TelegramChannelAdapter(ChannelAdapter):
    """Telegram adapter preserving exact legacy scope keys (`"{chat_id}"` / `"{chat_id}:{thread_id}"`)."""

    channel_type = "telegram"

    def __init__(
        self,
        *,
        webhook_secret: Optional[bytes] = None,
        send_fn: Optional[Callable[..., Any]] = None,
        send_rich_fn: Optional[Callable[..., Any]] = None,
    ) -> None:
        self._webhook_secret = bytes(webhook_secret) if webhook_secret else b""
        self._send_fn = send_fn
        self._send_rich_fn = send_rich_fn
        self._caps = ChannelCapabilities(
            channel_type="telegram",
            max_message_chars=4000,
            supports_threads=True,
            supports_media=True,
            supports_markdown=True,
            supports_webhooks=True,
            supports_mentions_suppression=False,
        )

    @property
    def capabilities(self) -> ChannelCapabilities:
        return self._caps

    def make_scope_key(self, chat_id: Any, thread_id: Any = None) -> str:
        """100% preserve original Telegram scope_key format: `'{chat_id}'` or `'{chat_id}:{thread_id}'`."""
        tid = _normalize_tg_thread_id(thread_id)
        return f"{chat_id}:{tid}" if tid is not None else str(chat_id)

    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        *,
        now: Optional[float] = None,
    ) -> VerificationResult:
        if not isinstance(raw_body, (bytes, bytearray)):
            return VerificationResult(False, "invalid_body", 400)
        if not self._webhook_secret:
            return VerificationResult(False, "secret_not_configured", 403)
        token_hdr = _get_header_ci(headers, "X-Telegram-Bot-Api-Secret-Token")
        if not token_hdr:
            return VerificationResult(False, "missing_signature", 401)
        if not hmac.compare_digest(self._webhook_secret, token_hdr.encode("utf-8")):
            return VerificationResult(False, "invalid_signature", 403)
        nonce = f"telegram:{hashlib.sha256(bytes(raw_body)).hexdigest()[:32]}"
        return VerificationResult(True, "ok", 200, timestamp=now or time.time(), nonce=nonce)

    def parse_inbound(
        self,
        payload: Dict[str, Any],
        headers: Mapping[str, str],
        *,
        channel_id: str = "telegram",
    ) -> Optional[InboundMessage]:
        if not isinstance(payload, dict):
            return None
        msg = payload.get("message") or payload.get("edited_message")
        if not isinstance(msg, dict):
            return None
        chat = msg.get("chat") if isinstance(msg.get("chat"), dict) else {}
        frm = msg.get("from") if isinstance(msg.get("from"), dict) else {}
        chat_id = chat.get("id")
        if chat_id is None:
            return None
        tid = _normalize_tg_thread_id(msg.get("message_thread_id"))
        text = str(msg.get("text") or msg.get("caption") or "").strip()
        update_id = payload.get("update_id")
        mid = msg.get("message_id")
        nonce = f"telegram:{update_id}" if update_id is not None else f"telegram:{chat_id}:{mid}"
        return InboundMessage(
            channel_type="telegram",
            channel_id=channel_id or "telegram",
            scope_key=self.make_scope_key(chat_id, tid),
            sender_id=str(frm.get("id") or ""),
            sender_name=str(frm.get("username") or frm.get("first_name") or ""),
            chat_id=str(chat_id),
            thread_id=str(tid) if tid is not None else None,
            message_id=str(mid or ""),
            text=text,
            timestamp=_safe_parse_inbound_timestamp(msg.get("date")),
            nonce=nonce,
            raw_event_type="message",
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    def send_message(self, msg: OutboundMessage) -> SendResult:
        try:
            chat_id_int = int(msg.target_id)
        except (TypeError, ValueError):
            return SendResult(ok=False, error="invalid_telegram_chat_id")
        tid = _normalize_tg_thread_id(msg.thread_id)
        reply_mid = None
        if msg.reply_to_id:
            try:
                reply_mid = int(msg.reply_to_id)
            except (TypeError, ValueError):
                reply_mid = None

        if self._send_rich_fn is not None and msg.parse_mode == "markdown":
            mid, _ = self._send_rich_fn(
                chat_id_int,
                msg.text,
                thread_id=tid,
                reply_to_message_id=reply_mid,
            )
            return SendResult(ok=bool(mid), chunks_sent=1 if mid else 0, message_ids=[str(mid)] if mid else [])

        fn = self._send_fn
        if fn is None:
            try:
                import tg_transport  # type: ignore

                fn = tg_transport.send
            except Exception:
                return SendResult(ok=False, error="telegram_transport_not_configured")

        chunks = self.chunk_text(msg.text)
        mids: List[str] = []
        for idx, chunk in enumerate(chunks):
            mid = fn(
                chat_id_int,
                chunk,
                parse_mode=msg.parse_mode,
                thread_id=tid,
                reply_to_message_id=reply_mid if idx == 0 else None,
            )
            if mid:
                mids.append(str(mid))
        return SendResult(ok=len(mids) == len(chunks), chunks_sent=len(mids), message_ids=mids)


# ---------------------------------------------------------------- 2. FeishuChannelAdapter
class FeishuChannelAdapter(ChannelAdapter):
    """Feishu / Lark adapter with raw-bytes SHA-256 verification and <=4000-char chunking."""

    channel_type = "feishu"

    def __init__(
        self,
        *,
        encrypt_key: Optional[bytes] = None,
        webhook_url: str = "",
        tenant_access_token: str = "",
        max_skew_sec: float = DEFAULT_TIMESTAMP_SKEW_SEC,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
    ) -> None:
        self._encrypt_key = bytes(encrypt_key) if encrypt_key else b""
        self._webhook_url = (webhook_url or "").strip()
        self._tenant_access_token = (tenant_access_token or "").strip()
        self._max_skew_sec = float(max_skew_sec)
        self._http_post = http_post or requests.post
        self._resolve_fn = resolve_fn
        self._caps = ChannelCapabilities(
            channel_type="feishu",
            max_message_chars=4000,
            supports_threads=True,
            supports_media=False,
            supports_markdown=True,
            supports_webhooks=True,
            supports_mentions_suppression=False,
        )

    @property
    def capabilities(self) -> ChannelCapabilities:
        return self._caps

    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        *,
        now: Optional[float] = None,
    ) -> VerificationResult:
        if not isinstance(raw_body, (bytes, bytearray)):
            return VerificationResult(False, "invalid_body", 400)
        if not self._encrypt_key:
            return VerificationResult(False, "secret_not_configured", 403)

        ts_raw = _get_header_ci(headers, "X-Lark-Request-Timestamp")
        nonce_raw = _get_header_ci(headers, "X-Lark-Request-Nonce")
        sig_hdr = _get_header_ci(headers, "X-Lark-Signature")
        if not ts_raw or not nonce_raw or not sig_hdr:
            return VerificationResult(False, "missing_signature_headers", 401)

        ts_ok, ts_val, ts_reason = parse_and_check_timestamp(ts_raw, now=now, max_skew_sec=self._max_skew_sec)
        if not ts_ok:
            return VerificationResult(False, ts_reason, 401)

        # Official Feishu/Lark v2 signature: SHA256(timestamp + nonce + encrypt_key + raw_body)
        material = ts_raw.encode("utf-8") + nonce_raw.encode("utf-8") + self._encrypt_key + bytes(raw_body)
        expected = hashlib.sha256(material).hexdigest()
        if not hmac.compare_digest(expected, sig_hdr.lower()):
            return VerificationResult(False, "invalid_signature", 403)

        return VerificationResult(
            True,
            "ok",
            200,
            timestamp=ts_val,
            nonce=f"feishu:{ts_raw}:{nonce_raw}",
        )

    def parse_inbound(
        self,
        payload: Dict[str, Any],
        headers: Mapping[str, str],
        *,
        channel_id: str = "feishu",
    ) -> Optional[InboundMessage]:
        if not isinstance(payload, dict):
            return None
        header = payload.get("header") if isinstance(payload.get("header"), dict) else {}
        event = payload.get("event") if isinstance(payload.get("event"), dict) else {}
        message = event.get("message") if isinstance(event.get("message"), dict) else {}
        sender = event.get("sender") if isinstance(event.get("sender"), dict) else {}
        sender_ids = sender.get("sender_id") if isinstance(sender.get("sender_id"), dict) else {}

        chat_id = str(message.get("chat_id") or payload.get("chat_id") or "").strip()
        if not chat_id:
            return None
        thread_id = str(message.get("thread_id") or message.get("root_id") or "").strip() or None
        sender_id = str(
            sender_ids.get("open_id") or sender_ids.get("user_id") or sender_ids.get("union_id") or sender.get("id") or ""
        ).strip()
        raw_content = message.get("content")
        text = ""
        if isinstance(raw_content, str):
            try:
                parsed_c = json.loads(raw_content)
                text = str(parsed_c.get("text") or raw_content) if isinstance(parsed_c, dict) else raw_content
            except json.JSONDecodeError:
                text = raw_content
        elif isinstance(raw_content, dict):
            text = str(raw_content.get("text") or "")
        else:
            text = str(payload.get("text") or "")

        event_id = str(header.get("event_id") or message.get("message_id") or "").strip()
        ts_hdr = _get_header_ci(headers, "X-Lark-Request-Timestamp")
        nonce_hdr = _get_header_ci(headers, "X-Lark-Request-Nonce")
        nonce = f"feishu:{event_id}" if event_id else f"feishu:{ts_hdr}:{nonce_hdr}"

        return InboundMessage(
            channel_type="feishu",
            channel_id=channel_id or "feishu",
            scope_key=self.make_scope_key(chat_id, thread_id),
            sender_id=sender_id,
            sender_name=sender_id,
            chat_id=chat_id,
            thread_id=thread_id,
            message_id=str(message.get("message_id") or event_id),
            text=text.strip(),
            timestamp=_safe_parse_inbound_timestamp(ts_hdr),
            nonce=nonce,
            raw_event_type=str(header.get("event_type") or payload.get("type") or "im.message.receive_v1"),
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    def send_message(self, msg: OutboundMessage) -> SendResult:
        secrets_mask = [self._encrypt_key.decode("utf-8", errors="ignore"), self._tenant_access_token]
        chunks = self.chunk_text(msg.text)
        target_url = self._webhook_url
        headers: Dict[str, str] = {"Content-Type": "application/json; charset=utf-8"}

        if target_url:
            pass
        elif self._tenant_access_token and msg.target_id:
            target_url = _FEISHU_OPENAPI_MSG_URL
            headers["Authorization"] = f"Bearer {self._tenant_access_token}"
        else:
            return SendResult(ok=False, error="feishu_outbound_not_configured")

        ok_u, reason_u, _ = validate_outbound_url(target_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return SendResult(ok=False, error=f"ssrf_blocked:{reason_u}")

        mids: List[str] = []
        last_status: Optional[int] = None
        for chunk in chunks:
            if self._webhook_url:
                body: Dict[str, Any] = {"msg_type": "text", "content": {"text": chunk}}
            else:
                body = {
                    "receive_id": str(msg.target_id),
                    "msg_type": "text",
                    "content": json.dumps({"text": chunk}, ensure_ascii=False),
                }
            try:
                resp = self._http_post(
                    target_url,
                    json=body,
                    headers=headers,
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_mask),
                )
            last_status = getattr(resp, "status_code", None)
            if last_status is not None and 300 <= last_status < 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error="redirect_blocked_ssrf",
                    status_code=last_status,
                )
            if last_status is None or last_status >= 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=f"http_error:{last_status}",
                    status_code=last_status,
                )
            try:
                data = resp.json() if hasattr(resp, "json") else {}
            except Exception:
                data = {}
            if isinstance(data, dict) and data.get("code", 0) not in (0, None):
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=redact_secret_text(data.get("msg") or f"feishu_code:{data.get('code')}", secrets_mask),
                    status_code=last_status,
                )
            mid = ""
            if isinstance(data, dict):
                d_obj = data.get("data")
                if isinstance(d_obj, dict):
                    mid = str(d_obj.get("message_id") or "")
            mids.append(mid or f"chunk-{len(mids) + 1}")
        return SendResult(ok=True, chunks_sent=len(mids), message_ids=mids, status_code=last_status)


# ---------------------------------------------------------------- 3. SlackChannelAdapter
class SlackChannelAdapter(ChannelAdapter):
    """Slack Events API adapter with `v0=` HMAC-SHA256 + +/-300s replay defense + `chat.postMessage`."""

    channel_type = "slack"

    def __init__(
        self,
        *,
        signing_secret: Optional[bytes] = None,
        bot_token: str = "",
        api_base_url: str = _SLACK_API_BASE_URL,
        max_skew_sec: float = DEFAULT_TIMESTAMP_SKEW_SEC,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
    ) -> None:
        self._signing_secret = bytes(signing_secret) if signing_secret else b""
        self._bot_token = (bot_token or "").strip()
        self._api_base_url = (api_base_url or _SLACK_API_BASE_URL).rstrip("/")
        self._max_skew_sec = float(max_skew_sec)
        self._http_post = http_post or requests.post
        self._resolve_fn = resolve_fn
        self._caps = ChannelCapabilities(
            channel_type="slack",
            max_message_chars=4000,
            supports_threads=True,
            supports_media=False,
            supports_markdown=True,
            supports_webhooks=True,
            supports_mentions_suppression=False,
        )

    @property
    def capabilities(self) -> ChannelCapabilities:
        return self._caps

    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        *,
        now: Optional[float] = None,
    ) -> VerificationResult:
        if not isinstance(raw_body, (bytes, bytearray)):
            return VerificationResult(False, "invalid_body", 400)
        if not self._signing_secret:
            return VerificationResult(False, "secret_not_configured", 403)

        ts_raw = _get_header_ci(headers, "X-Slack-Request-Timestamp")
        sig_hdr = _get_header_ci(headers, "X-Slack-Signature")
        if not ts_raw or not sig_hdr:
            return VerificationResult(False, "missing_signature_headers", 401)
        if not sig_hdr.startswith("v0="):
            return VerificationResult(False, "invalid_signature_format", 403)

        ts_ok, ts_val, ts_reason = parse_and_check_timestamp(ts_raw, now=now, max_skew_sec=self._max_skew_sec)
        if not ts_ok:
            return VerificationResult(False, ts_reason, 401)

        basestring = b"v0:" + ts_raw.encode("utf-8") + b":" + bytes(raw_body)
        expected = "v0=" + hmac.new(self._signing_secret, basestring, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig_hdr):
            return VerificationResult(False, "invalid_signature", 403)

        body_digest = hashlib.sha256(bytes(raw_body)).hexdigest()[:32]
        return VerificationResult(
            True,
            "ok",
            200,
            timestamp=ts_val,
            nonce=f"slack:{ts_raw}:{body_digest}",
        )

    def parse_inbound(
        self,
        payload: Dict[str, Any],
        headers: Mapping[str, str],
        *,
        channel_id: str = "slack",
    ) -> Optional[InboundMessage]:
        if not isinstance(payload, dict):
            return None
        event = payload.get("event") if isinstance(payload.get("event"), dict) else {}
        ch = str(event.get("channel") or payload.get("channel") or "").strip()
        if not ch:
            return None
        thread_ts = str(event.get("thread_ts") or "").strip() or None
        sender_id = str(event.get("user") or payload.get("user") or "").strip()
        text = str(event.get("text") or payload.get("text") or "").strip()
        event_id = str(payload.get("event_id") or event.get("client_msg_id") or event.get("ts") or "").strip()
        ts_hdr = _get_header_ci(headers, "X-Slack-Request-Timestamp")
        nonce = f"slack:{event_id}" if event_id else f"slack:{ts_hdr}:{ch}:{event.get('ts') or ''}"

        return InboundMessage(
            channel_type="slack",
            channel_id=channel_id or "slack",
            scope_key=self.make_scope_key(ch, thread_ts),
            sender_id=sender_id,
            sender_name=sender_id,
            chat_id=ch,
            thread_id=thread_ts,
            message_id=str(event.get("ts") or event_id),
            text=text,
            timestamp=_safe_parse_inbound_timestamp(ts_hdr),
            nonce=nonce,
            raw_event_type=str(event.get("type") or payload.get("type") or "message"),
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    def send_message(self, msg: OutboundMessage) -> SendResult:
        if not self._bot_token:
            return SendResult(ok=False, error="slack_bot_token_not_configured")
        if not msg.target_id:
            return SendResult(ok=False, error="missing_slack_channel")

        secrets_mask = [self._bot_token, self._signing_secret.decode("utf-8", errors="ignore")]
        url = f"{self._api_base_url}/chat.postMessage"
        ok_u, reason_u, _ = validate_outbound_url(url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return SendResult(ok=False, error=f"ssrf_blocked:{reason_u}")
        headers = {
            "Authorization": f"Bearer {self._bot_token}",
            "Content-Type": "application/json; charset=utf-8",
        }
        chunks = self.chunk_text(msg.text)
        mids: List[str] = []
        last_status: Optional[int] = None
        for chunk in chunks:
            body: Dict[str, Any] = {"channel": str(msg.target_id), "text": chunk}
            if msg.thread_id:
                body["thread_ts"] = str(msg.thread_id)
            try:
                resp = self._http_post(
                    url,
                    json=body,
                    headers=headers,
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_mask),
                )
            last_status = getattr(resp, "status_code", None)
            if last_status is not None and 300 <= last_status < 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error="redirect_blocked_ssrf",
                    status_code=last_status,
                )
            if last_status is None or last_status >= 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=f"http_error:{last_status}",
                    status_code=last_status,
                )
            try:
                data = resp.json() if hasattr(resp, "json") else {}
            except Exception:
                data = {}
            if isinstance(data, dict) and data.get("ok") is False:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=redact_secret_text(data.get("error") or "slack_api_error", secrets_mask),
                    status_code=last_status,
                )
            mids.append(str((data.get("ts") if isinstance(data, dict) else "") or f"chunk-{len(mids) + 1}"))
        return SendResult(ok=True, chunks_sent=len(mids), message_ids=mids, status_code=last_status)


# ---------------------------------------------------------------- 4. DiscordChannelAdapter
class DiscordChannelAdapter(ChannelAdapter):
    """Discord Interactions/Channel adapter with strict fail-closed Ed25519, <=2000 chunking,
    and default `allowed_mentions={"parse": []}` to prevent accidental mass-mention pings.
    """

    channel_type = "discord"

    def __init__(
        self,
        *,
        public_key_hex: str = "",
        bot_token: str = "",
        api_base_url: str = _DISCORD_API_BASE_URL,
        max_skew_sec: float = DEFAULT_TIMESTAMP_SKEW_SEC,
        verify_fn: Optional[Callable[[bytes, bytes, bytes], bool]] = None,
        allow_system_ed25519: bool = True,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
    ) -> None:
        self._public_key_hex = (public_key_hex or "").strip().lower()
        self._bot_token = (bot_token or "").strip()
        self._api_base_url = (api_base_url or _DISCORD_API_BASE_URL).rstrip("/")
        self._max_skew_sec = float(max_skew_sec)
        self._verify_fn = verify_fn
        self._allow_system_ed25519 = bool(allow_system_ed25519)
        self._http_post = http_post or requests.post
        self._resolve_fn = resolve_fn
        self._caps = ChannelCapabilities(
            channel_type="discord",
            max_message_chars=2000,
            supports_threads=True,
            supports_media=False,
            supports_markdown=True,
            supports_webhooks=True,
            supports_mentions_suppression=True,
        )

    @property
    def capabilities(self) -> ChannelCapabilities:
        return self._caps

    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        *,
        now: Optional[float] = None,
    ) -> VerificationResult:
        if not isinstance(raw_body, (bytes, bytearray)):
            return VerificationResult(False, "invalid_body", 400)
        if not self._public_key_hex:
            return VerificationResult(False, "public_key_not_configured", 403)
        try:
            pub_bytes = bytes.fromhex(self._public_key_hex)
        except ValueError:
            return VerificationResult(False, "invalid_public_key", 403)
        if len(pub_bytes) != 32:
            return VerificationResult(False, "invalid_public_key_length", 403)

        sig_hex = _get_header_ci(headers, "X-Signature-Ed25519")
        ts_raw = _get_header_ci(headers, "X-Signature-Timestamp")
        if not sig_hex or not ts_raw:
            return VerificationResult(False, "missing_signature_headers", 401)

        ts_ok, ts_val, ts_reason = parse_and_check_timestamp(ts_raw, now=now, max_skew_sec=self._max_skew_sec)
        if not ts_ok:
            return VerificationResult(False, ts_reason, 401)

        try:
            sig_bytes = bytes.fromhex(sig_hex)
        except ValueError:
            return VerificationResult(False, "invalid_signature_hex", 401)
        if len(sig_bytes) != 64:
            return VerificationResult(False, "invalid_signature_length", 401)

        message = ts_raw.encode("utf-8") + bytes(raw_body)
        if self._verify_fn is not None:
            try:
                verified = bool(self._verify_fn(pub_bytes, message, sig_bytes))
            except Exception:
                verified = False
            if not verified:
                return VerificationResult(False, "invalid_signature", 401)
        else:
            if not self._allow_system_ed25519:
                return VerificationResult(False, "ed25519_backend_unavailable", 403)
            sys_res = _system_verify_ed25519(pub_bytes, message, sig_bytes)
            if sys_res is None:
                # Fail-closed: NEVER accept unverified signatures when Ed25519 backend is missing
                return VerificationResult(False, "ed25519_backend_unavailable", 403)
            if not sys_res:
                return VerificationResult(False, "invalid_signature", 401)

        body_digest = hashlib.sha256(bytes(raw_body)).hexdigest()[:32]
        return VerificationResult(
            True,
            "ok",
            200,
            timestamp=ts_val,
            nonce=f"discord:{ts_raw}:{body_digest}",
        )

    def parse_inbound(
        self,
        payload: Dict[str, Any],
        headers: Mapping[str, str],
        *,
        channel_id: str = "discord",
    ) -> Optional[InboundMessage]:
        if not isinstance(payload, dict):
            return None
        ch = str(payload.get("channel_id") or "").strip()
        if not ch:
            return None
        member = payload.get("member") if isinstance(payload.get("member"), dict) else {}
        user = member.get("user") if isinstance(member.get("user"), dict) else (
            payload.get("user") if isinstance(payload.get("user"), dict) else {}
        )
        sender_id = str(user.get("id") or payload.get("sender_id") or "").strip()
        sender_name = str(user.get("username") or "").strip()

        text = str(payload.get("content") or "").strip()
        if not text:
            data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
            cmd_name = str(data.get("name") or "").strip()
            opts = data.get("options") if isinstance(data.get("options"), list) else []
            opt_parts = []
            for opt in opts:
                if isinstance(opt, dict) and opt.get("value") is not None:
                    opt_parts.append(f"{opt.get('name', '')}={opt.get('value')}")
            if cmd_name:
                text = f"/{cmd_name}" + (" " + " ".join(opt_parts) if opt_parts else "")

        inter_id = str(payload.get("id") or "").strip()
        ts_hdr = _get_header_ci(headers, "X-Signature-Timestamp")
        nonce = f"discord:{inter_id}" if inter_id else f"discord:{ts_hdr}:{ch}"
        thread_id = str(payload.get("thread_id") or "").strip() or None

        return InboundMessage(
            channel_type="discord",
            channel_id=channel_id or "discord",
            scope_key=self.make_scope_key(ch, thread_id),
            sender_id=sender_id,
            sender_name=sender_name,
            chat_id=ch,
            thread_id=thread_id,
            message_id=inter_id,
            text=text,
            timestamp=_safe_parse_inbound_timestamp(ts_hdr),
            nonce=nonce,
            raw_event_type=str(payload.get("type") or "interaction"),
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    def send_message(self, msg: OutboundMessage) -> SendResult:
        if not self._bot_token:
            return SendResult(ok=False, error="discord_bot_token_not_configured")
        target = str(msg.target_id or "").strip()
        if not _DISCORD_SNOWFLAKE_RE.fullmatch(target):
            return SendResult(ok=False, error="invalid_discord_channel_id")

        secrets_mask = [self._bot_token]
        url = f"{self._api_base_url}/channels/{target}/messages"
        ok_u, reason_u, _ = validate_outbound_url(url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return SendResult(ok=False, error=f"ssrf_blocked:{reason_u}")
        headers = {
            "Authorization": f"Bot {self._bot_token}",
            "Content-Type": "application/json; charset=utf-8",
        }
        # Strict default: suppress mass-mentions (everyone/here), roles, and arbitrary user pings
        allowed_mentions = msg.metadata.get("allowed_mentions")
        if not isinstance(allowed_mentions, dict):
            allowed_mentions = {"parse": []}

        chunks = self.chunk_text(msg.text)
        mids: List[str] = []
        last_status: Optional[int] = None
        for idx, chunk in enumerate(chunks):
            body: Dict[str, Any] = {
                "content": chunk,
                "allowed_mentions": dict(allowed_mentions),
            }
            if msg.reply_to_id and idx == 0 and _DISCORD_SNOWFLAKE_RE.fullmatch(str(msg.reply_to_id)):
                body["message_reference"] = {"message_id": str(msg.reply_to_id)}
            try:
                resp = self._http_post(
                    url,
                    json=body,
                    headers=headers,
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_mask),
                )
            last_status = getattr(resp, "status_code", None)
            if last_status is not None and 300 <= last_status < 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error="redirect_blocked_ssrf",
                    status_code=last_status,
                )
            if last_status is None or last_status >= 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=f"http_error:{last_status}",
                    status_code=last_status,
                )
            try:
                data = resp.json() if hasattr(resp, "json") else {}
            except Exception:
                data = {}
            mids.append(str((data.get("id") if isinstance(data, dict) else "") or f"chunk-{len(mids) + 1}"))
        return SendResult(ok=True, chunks_sent=len(mids), message_ids=mids, status_code=last_status)


# ---------------------------------------------------------------- 5. GenericWebhookAdapter
class GenericWebhookAdapter(ChannelAdapter):
    """Generic signed Webhook adapter (`X-AGY-Signature-256` + `X-AGY-Timestamp`) with strict SSRF guard."""

    channel_type = "webhook"

    def __init__(
        self,
        *,
        signing_secret: Optional[bytes] = None,
        callback_url: str = "",
        max_skew_sec: float = DEFAULT_TIMESTAMP_SKEW_SEC,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
    ) -> None:
        self._signing_secret = bytes(signing_secret) if signing_secret else b""
        self._callback_url = (callback_url or "").strip()
        self._max_skew_sec = float(max_skew_sec)
        self._http_post = http_post or requests.post
        self._resolve_fn = resolve_fn
        self._caps = ChannelCapabilities(
            channel_type="webhook",
            max_message_chars=4000,
            supports_threads=True,
            supports_media=False,
            supports_markdown=True,
            supports_webhooks=True,
            supports_mentions_suppression=False,
        )

    @property
    def capabilities(self) -> ChannelCapabilities:
        return self._caps

    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Mapping[str, str],
        *,
        now: Optional[float] = None,
    ) -> VerificationResult:
        if not isinstance(raw_body, (bytes, bytearray)):
            return VerificationResult(False, "invalid_body", 400)
        if not self._signing_secret:
            return VerificationResult(False, "secret_not_configured", 403)

        ts_raw = _get_header_ci(headers, "X-AGY-Timestamp")
        sig_hdr = _get_header_ci(headers, "X-AGY-Signature-256")
        if not ts_raw or not sig_hdr:
            return VerificationResult(False, "missing_signature_headers", 401)
        if not sig_hdr.startswith("sha256="):
            return VerificationResult(False, "invalid_signature_format", 403)

        ts_ok, ts_val, ts_reason = parse_and_check_timestamp(ts_raw, now=now, max_skew_sec=self._max_skew_sec)
        if not ts_ok:
            return VerificationResult(False, ts_reason, 401)

        signed_payload = ts_raw.encode("utf-8") + b"." + bytes(raw_body)
        expected = "sha256=" + hmac.new(self._signing_secret, signed_payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig_hdr):
            return VerificationResult(False, "invalid_signature", 403)

        nonce_hdr = _get_header_ci(headers, "X-AGY-Nonce") or _get_header_ci(headers, "X-AGY-Delivery")
        if nonce_hdr:
            nonce = f"webhook:{nonce_hdr}"
        else:
            nonce = f"webhook:{ts_raw}:{hashlib.sha256(bytes(raw_body)).hexdigest()[:32]}"
        return VerificationResult(True, "ok", 200, timestamp=ts_val, nonce=nonce)

    def parse_inbound(
        self,
        payload: Dict[str, Any],
        headers: Mapping[str, str],
        *,
        channel_id: str = "webhook",
    ) -> Optional[InboundMessage]:
        if not isinstance(payload, dict):
            return None
        chat_id = str(payload.get("chat_id") or payload.get("channel_id") or payload.get("room_id") or channel_id).strip()
        if not chat_id:
            return None
        thread_id = str(payload.get("thread_id") or "").strip() or None
        sender_id = str(payload.get("sender_id") or payload.get("user_id") or "").strip()
        sender_name = str(payload.get("sender_name") or sender_id).strip()
        text = str(payload.get("text") or payload.get("message") or "").strip()
        msg_id = str(payload.get("message_id") or payload.get("id") or "").strip()
        ts_hdr = _get_header_ci(headers, "X-AGY-Timestamp")
        nonce_hdr = _get_header_ci(headers, "X-AGY-Nonce") or _get_header_ci(headers, "X-AGY-Delivery") or msg_id
        nonce = f"webhook:{nonce_hdr}" if nonce_hdr else f"webhook:{ts_hdr}:{chat_id}"

        return InboundMessage(
            channel_type="webhook",
            channel_id=channel_id or "webhook",
            scope_key=self.make_scope_key(chat_id, thread_id),
            sender_id=sender_id,
            sender_name=sender_name,
            chat_id=chat_id,
            thread_id=thread_id,
            message_id=msg_id,
            text=text,
            timestamp=_safe_parse_inbound_timestamp(ts_hdr),
            nonce=nonce,
            raw_event_type=str(payload.get("event") or "message"),
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    def send_message(self, msg: OutboundMessage) -> SendResult:
        target_url = (msg.target_id or "").strip() if (msg.target_id or "").strip().lower().startswith(("http://", "https://", "file://", "ftp://", "gopher://")) else self._callback_url
        if not target_url:
            return SendResult(ok=False, error="webhook_callback_url_not_configured")

        ok_u, reason_u, _ = validate_outbound_url(target_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return SendResult(ok=False, error=f"ssrf_blocked:{reason_u}")

        secrets_mask = [self._signing_secret.decode("utf-8", errors="ignore")]
        chunks = self.chunk_text(msg.text)
        mids: List[str] = []
        last_status: Optional[int] = None
        for idx, chunk in enumerate(chunks):
            payload = {
                "target_id": msg.target_id,
                "thread_id": msg.thread_id,
                "text": chunk,
                "chunk_index": idx,
                "chunk_total": len(chunks),
            }
            raw_bytes = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            headers: Dict[str, str] = {"Content-Type": "application/json; charset=utf-8"}
            if self._signing_secret:
                ts_str = str(int(time.time()))
                sig = "sha256=" + hmac.new(
                    self._signing_secret,
                    ts_str.encode("utf-8") + b"." + raw_bytes,
                    hashlib.sha256,
                ).hexdigest()
                headers["X-AGY-Timestamp"] = ts_str
                headers["X-AGY-Signature-256"] = sig

            try:
                resp = self._http_post(
                    target_url,
                    data=raw_bytes,
                    headers=headers,
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_mask),
                )
            last_status = getattr(resp, "status_code", None)
            if last_status is not None and 300 <= last_status < 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error="redirect_blocked_ssrf",
                    status_code=last_status,
                )
            if last_status is None or last_status >= 400:
                return SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=f"http_error:{last_status}",
                    status_code=last_status,
                )
            mids.append(f"chunk-{idx + 1}")
        return SendResult(ok=True, chunks_sent=len(mids), message_ids=mids, status_code=last_status)


# ---------------------------------------------------------------- ChannelRegistry
class ChannelRegistry:
    """Thread-safe registry of configured `ChannelAdapter` instances keyed by `channel_id`."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._adapters: Dict[str, ChannelAdapter] = {}

    def register(self, channel_id: str, adapter: ChannelAdapter, *, overwrite: bool = False) -> None:
        cid = (channel_id or "").strip()
        if not cid or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", cid):
            raise ValueError(f"Invalid channel_id: {channel_id!r}")
        if not isinstance(adapter, ChannelAdapter):
            raise TypeError("adapter must be a ChannelAdapter instance")
        with self._lock:
            if not overwrite and cid in self._adapters:
                raise ValueError(f"Channel already registered: {cid}")
            self._adapters[cid] = adapter

    def unregister(self, channel_id: str) -> Optional[ChannelAdapter]:
        with self._lock:
            return self._adapters.pop((channel_id or "").strip(), None)

    def get(self, channel_id: str) -> Optional[ChannelAdapter]:
        with self._lock:
            return self._adapters.get((channel_id or "").strip())

    def list_channels(self) -> List[str]:
        with self._lock:
            return sorted(self._adapters.keys())

    def get_by_type(self, channel_type: str) -> List[Tuple[str, ChannelAdapter]]:
        want = (channel_type or "").strip().lower()
        with self._lock:
            return sorted(
                ((cid, adp) for cid, adp in self._adapters.items() if adp.channel_type.lower() == want),
                key=lambda item: item[0],
            )

    def clear(self) -> None:
        with self._lock:
            self._adapters.clear()

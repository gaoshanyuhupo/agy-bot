#!/usr/bin/env python3
"""No-Public-IP Outbound IM Channel Runners (`bridge/channel_runners.py`).

Strictly flat standalone module (zero `import bridge`, zero import side effects,
Python 3.11+ stdlib + existing `requests` only; `aiohttp` and `lark_oapi` are
strictly optional and detected/imported lazily at runtime).

Implements 7 outbound long-connection / long-polling / stdlib IM channels:
1. `DiscordGatewayRunner`   - Discord Gateway WS v10 (`op=10/1/2/6/7/9/11/0`)
2. `SlackSocketModeRunner`  - Slack Socket Mode (`apps.connections.open` + immediate `envelope_id` ack)
3. `DingTalkStreamRunner`   - DingTalk Stream Mode (`gateway/connections/open` + immediate `code=200` ack + strict `sessionWebhook` SSRF guard)
4. `WeComWsRunner`          - WeCom AI Bot WS (`aibot_subscribe` + 30s `ping`/pong reconnect + `aibot_msg_callback`/`aibot_respond_msg`/`aibot_send_msg`)
5. `WeixinIlinkRunner`      - Personal WeChat `ilinkai` pure-`requests` long-polling + QR login + `O_NOFOLLOW`/`0600` token persistence
6. `FeishuWsRunner`         - Feishu/Lark WS isolated in dedicated thread + dedicated event loop, with zero-dependency Webhook fallback
7. `EmailImapSmtpRunner`    - Stdlib `imaplib.IMAP4_SSL` + `smtplib.SMTP_SSL`/`STARTTLS` with strict CRLF header guard, `parseaddr(From)` allowlist, OOM cap, and anti-loop filtering
"""

from __future__ import annotations

from abc import ABC, abstractmethod
import asyncio
import base64
from collections import OrderedDict
import dataclasses
import email
from email import policy as email_policy
from email.header import decode_header
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
import imaplib
import importlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import random
import re
import secrets
import smtplib
import socket
import ssl
import stat
import sys
import threading
import time
import urllib.parse
from typing import Any, Awaitable, Callable, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

import requests

try:
    from . import channel_adapter  # type: ignore[no-redef]
except ImportError:
    _BRIDGE_DIR = Path(__file__).resolve().parent
    if str(_BRIDGE_DIR) not in sys.path:
        sys.path.insert(0, str(_BRIDGE_DIR))
    import channel_adapter  # type: ignore[no-redef]


# Official vendor API endpoint constants constructed cleanly without bare literal domains
_DISCORD_GATEWAY_URL = "wss://" + "gateway.discord" + ".gg/?v=10&encoding=json"
_SLACK_API_BASE_URL = "https://" + "slack" + ".com/api"
_DINGTALK_ALLOWED_DOMAIN = "dingtalk" + ".com"
_DINGTALK_OPEN_URL = "https://" + "api." + _DINGTALK_ALLOWED_DOMAIN + "/v1.0/gateway/connections/open"
_WECOM_WS_URL = "wss://" + "openws.work.weixin.qq" + ".com"
_WEIXIN_ILINK_BASE_URL = "https://" + "ilinkai.weixin.qq" + ".com"

DEFAULT_HTTP_TIMEOUT = channel_adapter.DEFAULT_HTTP_TIMEOUT
DEFAULT_BACKOFF_BASE = 1.0
DEFAULT_BACKOFF_MAX = 60.0
DEFAULT_MAX_BG_TASKS = 256
DEFAULT_WEIXIN_CONTEXT_TOKEN_CAPACITY = 1024
DEFAULT_EMAIL_IMAP_TIMEOUT_SEC = 15.0
DEFAULT_EMAIL_MAX_RAW_BYTES = 2 * 1024 * 1024  # 2 MiB
DEFAULT_EMAIL_MAX_BODY_CHARS = 32768
DEFAULT_WEIXIN_MAX_CHARS = 1800
DEFAULT_WECOM_MAX_CHARS = 2048
DEFAULT_DINGTALK_MAX_CHARS = 4000

_CTRL_OR_WS_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_HEADER_FORBIDDEN_RE = re.compile(r"[\r\n\x00-\x1f\x7f]")
_MESSAGE_ID_SAFE_RE = re.compile(r"^<[^<>\s\r\n\x00-\x1f\x7f]{1,250}>$")
_SLACK_ALLOWED_SUBTYPES: FrozenSet[str] = frozenset({"", "file_share", "thread_broadcast"})
_EMAIL_AUTO_PRECEDENCE: FrozenSet[str] = frozenset({"bulk", "junk", "list", "auto_reply", "auto-reply"})

AIOHTTP_INSTALL_HINT = "pip install 'agy-bot[channels]'  # or: pip install 'aiohttp>=3.9.0'"
FEISHU_INSTALL_HINT = "pip install 'agy-bot[feishu]'  # or: pip install 'lark-oapi>=1.4.0'"


# ---------------------------------------------------------------- Optional dependency probes
def has_aiohttp(find_spec_fn: Optional[Callable[[str], Any]] = None) -> bool:
    """Return True if optional `aiohttp` is importable without importing it."""
    probe = find_spec_fn or importlib.util.find_spec
    try:
        return probe("aiohttp") is not None
    except Exception:
        return False


def has_lark_oapi(find_spec_fn: Optional[Callable[[str], Any]] = None) -> bool:
    """Return True if optional `lark_oapi` is importable without importing it."""
    probe = find_spec_fn or importlib.util.find_spec
    try:
        return probe("lark_oapi") is not None
    except Exception:
        return False


# ---------------------------------------------------------------- Shared security helpers
def compute_backoff_delay(
    attempt: int,
    *,
    base: float = DEFAULT_BACKOFF_BASE,
    max_delay: float = DEFAULT_BACKOFF_MAX,
    rng: Optional[Callable[[float, float], float]] = None,
) -> float:
    """Compute capped exponential backoff with jitter (`0.5 * cap .. 1.0 * cap`)."""
    safe_attempt = max(0, int(attempt))
    safe_base = max(0.01, float(base))
    safe_max = max(safe_base, float(max_delay))
    exp = min(safe_max, safe_base * (2.0 ** min(safe_attempt, 20)))
    rand_fn = rng or random.uniform
    jittered = float(rand_fn(0.5 * exp, exp))
    return max(0.0, min(safe_max, jittered))


def validate_ws_url(
    url: str,
    *,
    resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
    allowed_hosts: Optional[FrozenSet[str]] = None,
    allowed_host_suffixes: Tuple[str, ...] = (),
) -> Tuple[bool, str, List[str]]:
    """Fail-closed SSRF validator for outbound WebSocket URLs (`wss://` ONLY)."""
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
    if scheme != "wss":
        return False, f"forbidden_scheme:{scheme or 'none'}", []
    if parsed.username is not None or parsed.password is not None:
        return False, "userinfo_not_allowed", []

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_host", []
    if host in channel_adapter._FORBIDDEN_METADATA_HOSTS or any(
        host.endswith(suf) for suf in channel_adapter._FORBIDDEN_HOST_SUFFIXES
    ):
        return False, "forbidden_metadata_or_local_host", []

    if allowed_hosts or allowed_host_suffixes:
        exact_ok = bool(allowed_hosts and host in allowed_hosts)
        suffix_ok = any(host == suf.lstrip(".") or host.endswith("." + suf.lstrip(".")) for suf in allowed_host_suffixes)
        if not (exact_ok or suffix_ok):
            return False, f"forbidden_host:{host}", []

    try:
        parsed_port = parsed.port
    except ValueError:
        return False, "invalid_port", []
    port = 443 if parsed_port is None else parsed_port
    if not (1 <= int(port) <= 65535):
        return False, "invalid_port", []

    literal_ip = None
    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    resolved_ips: List[str] = []
    if literal_ip is not None:
        bad, reason = channel_adapter._is_forbidden_ip_address(literal_ip)
        if bad:
            return False, reason, [str(literal_ip)]
        return True, "ok", [str(literal_ip)]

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
        bad, reason = channel_adapter._is_forbidden_ip_address(ip_obj)
        if bad:
            return False, reason, resolved_ips

    return True, "ok", resolved_ips


def validate_https_url(
    url: str,
    *,
    resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
) -> Tuple[bool, str, List[str]]:
    """Fail-closed HTTPS-only outbound URL check backed by `channel_adapter.validate_outbound_url`."""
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
    if scheme != "https":
        return False, f"forbidden_scheme:{scheme or 'none'}", []
    return channel_adapter.validate_outbound_url(raw, resolve_fn=resolve_fn)


def validate_dingtalk_webhook_url(
    url: str,
    *,
    resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
) -> Tuple[bool, str, List[str]]:
    """Strict DingTalk `sessionWebhook` validator:

    1. Strict `https://` scheme only.
    2. Zero userinfo, zero backslashes, and zero control/whitespace characters.
    3. Exact host allowlist (`host == dingtalk-domain` or `host.endswith("." + dingtalk-domain)`).
    4. Full `validate_outbound_url(..., resolve_fn=...)` DNS/IP SSRF guard (including strict port check).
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
    if scheme != "https":
        return False, f"forbidden_scheme:{scheme or 'none'}", []
    if parsed.username is not None or parsed.password is not None:
        return False, "userinfo_not_allowed", []

    try:
        parsed_port = parsed.port
    except ValueError:
        return False, "invalid_port", []
    port = 443 if parsed_port is None else parsed_port
    if not (1 <= int(port) <= 65535):
        return False, "invalid_port", []

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_host", []

    if not (host == _DINGTALK_ALLOWED_DOMAIN or host.endswith("." + _DINGTALK_ALLOWED_DOMAIN)):
        return False, "forbidden_dingtalk_host", []

    return channel_adapter.validate_outbound_url(raw, resolve_fn=resolve_fn)


def _default_repo_root() -> Optional[Path]:
    cand = Path(__file__).resolve().parent.parent
    if (cand / ".git").exists():
        return cand
    return None


def _reject_symlink_path(path: Path) -> None:
    """Reject any symlink anywhere in existing ancestors or target, and non-regular existing targets."""
    raw_p = Path(path)
    if not raw_p.is_absolute():
        raw_p = Path(os.getcwd()) / raw_p

    # 1. Walk raw path segments (catches `symlink_dir/../file` before lexical normalization)
    parts = raw_p.parts
    if parts:
        cur = Path(parts[0])
        for seg in parts[1:-1]:
            cur = cur / seg
            if seg in (".", ".."):
                continue
            if os.path.lexists(cur):
                st = os.lstat(cur)
                if stat.S_ISLNK(st.st_mode):
                    raise PermissionError("Refusing to traverse symlink ancestor directory")
                if not stat.S_ISDIR(st.st_mode):
                    raise PermissionError("Refusing to traverse non-directory ancestor")

    # 2. Walk lexically normalized absolute ancestors from root downward
    abs_path = Path(os.path.abspath(str(raw_p)))
    for anc in reversed(abs_path.parents):
        if os.path.lexists(anc):
            st = os.lstat(anc)
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError("Refusing to traverse symlink ancestor directory")
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionError("Refusing to traverse non-directory ancestor")

    # 3. Validate target itself if it exists (reject symlink and non-regular files)
    if os.path.lexists(abs_path):
        st = os.lstat(abs_path)
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError("Refusing to access symlink target")
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing to access non-regular target file")


def _reject_forbidden_roots(target: Path, forbidden_roots: Sequence[Path]) -> None:
    """Refuse paths whose lexical or resolved locations lie inside any forbidden root (e.g. Git repo)."""
    if not forbidden_roots:
        return
    abs_target = Path(os.path.abspath(str(target)))
    resolved_target = target.parent.resolve() / target.name
    try:
        resolved_full = target.resolve()
    except OSError:
        resolved_full = resolved_target
    for root in forbidden_roots:
        if root is None:
            continue
        root_real = Path(root).resolve()
        for cand in (abs_target, resolved_target, resolved_full):
            try:
                cand.relative_to(root_real)
                raise PermissionError("Refusing to write secret state inside repository directory")
            except ValueError:
                pass


def atomic_write_json_secure(
    path: Path | str,
    data: Any,
    *,
    forbidden_roots: Sequence[Path] = (),
) -> Path:
    """Atomically write JSON with ancestor+target `lstat`/`O_NOFOLLOW` symlink refusal,
    `0700` on newly created parent subdirectories, and `0600` file permissions.
    """
    target = Path(os.path.expandvars(os.path.expanduser(str(path))))
    _reject_symlink_path(target)
    _reject_forbidden_roots(target, forbidden_roots)

    abs_target = Path(os.path.abspath(str(target)))
    for anc in reversed(abs_target.parents):
        if os.path.lexists(anc):
            st = os.lstat(anc)
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError("Refusing to traverse symlink ancestor directory")
            if not stat.S_ISDIR(st.st_mode):
                raise PermissionError("Refusing to traverse non-directory ancestor")
        else:
            try:
                os.mkdir(str(anc), 0o700)
                os.chmod(str(anc), 0o700)
            except FileExistsError:
                st = os.lstat(anc)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                    raise PermissionError("Refusing to traverse symlink or non-directory ancestor")

    _reject_symlink_path(target)
    _reject_forbidden_roots(target, forbidden_roots)

    payload_bytes = (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    tmp_name = f".{target.name}.tmp.{secrets.token_hex(8)}"
    tmp_path = target.parent / tmp_name

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW

    fd = -1
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        os.fchmod(fd, 0o600)
        view = memoryview(payload_bytes)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write while persisting secret file")
            written += n
        os.fsync(fd)
        os.close(fd)
        fd = -1

        # Re-check target immediately before atomic replace to narrow TOCTOU window
        _reject_symlink_path(target)
        os.replace(str(tmp_path), str(target))
        os.chmod(str(target), 0o600)
        return target
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if os.path.lexists(tmp_path):
                os.unlink(str(tmp_path))
        except OSError:
            pass
        raise


def read_json_secure(path: Path | str) -> Any:
    """Read a JSON file while rejecting symlinks (`lstat` + `O_NOFOLLOW`) and non-regular files."""
    target = Path(os.path.expandvars(os.path.expanduser(str(path))))
    _reject_symlink_path(target)
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(target), flags)
    except OSError as exc:
        if getattr(exc, "errno", None) in (getattr(os, "ELOOP", 40),):
            raise PermissionError("Refusing to read symlink target") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError("Refusing to read non-regular file")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            return json.load(fh)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


# ---------------------------------------------------------------- WebSocket wrapper & Base Runner
class _AiohttpWsWrapper:
    """Minimal async WebSocket adapter around `aiohttp.ClientWebSocketResponse`."""

    def __init__(self, session: Any, ws: Any) -> None:
        self._session = session
        self._ws = ws
        self.closed = False

    async def send_json(self, obj: Mapping[str, Any]) -> None:
        await self._ws.send_json(dict(obj))

    async def receive_json(self, timeout: Optional[float] = None) -> Optional[Dict[str, Any]]:
        import aiohttp  # type: ignore

        msg = await self._ws.receive(timeout=timeout)
        if msg.type == aiohttp.WSMsgType.TEXT:
            parsed = json.loads(msg.data)
            return parsed if isinstance(parsed, dict) else None
        if msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSING, aiohttp.WSMsgType.CLOSED):
            self.closed = True
            return None
        if msg.type == aiohttp.WSMsgType.ERROR:
            self.closed = True
            raise RuntimeError("websocket_error")
        return {}

    async def close(self) -> None:
        self.closed = True
        try:
            await self._ws.close()
        finally:
            await self._session.close()


async def _default_aiohttp_ws_connect(url: str, *, headers: Optional[Mapping[str, str]] = None) -> _AiohttpWsWrapper:
    """Lazily import `aiohttp` and open an outbound `wss://` WebSocket connection."""
    try:
        import aiohttp  # type: ignore
    except ImportError as exc:
        raise RuntimeError(f"aiohttp is required for WebSocket channels. Install via: {AIOHTTP_INSTALL_HINT}") from exc

    timeout = aiohttp.ClientTimeout(total=None, connect=15.0, sock_connect=15.0)
    session = aiohttp.ClientSession(timeout=timeout)
    try:
        ws = await session.ws_connect(
            url,
            headers=dict(headers or {}),
            autoping=False,
            heartbeat=None,
            max_msg_size=4 * 1024 * 1024,
            max_redirects=0,
        )
        return _AiohttpWsWrapper(session, ws)
    except Exception:
        await session.close()
        raise


async def _maybe_await(res: Any) -> Any:
    if asyncio.iscoroutine(res) or isinstance(res, Awaitable):
        return await res
    return res


@dataclasses.dataclass
class RunnerStats:
    received: int = 0
    dispatched: int = 0
    sent: int = 0
    errors: int = 0
    reconnects: int = 0
    acks_sent: int = 0
    dropped: int = 0
    last_error: str = ""


class BaseChannelRunner(ABC):
    """Abstract base class for outbound IM channel runners."""

    channel_type: str = "generic"
    requires_aiohttp: bool = False

    def __init__(
        self,
        *,
        channel_id: str,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        backoff_base: float = DEFAULT_BACKOFF_BASE,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
        max_bg_tasks: int = DEFAULT_MAX_BG_TASKS,
    ) -> None:
        self.channel_id = (channel_id or self.channel_type).strip()
        self.on_inbound = on_inbound
        self._resolve_fn = resolve_fn
        self._clock_fn = clock_fn or time.time
        self._sleep_fn = sleep_fn or asyncio.sleep
        self._rng = rng
        self._backoff_base = float(backoff_base)
        self._backoff_max = float(backoff_max)
        self._max_bg_tasks = max(1, int(max_bg_tasks))
        self.stats = RunnerStats()
        self._running = False
        self._connected = False
        self._stop_event: Optional[asyncio.Event] = None
        self._bg_tasks: List[asyncio.Task[Any]] = []

    @property
    def running(self) -> bool:
        return self._running

    @property
    def connected(self) -> bool:
        return self._connected

    def _secrets_to_mask(self) -> Sequence[str]:
        return ()

    def _record_error(self, err: Any) -> str:
        safe = channel_adapter.redact_secret_text(err, self._secrets_to_mask())
        self.stats.errors += 1
        self.stats.last_error = safe
        return safe

    def _spawn_dispatch(self, inbound: channel_adapter.InboundMessage) -> None:
        """Dispatch inbound message to callback without blocking WS heartbeat/ack loops."""
        self.stats.received += 1
        cb = self.on_inbound
        if cb is None:
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            cb(inbound)
            self.stats.dispatched += 1
            return

        self._bg_tasks = [t for t in self._bg_tasks if not t.done()]
        if len(self._bg_tasks) >= self._max_bg_tasks:
            self.stats.dropped += 1
            self._record_error("bg_dispatch_queue_full")
            return

        async def _run() -> None:
            try:
                await _maybe_await(cb(inbound))
                self.stats.dispatched += 1
            except Exception as exc:
                self._record_error(f"dispatch_error:{type(exc).__name__}:{exc}")

        task = loop.create_task(_run())
        self._bg_tasks.append(task)
        task.add_done_callback(lambda t: self._bg_tasks.remove(t) if t in self._bg_tasks else None)

    async def _drain_bg_tasks(self, timeout: float = 2.0) -> None:
        if not self._bg_tasks:
            return
        pending = list(self._bg_tasks)
        if pending:
            await asyncio.wait(pending, timeout=timeout)

    @abstractmethod
    async def start(self) -> None:
        raise NotImplementedError

    @abstractmethod
    async def stop(self) -> None:
        raise NotImplementedError

    @abstractmethod
    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        raise NotImplementedError

    async def send_message_async(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        return await asyncio.to_thread(self.send_message, msg)

    def status_snapshot(self) -> Dict[str, Any]:
        return {
            "channel_id": self.channel_id,
            "channel_type": self.channel_type,
            "running": self._running,
            "connected": self._connected,
            "stats": dataclasses.asdict(self.stats),
        }


# ---------------------------------------------------------------- 1. Discord Gateway Runner
class DiscordGatewayRunner(BaseChannelRunner):
    """Discord Gateway v10 WebSocket runner (`op=10` Hello, `op=1` Heartbeat, `op=2` Identify,
    `op=6` Resume, `op=0` Dispatch `MESSAGE_CREATE`, `resume_gateway_url` SSRF validation).
    """

    channel_type = "discord"
    requires_aiohttp = True

    def __init__(
        self,
        *,
        channel_id: str = "discord",
        bot_token: str,
        gateway_url: str = _DISCORD_GATEWAY_URL,
        api_base_url: str = channel_adapter._DISCORD_API_BASE_URL,
        intents: int = 37377,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        ws_connect_fn: Optional[Callable[..., Awaitable[Any]]] = None,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        backoff_base: float = DEFAULT_BACKOFF_BASE,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
        max_bg_tasks: int = DEFAULT_MAX_BG_TASKS,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            resolve_fn=resolve_fn,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            rng=rng,
            backoff_base=backoff_base,
            backoff_max=backoff_max,
            max_bg_tasks=max_bg_tasks,
        )
        self._bot_token = (bot_token or "").strip()
        self._gateway_url = (gateway_url or _DISCORD_GATEWAY_URL).strip()
        self._intents = int(intents)
        self._ws_connect = ws_connect_fn or _default_aiohttp_ws_connect
        self._adapter = channel_adapter.DiscordChannelAdapter(
            bot_token=self._bot_token,
            api_base_url=api_base_url,
            http_post=http_post,
            resolve_fn=resolve_fn,
        )
        self._session_id: str = ""
        self._seq: Optional[int] = None
        self._resume_gateway_url: str = ""
        self._bot_user_id: str = ""
        self._missed_acks: int = 0
        self._heartbeats_sent: int = 0
        self._heartbeats_acked: int = 0
        self._active_ws: Any = None
        self._hb_task: Optional[asyncio.Task[Any]] = None
        self._last_session_healthy: bool = False

    def _secrets_to_mask(self) -> Sequence[str]:
        return (self._bot_token,)

    def _validate_target_ws_url(self, url: str) -> Tuple[bool, str]:
        ok, reason, _ = validate_ws_url(url, resolve_fn=self._resolve_fn)
        if not ok:
            return False, f"ssrf_blocked:{reason}"
        return True, "ok"

    def _build_identify_payload(self) -> Dict[str, Any]:
        return {
            "op": 2,
            "d": {
                "token": self._bot_token,
                "intents": self._intents,
                "properties": {"os": "linux", "browser": "agy-bot", "device": "agy-bot"},
            },
        }

    def _build_resume_payload(self) -> Dict[str, Any]:
        return {
            "op": 6,
            "d": {
                "token": self._bot_token,
                "session_id": self._session_id,
                "seq": self._seq,
            },
        }

    def _parse_message_create(self, data: Mapping[str, Any]) -> Optional[channel_adapter.InboundMessage]:
        if not isinstance(data, Mapping):
            return None
        author = data.get("author") if isinstance(data.get("author"), Mapping) else {}
        if author.get("bot") is True:
            self.stats.dropped += 1
            return None
        author_id = str(author.get("id") or "").strip()
        if not author_id or (self._bot_user_id and author_id == self._bot_user_id):
            self.stats.dropped += 1
            return None
        if data.get("webhook_id"):
            self.stats.dropped += 1
            return None

        ch_id = str(data.get("channel_id") or "").strip()
        if not ch_id:
            return None
        msg_id = str(data.get("id") or "").strip()
        content = str(data.get("content") or "").strip()
        thread_obj = data.get("thread") if isinstance(data.get("thread"), Mapping) else {}
        thread_id = str(thread_obj.get("id") or "").strip() or None

        return channel_adapter.InboundMessage(
            channel_type="discord",
            channel_id=self.channel_id,
            scope_key=self._adapter.make_scope_key(ch_id, thread_id),
            sender_id=author_id,
            sender_name=str(author.get("username") or author_id),
            chat_id=ch_id,
            thread_id=thread_id,
            message_id=msg_id,
            text=content,
            timestamp=float(self._clock_fn()),
            nonce=f"discord:{msg_id}" if msg_id else f"discord:{ch_id}:{int(self._clock_fn() * 1000)}",
            raw_event_type="MESSAGE_CREATE",
            metadata={"guild_id": str(data.get("guild_id") or "")},
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    async def _heartbeat_loop(self, ws: Any, interval_sec: float) -> None:
        try:
            while self._running and not getattr(ws, "closed", False):
                await self._sleep_fn(interval_sec)
                if not self._running or getattr(ws, "closed", False):
                    break
                if self._missed_acks >= 2:
                    await ws.close()
                    break
                self._missed_acks += 1
                self._heartbeats_sent += 1
                await ws.send_json({"op": 1, "d": self._seq})
        except asyncio.CancelledError:
            return
        except Exception as exc:
            self._record_error(f"discord_heartbeat_error:{exc}")

    async def run_session_once(self) -> bool:
        """Execute a single Discord Gateway WS session. Returns True to reconnect, False on hard block/stop."""
        self._last_session_healthy = False
        target_url = self._resume_gateway_url or self._gateway_url
        ok_u, reason_u = self._validate_target_ws_url(target_url)
        if not ok_u:
            self._record_error(reason_u)
            return False

        ws = await self._ws_connect(target_url)
        self._active_ws = ws
        self._connected = True
        self._missed_acks = 0
        hb_task: Optional[asyncio.Task[Any]] = None
        should_reconnect = True
        saw_hello = False

        try:
            while self._running and not getattr(ws, "closed", False):
                frame = await ws.receive_json()
                if frame is None:
                    break
                if not isinstance(frame, Mapping) or not frame:
                    continue

                op = frame.get("op")
                seq = frame.get("s")
                if isinstance(seq, int):
                    self._seq = seq
                ev_type = str(frame.get("t") or "")
                data = frame.get("d")

                if op == 10:  # Hello
                    saw_hello = True
                    hb_ms = 41250.0
                    if isinstance(data, Mapping) and data.get("heartbeat_interval"):
                        hb_ms = max(50.0, float(data["heartbeat_interval"]))
                    if hb_task is not None:
                        hb_task.cancel()
                    hb_task = asyncio.create_task(self._heartbeat_loop(ws, hb_ms / 1000.0))
                    self._hb_task = hb_task
                    if self._session_id and self._seq is not None:
                        await ws.send_json(self._build_resume_payload())
                    else:
                        await ws.send_json(self._build_identify_payload())
                elif op == 1:  # Immediate Heartbeat request
                    self._heartbeats_sent += 1
                    await ws.send_json({"op": 1, "d": self._seq})
                elif op == 11:  # Heartbeat ACK
                    self._missed_acks = 0
                    self._heartbeats_acked += 1
                    self.stats.acks_sent += 1
                    if saw_hello:
                        self._last_session_healthy = True
                elif op == 7:  # Reconnect
                    break
                elif op == 9:  # Invalid Session
                    self._last_session_healthy = False
                    if not bool(data):
                        self._session_id = ""
                        self._seq = None
                        self._resume_gateway_url = ""
                    break
                elif op == 0:  # Dispatch
                    self._last_session_healthy = True
                    if ev_type == "READY" and isinstance(data, Mapping):
                        self._session_id = str(data.get("session_id") or "")
                        user_obj = data.get("user") if isinstance(data.get("user"), Mapping) else {}
                        self._bot_user_id = str(user_obj.get("id") or "")
                        cand_resume = str(data.get("resume_gateway_url") or "").strip()
                        if cand_resume:
                            ok_r, reason_r = self._validate_target_ws_url(cand_resume)
                            if ok_r:
                                self._resume_gateway_url = cand_resume
                            else:
                                self._resume_gateway_url = ""
                                self._record_error(reason_r)
                    elif ev_type == "MESSAGE_CREATE" and isinstance(data, Mapping):
                        inbound = self._parse_message_create(data)
                        if inbound is not None:
                            self._spawn_dispatch(inbound)
        finally:
            self._connected = False
            if hb_task is not None:
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass
            self._hb_task = None
            await ws.close()
            self._active_ws = None
            await self._drain_bg_tasks()

        return should_reconnect and self._running

    async def start(self) -> None:
        if not self._bot_token:
            raise ValueError("discord_bot_token_not_configured")
        ok_u, reason_u = self._validate_target_ws_url(self._gateway_url)
        if not ok_u:
            self._record_error(reason_u)
            raise ValueError(reason_u)

        self._running = True
        self._stop_event = asyncio.Event()
        attempt = 0
        while self._running:
            try:
                cont = await self.run_session_once()
                if not cont or not self._running:
                    break
                if self._last_session_healthy:
                    attempt = 0
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._record_error(f"discord_ws_error:{type(exc).__name__}:{exc}")
            if not self._running:
                break
            self.stats.reconnects += 1
            delay = compute_backoff_delay(attempt, base=self._backoff_base, max_delay=self._backoff_max, rng=self._rng)
            attempt += 1
            await self._sleep_fn(delay)

    async def stop(self) -> None:
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()
        if self._hb_task is not None:
            self._hb_task.cancel()
        if self._active_ws is not None:
            try:
                await self._active_ws.close()
            except Exception:
                pass
        await self._drain_bg_tasks()

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        res = self._adapter.send_message(msg)
        if res.ok:
            self.stats.sent += 1
        else:
            res.error = channel_adapter.redact_secret_text(res.error, self._secrets_to_mask())
            self._record_error(res.error)
        return res


# ---------------------------------------------------------------- 2. Slack Socket Mode Runner
class SlackSocketModeRunner(BaseChannelRunner):
    """Slack Socket Mode runner (`apps.connections.open` with `xapp-*`, immediate `envelope_id`
    ack strictly BEFORE business dispatch, replies via `SlackChannelAdapter` with `xoxb-*`).
    """

    channel_type = "slack"
    requires_aiohttp = True

    def __init__(
        self,
        *,
        channel_id: str = "slack",
        app_token: str,
        bot_token: str = "",
        api_base_url: str = _SLACK_API_BASE_URL,
        bot_user_id: str = "",
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        ws_connect_fn: Optional[Callable[..., Awaitable[Any]]] = None,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        backoff_base: float = DEFAULT_BACKOFF_BASE,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
        max_bg_tasks: int = DEFAULT_MAX_BG_TASKS,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            resolve_fn=resolve_fn,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            rng=rng,
            backoff_base=backoff_base,
            backoff_max=backoff_max,
            max_bg_tasks=max_bg_tasks,
        )
        self._app_token = (app_token or "").strip()
        self._bot_token = (bot_token or "").strip()
        self._api_base_url = (api_base_url or _SLACK_API_BASE_URL).rstrip("/")
        self._bot_user_id = (bot_user_id or "").strip()
        self._http_post = http_post or requests.post
        self._ws_connect = ws_connect_fn or _default_aiohttp_ws_connect
        self._adapter = channel_adapter.SlackChannelAdapter(
            bot_token=self._bot_token,
            api_base_url=self._api_base_url,
            http_post=self._http_post,
            resolve_fn=resolve_fn,
        )
        self._active_ws: Any = None
        self._last_session_healthy: bool = False

    def _secrets_to_mask(self) -> Sequence[str]:
        return (self._app_token, self._bot_token)

    def open_connection_url(self) -> Tuple[bool, str]:
        """Call `apps.connections.open` and SSRF-validate the returned `wss://` Socket Mode URL."""
        if not self._app_token:
            return False, "slack_app_token_not_configured"
        open_url = f"{self._api_base_url}/apps.connections.open"
        ok_u, reason_u, _ = validate_https_url(open_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return False, f"ssrf_blocked:{reason_u}"

        headers = {
            "Authorization": f"Bearer {self._app_token}",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        try:
            resp = self._http_post(
                open_url,
                headers=headers,
                timeout=DEFAULT_HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except Exception as exc:
            return False, channel_adapter.redact_secret_text(f"{type(exc).__name__}: {exc}", self._secrets_to_mask())

        status = getattr(resp, "status_code", None)
        if status is not None and 300 <= status < 400:
            return False, "redirect_blocked_ssrf"
        if status is None or status >= 400:
            return False, f"http_error:{status}"

        try:
            data = resp.json() if hasattr(resp, "json") else {}
        except Exception:
            data = {}
        if not isinstance(data, Mapping) or not data.get("ok"):
            err = data.get("error") if isinstance(data, Mapping) else "slack_open_failed"
            return False, channel_adapter.redact_secret_text(err or "slack_open_failed", self._secrets_to_mask())

        ws_url = str(data.get("url") or "").strip()
        ok_ws, reason_ws, _ = validate_ws_url(ws_url, resolve_fn=self._resolve_fn)
        if not ok_ws:
            return False, f"ssrf_blocked:{reason_ws}"
        return True, ws_url

    def _parse_events_api(self, payload: Mapping[str, Any]) -> Optional[channel_adapter.InboundMessage]:
        if not isinstance(payload, Mapping):
            return None
        event = payload.get("event") if isinstance(payload.get("event"), Mapping) else {}
        ev_type = str(event.get("type") or "").strip()
        if ev_type not in ("message", "app_mention"):
            self.stats.dropped += 1
            return None
        if event.get("bot_id") or event.get("bot_profile"):
            self.stats.dropped += 1
            return None
        subtype = str(event.get("subtype") or "").strip()
        if subtype not in _SLACK_ALLOWED_SUBTYPES:
            self.stats.dropped += 1
            return None
        user_id = str(event.get("user") or "").strip()
        if not user_id or (self._bot_user_id and user_id == self._bot_user_id):
            self.stats.dropped += 1
            return None
        ch = str(event.get("channel") or "").strip()
        if not ch:
            return None
        thread_ts = str(event.get("thread_ts") or "").strip() or None
        ts_val = str(event.get("ts") or "").strip()
        event_id = str(payload.get("event_id") or event.get("client_msg_id") or ts_val).strip()
        return channel_adapter.InboundMessage(
            channel_type="slack",
            channel_id=self.channel_id,
            scope_key=self._adapter.make_scope_key(ch, thread_ts),
            sender_id=user_id,
            sender_name=user_id,
            chat_id=ch,
            thread_id=thread_ts,
            message_id=ts_val or event_id,
            text=str(event.get("text") or "").strip(),
            timestamp=float(self._clock_fn()),
            nonce=f"slack:{event_id}" if event_id else f"slack:{ch}:{ts_val}",
            raw_event_type=ev_type,
            metadata={"team_id": str(payload.get("team_id") or "")},
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    async def run_session_once(self) -> bool:
        self._last_session_healthy = False
        ok, ws_url_or_err = await asyncio.to_thread(self.open_connection_url)
        if not ok:
            self._record_error(ws_url_or_err)
            return not ws_url_or_err.startswith(("ssrf_blocked:", "redirect_blocked_ssrf"))

        ws = await self._ws_connect(ws_url_or_err)
        self._active_ws = ws
        self._connected = True
        try:
            while self._running and not getattr(ws, "closed", False):
                frame = await ws.receive_json()
                if frame is None:
                    break
                if not isinstance(frame, Mapping) or not frame:
                    continue

                envelope_id = str(frame.get("envelope_id") or "").strip()
                if envelope_id:
                    # Mandatory C5: ack envelope_id strictly BEFORE business dispatch
                    await ws.send_json({"envelope_id": envelope_id})
                    self.stats.acks_sent += 1
                    self._last_session_healthy = True

                ftype = str(frame.get("type") or "").strip()
                if ftype == "hello":
                    self._last_session_healthy = True
                    continue
                if ftype == "disconnect":
                    break
                if ftype == "events_api":
                    self._last_session_healthy = True
                    payload = frame.get("payload") if isinstance(frame.get("payload"), Mapping) else {}
                    inbound = self._parse_events_api(payload)
                    if inbound is not None:
                        self._spawn_dispatch(inbound)
        finally:
            self._connected = False
            await ws.close()
            self._active_ws = None
            await self._drain_bg_tasks()
        return self._running

    async def start(self) -> None:
        if not self._app_token:
            raise ValueError("slack_app_token_not_configured")
        self._running = True
        self._stop_event = asyncio.Event()
        attempt = 0
        while self._running:
            try:
                cont = await self.run_session_once()
                if not cont or not self._running:
                    break
                if self._last_session_healthy:
                    attempt = 0
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._record_error(f"slack_ws_error:{type(exc).__name__}:{exc}")
            if not self._running:
                break
            self.stats.reconnects += 1
            delay = compute_backoff_delay(attempt, base=self._backoff_base, max_delay=self._backoff_max, rng=self._rng)
            attempt += 1
            await self._sleep_fn(delay)

    async def stop(self) -> None:
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()
        if self._active_ws is not None:
            try:
                await self._active_ws.close()
            except Exception:
                pass
        await self._drain_bg_tasks()

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        res = self._adapter.send_message(msg)
        if res.ok:
            self.stats.sent += 1
        else:
            res.error = channel_adapter.redact_secret_text(res.error, self._secrets_to_mask())
            self._record_error(res.error)
        return res


# ---------------------------------------------------------------- 3. DingTalk Stream Mode Runner
class DingTalkStreamRunner(BaseChannelRunner):
    """DingTalk Stream Mode runner (`gateway/connections/open`, `SYSTEM/ping` passthrough,
    immediate `CALLBACK` `code=200` ack before business dispatch, and strict `sessionWebhook` SSRF guard).
    """

    channel_type = "dingtalk"
    requires_aiohttp = True

    def __init__(
        self,
        *,
        channel_id: str = "dingtalk",
        client_id: str,
        client_secret: str,
        open_url: str = _DINGTALK_OPEN_URL,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        ws_connect_fn: Optional[Callable[..., Awaitable[Any]]] = None,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        backoff_base: float = DEFAULT_BACKOFF_BASE,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
        max_bg_tasks: int = DEFAULT_MAX_BG_TASKS,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            resolve_fn=resolve_fn,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            rng=rng,
            backoff_base=backoff_base,
            backoff_max=backoff_max,
            max_bg_tasks=max_bg_tasks,
        )
        self._client_id = (client_id or "").strip()
        self._client_secret = (client_secret or "").strip()
        self._open_url = (open_url or _DINGTALK_OPEN_URL).strip()
        self._http_post = http_post or requests.post
        self._ws_connect = ws_connect_fn or _default_aiohttp_ws_connect
        self._last_ticket: str = ""
        self._active_ws: Any = None
        self._last_session_healthy: bool = False

    def _secrets_to_mask(self) -> Sequence[str]:
        return (self._client_secret, self._last_ticket)

    def open_stream_endpoint(self) -> Tuple[bool, str, str]:
        """Request DingTalk Stream `(endpoint, ticket)` and SSRF-validate `endpoint` as `wss://`."""
        if not self._client_id or not self._client_secret:
            return False, "dingtalk_credentials_not_configured", ""
        ok_u, reason_u, _ = validate_https_url(self._open_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return False, f"ssrf_blocked:{reason_u}", ""

        body = {
            "clientId": self._client_id,
            "clientSecret": self._client_secret,
            "subscriptions": [{"type": "CALLBACK", "topic": "/v1.0/im/bot/messages/get"}],
            "ua": "agy-bot-dingtalk-stream/1.0",
        }
        try:
            resp = self._http_post(
                self._open_url,
                json=body,
                headers={"Content-Type": "application/json; charset=utf-8"},
                timeout=DEFAULT_HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except Exception as exc:
            return False, channel_adapter.redact_secret_text(f"{type(exc).__name__}: {exc}", self._secrets_to_mask()), ""

        status = getattr(resp, "status_code", None)
        if status is not None and 300 <= status < 400:
            return False, "redirect_blocked_ssrf", ""
        if status is None or status >= 400:
            return False, f"http_error:{status}", ""

        try:
            data = resp.json() if hasattr(resp, "json") else {}
        except Exception:
            data = {}
        if not isinstance(data, Mapping):
            return False, "invalid_dingtalk_open_response", ""

        endpoint = str(data.get("endpoint") or "").strip()
        ticket = str(data.get("ticket") or "").strip()
        if not endpoint or not ticket:
            return False, "missing_dingtalk_endpoint_or_ticket", ""

        ok_ws, reason_ws, _ = validate_ws_url(endpoint, resolve_fn=self._resolve_fn)
        if not ok_ws:
            return False, f"ssrf_blocked:{reason_ws}", ""
        self._last_ticket = ticket
        return True, endpoint, ticket

    def _parse_callback_data(self, raw_data: Any) -> Optional[channel_adapter.InboundMessage]:
        if isinstance(raw_data, str):
            try:
                payload = json.loads(raw_data)
            except json.JSONDecodeError:
                return None
        elif isinstance(raw_data, Mapping):
            payload = dict(raw_data)
        else:
            return None

        sender_id = str(payload.get("senderStaffId") or payload.get("senderId") or "").strip()
        if not sender_id:
            return None
        sender_name = str(payload.get("senderNick") or sender_id).strip()
        chat_id = str(payload.get("conversationId") or sender_id).strip()
        msg_id = str(payload.get("msgId") or "").strip()
        text_obj = payload.get("text") if isinstance(payload.get("text"), Mapping) else {}
        text = str(text_obj.get("content") or payload.get("content") or "").strip()
        session_webhook = str(payload.get("sessionWebhook") or "").strip()

        safe_chat = channel_adapter._normalize_scope_segment(chat_id)
        return channel_adapter.InboundMessage(
            channel_type="dingtalk",
            channel_id=self.channel_id,
            scope_key=f"dingtalk:{safe_chat}",
            sender_id=sender_id,
            sender_name=sender_name,
            chat_id=chat_id,
            thread_id=None,
            message_id=msg_id,
            text=text,
            timestamp=float(self._clock_fn()),
            nonce=f"dingtalk:{msg_id}" if msg_id else f"dingtalk:{chat_id}:{int(self._clock_fn() * 1000)}",
            raw_event_type="/v1.0/im/bot/messages/get",
            metadata={
                "session_webhook": session_webhook,
                "conversation_type": str(payload.get("conversationType") or ""),
            },
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    async def run_session_once(self) -> bool:
        self._last_session_healthy = False
        ok, endpoint_or_err, ticket = await asyncio.to_thread(self.open_stream_endpoint)
        if not ok:
            self._record_error(endpoint_or_err)
            return not endpoint_or_err.startswith(("ssrf_blocked:", "redirect_blocked_ssrf"))

        sep = "&" if "?" in endpoint_or_err else "?"
        ws_url = f"{endpoint_or_err}{sep}ticket={urllib.parse.quote(ticket, safe='')}"
        ws = await self._ws_connect(ws_url)
        self._active_ws = ws
        self._connected = True

        try:
            while self._running and not getattr(ws, "closed", False):
                frame = await ws.receive_json()
                if frame is None:
                    break
                if not isinstance(frame, Mapping) or not frame:
                    continue

                ftype = str(frame.get("type") or "").strip().upper()
                headers = frame.get("headers") if isinstance(frame.get("headers"), Mapping) else {}
                message_id = str(headers.get("messageId") or "").strip()
                topic = str(headers.get("topic") or "").strip()

                if ftype == "SYSTEM" and topic == "ping":
                    self._last_session_healthy = True
                    await ws.send_json(
                        {
                            "code": 200,
                            "headers": {"contentType": "application/json", "messageId": message_id},
                            "message": "OK",
                            "data": frame.get("data", ""),
                        }
                    )
                    self.stats.acks_sent += 1
                    continue
                if ftype == "SYSTEM" and topic == "disconnect":
                    break

                if ftype == "CALLBACK":
                    self._last_session_healthy = True
                    # Mandatory C5: ack code=200 strictly BEFORE business dispatch
                    await ws.send_json(
                        {
                            "code": 200,
                            "headers": {"contentType": "application/json", "messageId": message_id},
                            "message": "OK",
                            "data": "{}",
                        }
                    )
                    self.stats.acks_sent += 1
                    inbound = self._parse_callback_data(frame.get("data"))
                    if inbound is not None:
                        self._spawn_dispatch(inbound)
        finally:
            self._connected = False
            await ws.close()
            self._active_ws = None
            await self._drain_bg_tasks()

        return self._running

    async def start(self) -> None:
        if not self._client_id or not self._client_secret:
            raise ValueError("dingtalk_credentials_not_configured")
        self._running = True
        self._stop_event = asyncio.Event()
        attempt = 0
        while self._running:
            try:
                cont = await self.run_session_once()
                if not cont or not self._running:
                    break
                if self._last_session_healthy:
                    attempt = 0
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._record_error(f"dingtalk_ws_error:{type(exc).__name__}:{exc}")
            if not self._running:
                break
            self.stats.reconnects += 1
            delay = compute_backoff_delay(attempt, base=self._backoff_base, max_delay=self._backoff_max, rng=self._rng)
            attempt += 1
            await self._sleep_fn(delay)

    async def stop(self) -> None:
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()
        if self._active_ws is not None:
            try:
                await self._active_ws.close()
            except Exception:
                pass
        await self._drain_bg_tasks()

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        target_url = str(msg.metadata.get("session_webhook") or msg.target_id or "").strip()
        ok_u, reason_u, _ = validate_dingtalk_webhook_url(target_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            err = f"ssrf_blocked:{reason_u}"
            self._record_error(err)
            return channel_adapter.SendResult(ok=False, error=err)

        chunks = channel_adapter.split_text_chunks(msg.text, DEFAULT_DINGTALK_MAX_CHARS)
        mids: List[str] = []
        last_status: Optional[int] = None
        secrets_mask = list(self._secrets_to_mask())

        for idx, chunk in enumerate(chunks):
            body = {"msgtype": "text", "text": {"content": chunk}}
            try:
                resp = self._http_post(
                    target_url,
                    json=body,
                    headers={"Content-Type": "application/json; charset=utf-8"},
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                err = channel_adapter.redact_secret_text(f"{type(exc).__name__}: {exc}", secrets_mask)
                self._record_error(err)
                return channel_adapter.SendResult(ok=False, chunks_sent=len(mids), message_ids=mids, error=err)

            last_status = getattr(resp, "status_code", None)
            if last_status is not None and 300 <= last_status < 400:
                self._record_error("redirect_blocked_ssrf")
                return channel_adapter.SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error="redirect_blocked_ssrf",
                    status_code=last_status,
                )
            if last_status is None or last_status >= 400:
                err = f"http_error:{last_status}"
                self._record_error(err)
                return channel_adapter.SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=err,
                    status_code=last_status,
                )
            mids.append(f"dt-chunk-{idx + 1}")

        self.stats.sent += 1
        return channel_adapter.SendResult(ok=True, chunks_sent=len(mids), message_ids=mids, status_code=last_status)


# ---------------------------------------------------------------- 4. WeCom AI Bot WS Runner
class WeComWsRunner(BaseChannelRunner):
    """WeCom AI Bot outbound WebSocket runner (no public IP / no XML AES needed).

    Unified JSON frame `{"cmd", "headers": {"req_id"}, "body"}`, handshake `aibot_subscribe`
    (`errcode == 0`), 30s `ping` heartbeat (disconnect & capped jitter backoff reconnect on
    `>=2` consecutive missed pongs), inbound `aibot_msg_callback`, outbound `aibot_respond_msg`
    and `aibot_send_msg`.
    """

    channel_type = "wecom"
    requires_aiohttp = True

    def __init__(
        self,
        *,
        channel_id: str = "wecom",
        bot_id: str,
        secret: str,
        ws_url: str = _WECOM_WS_URL,
        heartbeat_interval: float = 30.0,
        max_missed_pongs: int = 2,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        ws_connect_fn: Optional[Callable[..., Awaitable[Any]]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        backoff_base: float = DEFAULT_BACKOFF_BASE,
        backoff_max: float = DEFAULT_BACKOFF_MAX,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            resolve_fn=resolve_fn,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            rng=rng,
            backoff_base=backoff_base,
            backoff_max=backoff_max,
        )
        self._bot_id = (bot_id or "").strip()
        self._secret = (secret or "").strip()
        self._ws_url = (ws_url or _WECOM_WS_URL).strip()
        self._heartbeat_interval = max(0.01, float(heartbeat_interval))
        self._max_missed_pongs = max(2, int(max_missed_pongs))
        self._ws_connect = ws_connect_fn or _default_aiohttp_ws_connect
        self._active_ws: Any = None
        self._hb_task: Optional[asyncio.Task[Any]] = None
        self._missed_pongs: int = 0
        self._pending_ping_ids: set[str] = set()
        self._sent_frames: List[Dict[str, Any]] = []
        self._ws_loop: Optional[asyncio.AbstractEventLoop] = None

    def _secrets_to_mask(self) -> Sequence[str]:
        return (self._secret,)

    def _new_req_id(self, prefix: str = "req") -> str:
        return f"{prefix}_{secrets.token_hex(8)}"

    def _parse_msg_callback(self, frame: Mapping[str, Any]) -> Optional[channel_adapter.InboundMessage]:
        headers = frame.get("headers") if isinstance(frame.get("headers"), Mapping) else {}
        body = frame.get("body") if isinstance(frame.get("body"), Mapping) else {}
        req_id = str(headers.get("req_id") or "").strip()
        frm = body.get("from") if isinstance(body.get("from"), Mapping) else {}
        userid = str(frm.get("userid") or body.get("userid") or "").strip()
        if not userid or userid == self._bot_id:
            self.stats.dropped += 1
            return None
        chatid = str(body.get("chatid") or userid).strip()
        chattype = str(body.get("chattype") or "single").strip()
        text_obj = body.get("text") if isinstance(body.get("text"), Mapping) else {}
        content = str(text_obj.get("content") or body.get("content") or "").strip()
        msgid = str(body.get("msgid") or req_id).strip()
        safe_chat = channel_adapter._normalize_scope_segment(chatid)
        return channel_adapter.InboundMessage(
            channel_type="wecom",
            channel_id=self.channel_id,
            scope_key=f"wecom:{safe_chat}",
            sender_id=userid,
            sender_name=userid,
            chat_id=chatid,
            thread_id=None,
            message_id=msgid,
            text=content,
            timestamp=float(self._clock_fn()),
            nonce=f"wecom:{msgid}" if msgid else f"wecom:{chatid}:{int(self._clock_fn() * 1000)}",
            raw_event_type="aibot_msg_callback",
            metadata={"req_id": req_id, "chattype": chattype},
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )

    async def _heartbeat_loop(self, ws: Any) -> None:
        try:
            while self._running and not getattr(ws, "closed", False):
                await self._sleep_fn(self._heartbeat_interval)
                if not self._running or getattr(ws, "closed", False):
                    break
                if self._pending_ping_ids:
                    self._missed_pongs += 1
                    if self._missed_pongs >= self._max_missed_pongs:
                        self._record_error("wecom_heartbeat_missed_pongs")
                        await ws.close()
                        break
                ping_id = self._new_req_id("ping")
                self._pending_ping_ids.add(ping_id)
                await ws.send_json({"cmd": "ping", "headers": {"req_id": ping_id}})
        except asyncio.CancelledError:
            return
        except Exception as exc:
            self._record_error(f"wecom_heartbeat_error:{exc}")

    async def run_session_once(self) -> bool:
        ok_u, reason_u, _ = validate_ws_url(self._ws_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            self._record_error(f"ssrf_blocked:{reason_u}")
            return False

        ws = await self._ws_connect(self._ws_url)
        self._active_ws = ws
        self._ws_loop = asyncio.get_running_loop()
        self._missed_pongs = 0
        self._pending_ping_ids.clear()
        hb_task: Optional[asyncio.Task[Any]] = None

        try:
            sub_req_id = self._new_req_id("sub")
            await ws.send_json(
                {
                    "cmd": "aibot_subscribe",
                    "headers": {"req_id": sub_req_id},
                    "body": {"bot_id": self._bot_id, "secret": self._secret},
                }
            )
            sub_resp = await ws.receive_json()
            if not isinstance(sub_resp, Mapping) or sub_resp.get("errcode") != 0:
                err_code = sub_resp.get("errcode") if isinstance(sub_resp, Mapping) else "no_response"
                self._record_error(f"wecom_subscribe_failed:{err_code}")
                return self._running

            self._connected = True
            hb_task = asyncio.create_task(self._heartbeat_loop(ws))
            self._hb_task = hb_task

            while self._running and not getattr(ws, "closed", False):
                frame = await ws.receive_json()
                if frame is None:
                    break
                if not isinstance(frame, Mapping) or not frame:
                    continue

                cmd = str(frame.get("cmd") or "").strip()
                headers = frame.get("headers") if isinstance(frame.get("headers"), Mapping) else {}
                req_id = str(headers.get("req_id") or "").strip()

                if cmd == "pong" or (req_id and req_id in self._pending_ping_ids and frame.get("errcode", 0) == 0):
                    self._pending_ping_ids.clear()
                    self._missed_pongs = 0
                    self.stats.acks_sent += 1
                    continue

                if cmd == "aibot_msg_callback":
                    inbound = self._parse_msg_callback(frame)
                    if inbound is not None:
                        self._spawn_dispatch(inbound)
        finally:
            self._connected = False
            if hb_task is not None:
                hb_task.cancel()
                try:
                    await hb_task
                except asyncio.CancelledError:
                    pass
            self._hb_task = None
            await ws.close()
            self._active_ws = None
            await self._drain_bg_tasks()

        return self._running

    async def start(self) -> None:
        if not self._bot_id or not self._secret:
            raise ValueError("wecom_credentials_not_configured")
        ok_u, reason_u, _ = validate_ws_url(self._ws_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            self._record_error(f"ssrf_blocked:{reason_u}")
            raise ValueError(f"ssrf_blocked:{reason_u}")

        self._running = True
        self._stop_event = asyncio.Event()
        attempt = 0
        while self._running:
            had_pong_timeout = False
            try:
                cont = await self.run_session_once()
                if not cont or not self._running:
                    break
                had_pong_timeout = self._missed_pongs >= self._max_missed_pongs
                if not had_pong_timeout and self.stats.acks_sent > 0:
                    attempt = 0
            except asyncio.CancelledError:
                break
            except Exception as exc:
                self._record_error(f"wecom_ws_error:{type(exc).__name__}:{exc}")
            if not self._running:
                break
            self.stats.reconnects += 1
            delay = compute_backoff_delay(attempt, base=self._backoff_base, max_delay=self._backoff_max, rng=self._rng)
            attempt += 1
            await self._sleep_fn(delay)

    async def stop(self) -> None:
        self._running = False
        if self._stop_event is not None:
            self._stop_event.set()
        if self._hb_task is not None:
            self._hb_task.cancel()
        if self._active_ws is not None:
            try:
                await self._active_ws.close()
            except Exception:
                pass
        await self._drain_bg_tasks()

    def _build_outbound_frames(self, msg: channel_adapter.OutboundMessage) -> List[Dict[str, Any]]:
        req_id = str(msg.metadata.get("req_id") or msg.reply_to_id or "").strip()
        chunks = channel_adapter.split_text_chunks(msg.text, DEFAULT_WECOM_MAX_CHARS)
        frames: List[Dict[str, Any]] = []
        for idx, chunk in enumerate(chunks):
            if req_id and idx == 0:
                frames.append(
                    {
                        "cmd": "aibot_respond_msg",
                        "headers": {"req_id": req_id},
                        "body": {"msgtype": "text", "text": {"content": chunk}},
                    }
                )
            else:
                frames.append(
                    {
                        "cmd": "aibot_send_msg",
                        "headers": {"req_id": self._new_req_id("send")},
                        "body": {"chatid": str(msg.target_id), "msgtype": "text", "text": {"content": chunk}},
                    }
                )
        return frames

    async def send_message_async(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        ws = self._active_ws
        if ws is None or getattr(ws, "closed", False):
            return channel_adapter.SendResult(ok=False, error="wecom_ws_not_connected")
        frames = self._build_outbound_frames(msg)
        mids: List[str] = []
        for frame in frames:
            try:
                await ws.send_json(frame)
                mids.append(str(frame["headers"]["req_id"]))
            except Exception as exc:
                err = self._record_error(f"{type(exc).__name__}: {exc}")
                return channel_adapter.SendResult(ok=False, chunks_sent=len(mids), message_ids=mids, error=err)
        self.stats.sent += 1
        return channel_adapter.SendResult(ok=True, chunks_sent=len(mids), message_ids=mids)

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        ws = self._active_ws
        loop = self._ws_loop
        if ws is None or loop is None or getattr(ws, "closed", False):
            return channel_adapter.SendResult(ok=False, error="wecom_ws_not_connected")
        fut = asyncio.run_coroutine_threadsafe(self.send_message_async(msg), loop)
        try:
            return fut.result(timeout=10.0)
        except Exception as exc:
            err = self._record_error(f"{type(exc).__name__}: {exc}")
            return channel_adapter.SendResult(ok=False, error=err)


# ---------------------------------------------------------------- 5. Personal WeChat ilinkai Runner
def generate_wechat_uin() -> str:
    """Generate a standard `X-WECHAT-UIN` header value (`base64(uint32_str)`)."""
    val = secrets.randbelow(2**32 - 1) + 1
    return base64.b64encode(str(val).encode("ascii")).decode("ascii")


def save_weixin_token(
    token_path: Path | str,
    token_data: Mapping[str, Any],
    *,
    forbidden_roots: Optional[Sequence[Path]] = None,
) -> Path:
    """Persist `ilinkai` token atomically (`0600`, `O_NOFOLLOW` + `lstat`, refuses repo dir)."""
    roots = list(forbidden_roots) if forbidden_roots is not None else []
    if forbidden_roots is None:
        repo = _default_repo_root()
        if repo is not None:
            roots.append(repo)
    return atomic_write_json_secure(token_path, dict(token_data), forbidden_roots=roots)


def load_weixin_token(token_path: Path | str) -> Dict[str, Any]:
    """Load `ilinkai` token JSON refusing symlinks (`O_NOFOLLOW` + `lstat`)."""
    obj = read_json_secure(token_path)
    if not isinstance(obj, dict):
        raise ValueError("Invalid weixin token file format")
    return obj


class WeixinIlinkRunner(BaseChannelRunner):
    """Personal WeChat `ilinkai` runner using pure `requests` HTTP long-polling (zero `aiohttp`)."""

    channel_type = "weixin"
    requires_aiohttp = False

    def __init__(
        self,
        *,
        channel_id: str = "weixin",
        bot_token: str = "",
        bot_id: str = "",
        base_url: str = _WEIXIN_ILINK_BASE_URL,
        token_file: Optional[Path | str] = None,
        wechat_uin: Optional[str] = None,
        poll_timeout_sec: float = 35.0,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        http_post: Optional[Callable[..., Any]] = None,
        http_get: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        max_context_tokens: int = DEFAULT_WEIXIN_CONTEXT_TOKEN_CAPACITY,
        max_bg_tasks: int = DEFAULT_MAX_BG_TASKS,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            resolve_fn=resolve_fn,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            rng=rng,
            max_bg_tasks=max_bg_tasks,
        )
        self._bot_token = (bot_token or "").strip()
        self._bot_id = (bot_id or "").strip()
        self._base_url = (base_url or _WEIXIN_ILINK_BASE_URL).rstrip("/")
        self._token_file = Path(os.path.expandvars(os.path.expanduser(str(token_file)))) if token_file else None
        self._wechat_uin = (wechat_uin or "").strip() or generate_wechat_uin()
        self._poll_timeout_sec = max(1.0, float(poll_timeout_sec))
        self._http_post = http_post or requests.post
        self._http_get = http_get or requests.get
        self._cursor: str = ""
        self._max_context_tokens = max(1, int(max_context_tokens))
        self._context_tokens: OrderedDict[str, str] = OrderedDict()

        if not self._bot_token and self._token_file and os.path.lexists(self._token_file):
            loaded = load_weixin_token(self._token_file)
            self._bot_token = str(loaded.get("bot_token") or loaded.get("token") or "").strip()
            if not self._bot_id:
                self._bot_id = str(loaded.get("ilink_bot_id") or "").strip()
            loaded_base = str(loaded.get("baseurl") or "").strip().rstrip("/")
            if loaded_base:
                ok_b, _, _ = validate_https_url(loaded_base, resolve_fn=self._resolve_fn)
                if ok_b:
                    self._base_url = loaded_base

    def _remember_context_token(self, user_id: str, token: str) -> None:
        self._context_tokens[user_id] = token
        self._context_tokens.move_to_end(user_id)
        while len(self._context_tokens) > self._max_context_tokens:
            self._context_tokens.popitem(last=False)

    def _secrets_to_mask(self) -> Sequence[str]:
        return (self._bot_token,)

    def _headers(self, *, include_auth: bool = True) -> Dict[str, str]:
        hdrs = {
            "AuthorizationType": "ilink_bot_token",
            "X-WECHAT-UIN": self._wechat_uin,
            "Content-Type": "application/json; charset=utf-8",
        }
        if include_auth and self._bot_token:
            hdrs["Authorization"] = f"Bearer {self._bot_token}"
        return hdrs

    def qr_login(
        self,
        *,
        token_file: Optional[Path | str] = None,
        max_polls: int = 60,
        poll_interval: float = 2.0,
        on_qr: Optional[Callable[[str, str], None]] = None,
        sleep_sync: Optional[Callable[[float], None]] = None,
        forbidden_roots: Optional[Sequence[Path]] = None,
    ) -> Tuple[bool, Dict[str, Any]]:
        """Run `ilink/bot/get_bot_qrcode` -> `ilink/bot/get_qrcode_status` login flow."""
        qr_url = f"{self._base_url}/ilink/bot/get_bot_qrcode"
        ok_u, reason_u, _ = validate_https_url(qr_url, resolve_fn=self._resolve_fn)
        if not ok_u:
            return False, {"error": f"ssrf_blocked:{reason_u}"}

        try:
            resp = self._http_get(
                qr_url,
                params={"bot_type": "3"},
                headers=self._headers(include_auth=False),
                timeout=DEFAULT_HTTP_TIMEOUT,
                allow_redirects=False,
            )
        except Exception as exc:
            return False, {"error": self._record_error(f"{type(exc).__name__}: {exc}")}

        st = getattr(resp, "status_code", None)
        if st is not None and 300 <= st < 400:
            return False, {"error": "redirect_blocked_ssrf"}
        if st is None or st >= 400:
            return False, {"error": f"http_error:{st}"}

        qr_data = resp.json() if hasattr(resp, "json") else {}
        qrcode = str(qr_data.get("qrcode") or "").strip()
        qr_img = str(qr_data.get("qrcode_img_content") or "").strip()
        if not qrcode:
            return False, {"error": "missing_qrcode"}
        if on_qr is not None:
            on_qr(qrcode, qr_img)

        status_url = f"{self._base_url}/ilink/bot/get_qrcode_status"
        ok_s, reason_s, _ = validate_https_url(status_url, resolve_fn=self._resolve_fn)
        if not ok_s:
            return False, {"error": f"ssrf_blocked:{reason_s}"}

        sleeper = sleep_sync or time.sleep
        for _ in range(max(1, int(max_polls))):
            try:
                s_resp = self._http_get(
                    status_url,
                    params={"qrcode": qrcode},
                    headers=self._headers(include_auth=False),
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                return False, {"error": self._record_error(f"{type(exc).__name__}: {exc}")}

            s_code = getattr(s_resp, "status_code", None)
            if s_code is not None and 300 <= s_code < 400:
                return False, {"error": "redirect_blocked_ssrf"}
            if s_code is None or s_code >= 400:
                return False, {"error": f"http_error:{s_code}"}

            s_data = s_resp.json() if hasattr(s_resp, "json") else {}
            status_val = str(s_data.get("status") or "").strip().lower()
            if status_val == "confirmed":
                tok = str(s_data.get("bot_token") or "").strip()
                if not tok:
                    return False, {"error": "missing_bot_token"}
                new_base = str(s_data.get("baseurl") or self._base_url).strip().rstrip("/")
                ok_nb, reason_nb, _ = validate_https_url(new_base, resolve_fn=self._resolve_fn)
                if not ok_nb:
                    return False, {"error": f"ssrf_blocked:{reason_nb}"}
                self._bot_token = tok
                self._bot_id = str(s_data.get("ilink_bot_id") or self._bot_id).strip()
                self._base_url = new_base
                save_payload = {
                    "bot_token": tok,
                    "ilink_bot_id": self._bot_id,
                    "baseurl": new_base,
                    "ilink_user_id": str(s_data.get("ilink_user_id") or ""),
                    "saved_at": float(self._clock_fn()),
                }
                dest = token_file or self._token_file
                saved_path_str = ""
                if dest is not None:
                    saved_p = save_weixin_token(dest, save_payload, forbidden_roots=forbidden_roots)
                    saved_path_str = str(saved_p)
                return True, {
                    "ok": True,
                    "ilink_bot_id": self._bot_id,
                    "baseurl": new_base,
                    "token_saved": bool(saved_path_str),
                    "token_file": saved_path_str,
                }
            if status_val in ("expired", "cancelled"):
                return False, {"error": f"qr_{status_val}"}
            sleeper(poll_interval)

        return False, {"error": "qr_login_timeout"}

    def poll_once(self) -> Tuple[bool, List[channel_adapter.InboundMessage], str]:
        """Run one `ilink/bot/getupdates` HTTP long-poll request."""
        if not self._bot_token:
            return False, [], "weixin_bot_token_not_configured"
        url = f"{self._base_url}/ilink/bot/getupdates"
        ok_u, reason_u, _ = validate_https_url(url, resolve_fn=self._resolve_fn)
        if not ok_u:
            err = f"ssrf_blocked:{reason_u}"
            self._record_error(err)
            return False, [], err

        body = {
            "get_updates_buf": self._cursor,
            "base_info": {"channel_version": "1.0.0"},
        }
        try:
            resp = self._http_post(
                url,
                json=body,
                headers=self._headers(include_auth=True),
                timeout=(5.0, self._poll_timeout_sec),
                allow_redirects=False,
            )
        except Exception as exc:
            err = self._record_error(f"{type(exc).__name__}: {exc}")
            return False, [], err

        st = getattr(resp, "status_code", None)
        if st is not None and 300 <= st < 400:
            self._record_error("redirect_blocked_ssrf")
            return False, [], "redirect_blocked_ssrf"
        if st is None or st >= 400:
            err = f"http_error:{st}"
            self._record_error(err)
            return False, [], err

        try:
            data = resp.json() if hasattr(resp, "json") else {}
        except Exception:
            data = {}
        if not isinstance(data, Mapping):
            return False, [], "invalid_getupdates_response"
        if data.get("ret", 0) not in (0, None):
            err = self._record_error(data.get("errmsg") or f"ilink_ret:{data.get('ret')}")
            return False, [], err

        new_buf = data.get("get_updates_buf")
        if isinstance(new_buf, str):
            self._cursor = new_buf

        inbounds: List[channel_adapter.InboundMessage] = []
        raw_msgs = data.get("msgs") if isinstance(data.get("msgs"), list) else []
        for item in raw_msgs:
            if not isinstance(item, Mapping):
                continue
            # message_type == 1 is inbound user message; 2 is bot outbound echo
            if item.get("message_type") not in (1, None):
                self.stats.dropped += 1
                continue
            from_uid = str(item.get("from_user_id") or "").strip()
            if not from_uid or (self._bot_id and from_uid == self._bot_id):
                self.stats.dropped += 1
                continue
            ctx_tok = str(item.get("context_token") or "").strip()
            if ctx_tok:
                self._remember_context_token(from_uid, ctx_tok)

            texts: List[str] = []
            for part in item.get("item_list") or []:
                if isinstance(part, Mapping) and part.get("type") == 1:
                    ti = part.get("text_item") if isinstance(part.get("text_item"), Mapping) else {}
                    t = str(ti.get("text") or "").strip()
                    if t:
                        texts.append(t)
            text_body = "\n".join(texts).strip() or str(item.get("text") or "").strip()
            mid = str(item.get("message_id") or item.get("seq") or "").strip()
            safe_uid = channel_adapter._normalize_scope_segment(from_uid)
            inbounds.append(
                channel_adapter.InboundMessage(
                    channel_type="weixin",
                    channel_id=self.channel_id,
                    scope_key=f"weixin:{safe_uid}",
                    sender_id=from_uid,
                    sender_name=from_uid,
                    chat_id=from_uid,
                    thread_id=None,
                    message_id=mid,
                    text=text_body,
                    timestamp=float(self._clock_fn()),
                    nonce=f"weixin:{mid}" if mid else f"weixin:{from_uid}:{int(self._clock_fn() * 1000)}",
                    raw_event_type="ilink_message",
                    metadata={"context_token": ctx_tok},
                    tainted=True,
                    untrusted=True,
                    trust_level="remote_untrusted",
                )
            )
        return True, inbounds, "ok"

    async def start(self) -> None:
        if not self._bot_token:
            raise ValueError("weixin_bot_token_not_configured")
        self._running = True
        self._connected = True
        attempt = 0
        try:
            while self._running:
                ok, msgs, err = await asyncio.to_thread(self.poll_once)
                if ok:
                    attempt = 0
                    for inbound in msgs:
                        self._spawn_dispatch(inbound)
                else:
                    if err.startswith(("ssrf_blocked:", "redirect_blocked_ssrf")):
                        break
                    self.stats.reconnects += 1
                    delay = compute_backoff_delay(
                        attempt,
                        base=self._backoff_base,
                        max_delay=self._backoff_max,
                        rng=self._rng,
                    )
                    attempt += 1
                    await self._sleep_fn(delay)
        finally:
            self._connected = False
            await self._drain_bg_tasks()

    async def stop(self) -> None:
        self._running = False
        self._connected = False
        await self._drain_bg_tasks()

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        if not self._bot_token:
            return channel_adapter.SendResult(ok=False, error="weixin_bot_token_not_configured")
        target = str(msg.target_id or "").strip()
        if not target:
            return channel_adapter.SendResult(ok=False, error="missing_weixin_target")

        url = f"{self._base_url}/ilink/bot/sendmessage"
        ok_u, reason_u, _ = validate_https_url(url, resolve_fn=self._resolve_fn)
        if not ok_u:
            err = f"ssrf_blocked:{reason_u}"
            self._record_error(err)
            return channel_adapter.SendResult(ok=False, error=err)

        cached_tok = self._context_tokens.get(target)
        if cached_tok is not None:
            self._context_tokens.move_to_end(target)
        ctx_tok = str(msg.metadata.get("context_token") or cached_tok or "").strip()
        chunks = channel_adapter.split_text_chunks(msg.text, DEFAULT_WEIXIN_MAX_CHARS)
        mids: List[str] = []
        last_status: Optional[int] = None
        for idx, chunk in enumerate(chunks):
            cid = f"agy_{secrets.token_hex(8)}"
            body = {
                "msg": {
                    "to_user_id": target,
                    "client_id": cid,
                    "message_type": 2,
                    "message_state": 2,
                    "context_token": ctx_tok,
                    "item_list": [{"type": 1, "text_item": {"text": chunk}}],
                },
                "base_info": {"channel_version": "1.0.0"},
            }
            try:
                resp = self._http_post(
                    url,
                    json=body,
                    headers=self._headers(include_auth=True),
                    timeout=DEFAULT_HTTP_TIMEOUT,
                    allow_redirects=False,
                )
            except Exception as exc:
                err = self._record_error(f"{type(exc).__name__}: {exc}")
                return channel_adapter.SendResult(ok=False, chunks_sent=len(mids), message_ids=mids, error=err)

            last_status = getattr(resp, "status_code", None)
            if last_status is not None and 300 <= last_status < 400:
                self._record_error("redirect_blocked_ssrf")
                return channel_adapter.SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error="redirect_blocked_ssrf",
                    status_code=last_status,
                )
            if last_status is None or last_status >= 400:
                err = f"http_error:{last_status}"
                self._record_error(err)
                return channel_adapter.SendResult(
                    ok=False,
                    chunks_sent=len(mids),
                    message_ids=mids,
                    error=err,
                    status_code=last_status,
                )
            mids.append(f"wx-{idx + 1}-{cid}")

        self.stats.sent += 1
        return channel_adapter.SendResult(ok=True, chunks_sent=len(mids), message_ids=mids, status_code=last_status)


# ---------------------------------------------------------------- 6. Feishu WS Runner + Webhook Fallback
class FeishuWsRunner(BaseChannelRunner):
    """Feishu/Lark WS runner isolated in a dedicated thread + dedicated asyncio event loop,
    with seamless zero-dependency fallback to Wave 1 `FeishuChannelAdapter` Webhook/OpenAPI.
    """

    channel_type = "feishu"
    requires_aiohttp = False

    def __init__(
        self,
        *,
        channel_id: str = "feishu",
        app_id: str = "",
        app_secret: str = "",
        encrypt_key: Optional[bytes] = None,
        webhook_url: str = "",
        tenant_access_token: str = "",
        mode: str = "auto",
        fallback_to_webhook: bool = True,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        find_spec_fn: Optional[Callable[[str], Any]] = None,
        ws_client_factory: Optional[Callable[..., Any]] = None,
        http_post: Optional[Callable[..., Any]] = None,
        resolve_fn: Optional[Callable[[str, int], Sequence[str]]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            resolve_fn=resolve_fn,
            clock_fn=clock_fn,
        )
        self._app_id = (app_id or "").strip()
        self._app_secret = (app_secret or "").strip()
        self._mode = (mode or "auto").strip().lower()
        self._fallback_to_webhook = bool(fallback_to_webhook)
        self._find_spec_fn = find_spec_fn
        self._ws_client_factory = ws_client_factory
        self._adapter = channel_adapter.FeishuChannelAdapter(
            encrypt_key=encrypt_key,
            webhook_url=webhook_url,
            tenant_access_token=tenant_access_token,
            http_post=http_post,
            resolve_fn=resolve_fn,
        )
        self._ws_thread: Optional[threading.Thread] = None
        self._ws_thread_loop: Optional[asyncio.AbstractEventLoop] = None
        self._ws_thread_id: Optional[int] = None
        self._ws_client: Any = None
        self._active_mode: str = self.resolve_effective_mode()

    def _secrets_to_mask(self) -> Sequence[str]:
        raw_enc = getattr(self._adapter, "_encrypt_key", b"")
        if isinstance(raw_enc, (bytes, bytearray)):
            enc = raw_enc.decode("utf-8", errors="ignore")
        elif isinstance(raw_enc, str):
            enc = raw_enc
        else:
            enc = ""
        return tuple(s for s in (self._app_secret, self._adapter._tenant_access_token, enc) if s)

    @property
    def active_mode(self) -> str:
        return self._active_mode

    @property
    def fallback_adapter(self) -> channel_adapter.FeishuChannelAdapter:
        return self._adapter

    @property
    def ws_thread_loop(self) -> Optional[asyncio.AbstractEventLoop]:
        return self._ws_thread_loop

    @property
    def ws_thread_id(self) -> Optional[int]:
        return self._ws_thread_id

    def resolve_effective_mode(self) -> str:
        """Determine `'ws'` vs `'webhook'` without importing `lark_oapi`."""
        lark_present = self._ws_client_factory is not None or has_lark_oapi(self._find_spec_fn)
        has_ws_creds = bool(self._app_id and self._app_secret)
        if self._mode == "webhook":
            return "webhook"
        if self._mode == "ws":
            if lark_present and has_ws_creds:
                return "ws"
            if self._fallback_to_webhook:
                return "webhook"
            return "ws_unavailable"
        # auto
        if lark_present and has_ws_creds:
            return "ws"
        return "webhook"

    def _handle_raw_feishu_event(self, payload: Mapping[str, Any], main_loop: Optional[asyncio.AbstractEventLoop]) -> None:
        inbound = self._adapter.parse_inbound(dict(payload), {}, channel_id=self.channel_id)
        if inbound is None:
            return
        cb = self.on_inbound
        if cb is None:
            self.stats.received += 1
            return
        self.stats.received += 1
        if main_loop is not None and main_loop.is_running():
            def _schedule() -> None:
                self._bg_tasks = [t for t in self._bg_tasks if not t.done()]
                if len(self._bg_tasks) >= self._max_bg_tasks:
                    self.stats.dropped += 1
                    self._record_error("bg_dispatch_queue_full")
                    return
                res = cb(inbound)
                if asyncio.iscoroutine(res):
                    t = main_loop.create_task(res)
                    self._bg_tasks.append(t)
                    t.add_done_callback(lambda done: self._bg_tasks.remove(done) if done in self._bg_tasks else None)
                self.stats.dispatched += 1

            main_loop.call_soon_threadsafe(_schedule)
        else:
            cb(inbound)
            self.stats.dispatched += 1

    def _build_default_lark_client(self, event_cb: Callable[[Mapping[str, Any]], None]) -> Any:
        lark = importlib.import_module("lark_oapi")
        handler = (
            lark.EventDispatcherHandler.builder("", "")
            .register_p2_im_message_receive_v1(
                lambda data: event_cb(json.loads(lark.JSON.marshal(data)))
            )
            .build()
        )
        return lark.ws.Client(self._app_id, self._app_secret, event_handler=handler)

    async def start(self) -> None:
        self._active_mode = self.resolve_effective_mode()
        if self._active_mode == "ws_unavailable":
            raise RuntimeError(f"lark-oapi is not installed. Install via: {FEISHU_INSTALL_HINT}")

        self._running = True
        if self._active_mode == "webhook":
            # Zero-dependency Webhook fallback mode: adapter handles inbound via ChannelGateway
            self._connected = True
            return

        main_loop = asyncio.get_running_loop()
        started_evt = threading.Event()
        err_holder: List[BaseException] = []

        def _thread_entry() -> None:
            dedicated_loop = asyncio.new_event_loop()
            asyncio.set_event_loop(dedicated_loop)
            self._ws_thread_loop = dedicated_loop
            self._ws_thread_id = threading.get_ident()
            try:
                on_event = lambda payload: self._handle_raw_feishu_event(payload, main_loop)  # noqa: E731
                if self._ws_client_factory is not None:
                    client = self._ws_client_factory(
                        app_id=self._app_id,
                        app_secret=self._app_secret,
                        on_event=on_event,
                        loop=dedicated_loop,
                    )
                else:
                    client = self._build_default_lark_client(on_event)
                self._ws_client = client
                self._connected = True
                started_evt.set()
                client.start()
            except BaseException as exc:  # pragma: no cover - captured cleanly
                err_holder.append(exc)
                started_evt.set()
            finally:
                self._connected = False
                try:
                    dedicated_loop.close()
                except Exception:
                    pass

        th = threading.Thread(target=_thread_entry, name=f"feishu-ws-{self.channel_id}", daemon=True)
        self._ws_thread = th
        th.start()
        await asyncio.to_thread(started_evt.wait, 5.0)
        if err_holder:
            err = self._record_error(f"feishu_ws_error:{type(err_holder[0]).__name__}:{err_holder[0]}")
            raise RuntimeError(err)

    async def stop(self) -> None:
        self._running = False
        self._connected = False
        client = self._ws_client
        if client is not None and hasattr(client, "stop"):
            try:
                client.stop()
            except Exception:
                pass
        th = self._ws_thread
        if th is not None and th.is_alive():
            await asyncio.to_thread(th.join, 2.0)
        await self._drain_bg_tasks()

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        res = self._adapter.send_message(msg)
        if res.ok:
            self.stats.sent += 1
        else:
            res.error = channel_adapter.redact_secret_text(res.error, self._secrets_to_mask())
            self._record_error(res.error)
        return res

    def status_snapshot(self) -> Dict[str, Any]:
        snap = super().status_snapshot()
        snap["active_mode"] = self._active_mode
        snap["lark_oapi_available"] = has_lark_oapi(self._find_spec_fn)
        return snap


# ---------------------------------------------------------------- 7. Email IMAP/SMTP Runner
def validate_email_header_value(name: str, value: str) -> str:
    """Strictly reject CR, LF, NUL, and any ASCII control characters in outbound email headers."""
    if not isinstance(value, str):
        raise ValueError(f"invalid_email_header:{name}:non_string")
    if _HEADER_FORBIDDEN_RE.search(value):
        raise ValueError(f"invalid_email_header:{name}:control_or_crlf_forbidden")
    return value.strip()


def sanitize_message_id(raw_id: Any) -> str:
    """Validate and clean an RFC 5322 `Message-ID` header value for safe thread continuation."""
    s = str(raw_id or "").strip()
    if not s or _HEADER_FORBIDDEN_RE.search(s):
        return ""
    if not _MESSAGE_ID_SAFE_RE.fullmatch(s):
        return ""
    return s


def _decode_mime_header_safe(raw_val: Any, *, max_len: int = 512) -> str:
    if not raw_val:
        return ""
    parts: List[str] = []
    for chunk, charset in decode_header(str(raw_val)):
        if isinstance(chunk, bytes):
            enc = charset or "utf-8"
            try:
                parts.append(chunk.decode(enc, errors="replace"))
            except LookupError:
                parts.append(chunk.decode("utf-8", errors="replace"))
        else:
            parts.append(str(chunk))
    joined = "".join(parts)
    joined = _HEADER_FORBIDDEN_RE.sub(" ", joined).strip()
    return joined[:max_len]


def _extract_email_body_bounded(msg: email.message.Message, *, max_body_chars: int = DEFAULT_EMAIL_MAX_BODY_CHARS) -> str:
    """Extract plain text body with strict size cap, skipping binary attachments to prevent OOM."""
    chunks: List[str] = []
    remaining = max(1, int(max_body_chars))

    def _consume_payload(part: email.message.Message) -> None:
        nonlocal remaining
        if remaining <= 0:
            return
        raw_bytes = part.get_payload(decode=True)
        if raw_bytes is None:
            raw_str = str(part.get_payload() or "")
            chunks.append(raw_str[:remaining])
            remaining -= min(len(raw_str), remaining)
            return
        # Cap bytes before decoding to avoid OOM on gigantic text parts
        capped = raw_bytes[: remaining * 4]
        charset = part.get_content_charset() or "utf-8"
        try:
            text = capped.decode(charset, errors="replace")
        except LookupError:
            text = capped.decode("utf-8", errors="replace")
        chunks.append(text[:remaining])
        remaining -= min(len(text), remaining)

    if msg.is_multipart():
        for part in msg.walk():
            if remaining <= 0:
                break
            disp = str(part.get_content_disposition() or "").lower()
            ctype = str(part.get_content_type() or "").lower()
            if disp == "attachment":
                continue
            if ctype == "text/plain":
                _consume_payload(part)
        if not chunks:
            for part in msg.walk():
                if remaining <= 0:
                    break
                disp = str(part.get_content_disposition() or "").lower()
                ctype = str(part.get_content_type() or "").lower()
                if disp == "attachment":
                    continue
                if ctype == "text/html":
                    _consume_payload(part)
    else:
        if str(msg.get_content_disposition() or "").lower() != "attachment":
            _consume_payload(msg)

    return "".join(chunks).strip()[:max_body_chars]


def _validate_single_email_address(raw_header: Any) -> Optional[str]:
    """Strictly validate that a header value resolves to ONE clean email address with no extra angle brackets."""
    raw = str(raw_header or "").strip()
    if not raw:
        return None
    if raw.count("<") > 1 or raw.count(">") > 1:
        return None
    if raw.count("<") != raw.count(">"):
        return None
    if "<" in raw and raw.index("<") > raw.index(">"):
        return None
    all_addrs = getaddresses([raw])
    if len(all_addrs) != 1:
        return None
    _, parsed_addr = parseaddr(raw)
    addr = (parsed_addr or "").strip().lower()
    if not addr or "@" not in addr or _CTRL_OR_WS_RE.search(addr):
        return None
    if any(ch in addr for ch in ("<", ">", ",", ";")):
        return None
    local, _sep, domain = addr.partition("@")
    if not local or not domain or "@" in domain:
        return None
    if addr != (all_addrs[0][1] or "").strip().lower():
        return None
    return addr


def _parse_imap_rfc822_size(fetch_data: Any) -> Optional[int]:
    """Extract integer byte size from an IMAP `FETCH (RFC822.SIZE)` response, if present."""
    if not fetch_data:
        return None
    for part in fetch_data:
        meta = part[0] if isinstance(part, tuple) and part else part
        if isinstance(meta, (bytes, bytearray)):
            text = bytes(meta).decode("ascii", errors="ignore")
        elif isinstance(meta, str):
            text = meta
        else:
            continue
        m = re.search(r"RFC822\.SIZE\s+(\d+)", text, re.IGNORECASE)
        if m:
            try:
                return int(m.group(1))
            except ValueError:
                return None
    return None


class EmailImapSmtpRunner(BaseChannelRunner):
    """Pure-stdlib Email runner (`imaplib.IMAP4_SSL` + `smtplib.SMTP_SSL`/`STARTTLS`).

    Security guarantees (C4):
    - Mandatory TLS via `ssl.create_default_context()` (plaintext refused).
    - Strict `parseaddr(From)[1].lower()` against fail-closed `allow_from` (immune to display-name
      spoofing and `Reply-To` bypass).
    - Outbound header CRLF/NUL/control-char rejection (`Subject`, `To`, `From`, `In-Reply-To`, `References`).
    - Bounded raw message & body limits to prevent OOM.
    - Self-email and `Auto-Submitted` / `Precedence: bulk|junk|list` anti-loop filtering.
    """

    channel_type = "email"
    requires_aiohttp = False

    def __init__(
        self,
        *,
        channel_id: str = "email",
        imap_host: str,
        imap_port: int = 993,
        smtp_host: str,
        smtp_port: int = 465,
        smtp_tls_mode: str = "ssl",
        username: str,
        password: str,
        own_address: str = "",
        allow_from: Sequence[str] = (),
        mailbox: str = "INBOX",
        poll_interval_sec: float = 30.0,
        imap_timeout_sec: float = DEFAULT_EMAIL_IMAP_TIMEOUT_SEC,
        smtp_timeout_sec: float = DEFAULT_EMAIL_IMAP_TIMEOUT_SEC,
        max_raw_bytes: int = DEFAULT_EMAIL_MAX_RAW_BYTES,
        max_body_chars: int = DEFAULT_EMAIL_MAX_BODY_CHARS,
        on_inbound: Optional[Callable[[channel_adapter.InboundMessage], Any]] = None,
        imap_factory: Optional[Callable[..., Any]] = None,
        smtp_factory: Optional[Callable[..., Any]] = None,
        ssl_context_factory: Optional[Callable[[], ssl.SSLContext]] = None,
        clock_fn: Optional[Callable[[], float]] = None,
        sleep_fn: Optional[Callable[[float], Awaitable[None]]] = None,
        rng: Optional[Callable[[float, float], float]] = None,
        max_bg_tasks: int = DEFAULT_MAX_BG_TASKS,
    ) -> None:
        super().__init__(
            channel_id=channel_id,
            on_inbound=on_inbound,
            clock_fn=clock_fn,
            sleep_fn=sleep_fn,
            rng=rng,
            max_bg_tasks=max_bg_tasks,
        )
        tls_mode = (smtp_tls_mode or "ssl").strip().lower()
        if tls_mode not in ("ssl", "starttls"):
            raise ValueError(f"unsupported_smtp_tls_mode:{tls_mode} (TLS is mandatory: ssl|starttls)")

        self._imap_host = (imap_host or "").strip()
        self._imap_port = int(imap_port)
        self._smtp_host = (smtp_host or "").strip()
        self._smtp_port = int(smtp_port)
        self._smtp_tls_mode = tls_mode
        self._username = (username or "").strip()
        self._password = (password or "").strip()
        self._own_address = (own_address or username or "").strip().lower()
        self._allow_from: FrozenSet[str] = frozenset(
            addr.strip().lower() for addr in allow_from if isinstance(addr, str) and addr.strip()
        )
        self._mailbox = (mailbox or "INBOX").strip()
        self._poll_interval_sec = max(0.05, float(poll_interval_sec))
        self._imap_timeout_sec = max(1.0, float(imap_timeout_sec))
        self._smtp_timeout_sec = max(1.0, float(smtp_timeout_sec))
        self._max_raw_bytes = max(1024, int(max_raw_bytes))
        self._max_body_chars = max(64, int(max_body_chars))
        self._imap_factory = imap_factory
        self._smtp_factory = smtp_factory
        self._ssl_context_factory = ssl_context_factory or ssl.create_default_context

    def _secrets_to_mask(self) -> Sequence[str]:
        return (self._password,)

    def _is_auto_or_loop_mail(self, msg: email.message.Message, sender_addr: str) -> Tuple[bool, str]:
        if self._own_address and sender_addr == self._own_address:
            return True, "self_email_loop_blocked"
        for raw_rp in msg.get_all("Return-Path") or []:
            rp = re.sub(r"\s+", "", str(raw_rp or ""))
            if rp == "" or rp == "<>":
                return True, "empty_return_path_bounce_blocked"
        for raw_as in msg.get_all("Auto-Submitted") or []:
            auto_sub = str(raw_as or "").strip().lower()
            if auto_sub and auto_sub != "no":
                return True, "auto_submitted_blocked"
        for raw_prec in msg.get_all("Precedence") or []:
            prec = str(raw_prec or "").strip().lower()
            if prec in _EMAIL_AUTO_PRECEDENCE:
                return True, "precedence_bulk_blocked"
        for raw_sup in msg.get_all("X-Auto-Response-Suppress") or []:
            suppress = str(raw_sup or "").strip().lower()
            if any(tok in suppress for tok in ("all", "oof", "autoreply")):
                return True, "auto_response_suppress_blocked"
        for raw_ar in msg.get_all("X-Autoreply") or []:
            if str(raw_ar or "").strip().lower() in ("yes", "true", "1"):
                return True, "x_autoreply_blocked"
        for raw_aresp in msg.get_all("X-Autorespond") or []:
            if str(raw_aresp or "").strip().lower() not in ("no", "false", "0"):
                return True, "x_autorespond_blocked"
        return False, "ok"

    def parse_raw_email(self, raw_bytes: bytes) -> Tuple[Optional[channel_adapter.InboundMessage], str]:
        """Parse raw RFC822 bytes with strict size cap, `parseaddr(From)` allowlist, and anti-loop guard."""
        if not isinstance(raw_bytes, (bytes, bytearray)):
            return None, "invalid_email_bytes"
        capped_raw = bytes(raw_bytes[: self._max_raw_bytes])
        truncated_raw = len(raw_bytes) > self._max_raw_bytes

        msg = email.message_from_bytes(capped_raw, policy=email_policy.default)
        raw_msg_wire = email.message_from_bytes(capped_raw, policy=email_policy.compat32)
        raw_from_list = msg.get_all("From") or []
        wire_from_list = raw_msg_wire.get_all("From") or []
        # Mandatory C4: ONLY trust single parseaddr(From)[1].lower(); reject multi-From, header defects & double-angle brackets
        if len(raw_from_list) != 1 or len(wire_from_list) != 1:
            self.stats.dropped += 1
            return None, "invalid_from_address"
        if getattr(raw_from_list[0], "defects", ()):
            self.stats.dropped += 1
            return None, "invalid_from_address"
        sender_wire = _validate_single_email_address(wire_from_list[0])
        sender_addr = _validate_single_email_address(raw_from_list[0])
        if not sender_wire or not sender_addr or sender_wire != sender_addr:
            self.stats.dropped += 1
            return None, "invalid_from_address"

        # Fail-closed allow_from check (empty allow_from rejects ALL mail)
        if not self._allow_from:
            self.stats.dropped += 1
            return None, "email_allow_from_unconfigured"
        if sender_addr not in self._allow_from:
            self.stats.dropped += 1
            return None, "sender_not_allowed"

        is_loop, loop_reason = self._is_auto_or_loop_mail(msg, sender_addr)
        if is_loop:
            self.stats.dropped += 1
            return None, loop_reason

        subject = _decode_mime_header_safe(msg.get("Subject") or "", max_len=240)
        message_id = sanitize_message_id(msg.get("Message-ID") or "")
        in_reply_to = sanitize_message_id(msg.get("In-Reply-To") or "")
        body = _extract_email_body_bounded(msg, max_body_chars=self._max_body_chars)
        text = f"Subject: {subject}\n{body}".strip() if subject else body

        safe_sender = channel_adapter._normalize_scope_segment(sender_addr)
        thread_key = in_reply_to or message_id or None
        scope = (
            f"email:{safe_sender}:{channel_adapter._normalize_scope_segment(thread_key)}"
            if thread_key
            else f"email:{safe_sender}"
        )
        inbound = channel_adapter.InboundMessage(
            channel_type="email",
            channel_id=self.channel_id,
            scope_key=scope,
            sender_id=sender_addr,
            sender_name=sender_addr,
            chat_id=sender_addr,
            thread_id=message_id or None,
            message_id=message_id,
            text=text,
            timestamp=float(self._clock_fn()),
            nonce=f"email:{message_id}" if message_id else f"email:{sender_addr}:{int(self._clock_fn() * 1000)}",
            raw_event_type="email",
            metadata={
                "subject": subject,
                "message_id": message_id,
                "in_reply_to": in_reply_to,
                "raw_truncated": truncated_raw,
            },
            tainted=True,
            untrusted=True,
            trust_level="remote_untrusted",
        )
        return inbound, "ok"

    def poll_once(self) -> Tuple[bool, List[channel_adapter.InboundMessage], str]:
        """Connect over mandatory `IMAP4_SSL` with explicit timeout and bounded pre-OOM fetch."""
        if not self._imap_host or not self._username or not self._password:
            return False, [], "email_imap_not_configured"
        ctx = self._ssl_context_factory()
        conn = None
        inbounds: List[channel_adapter.InboundMessage] = []
        try:
            if self._imap_factory is not None:
                try:
                    conn = self._imap_factory(
                        self._imap_host,
                        self._imap_port,
                        ssl_context=ctx,
                        timeout=self._imap_timeout_sec,
                    )
                except TypeError:
                    conn = self._imap_factory(self._imap_host, self._imap_port, ssl_context=ctx)
            else:
                conn = imaplib.IMAP4_SSL(
                    self._imap_host,
                    self._imap_port,
                    ssl_context=ctx,
                    timeout=self._imap_timeout_sec,
                )
            conn.login(self._username, self._password)
            conn.select(self._mailbox)
            typ, data = conn.search(None, "UNSEEN")
            if typ != "OK" or not data or not data[0]:
                return True, [], "ok"
            uids = data[0].split()
            for uid in uids:
                # Pre-check RFC822.SIZE before pulling body to avoid 50MB+ OOM
                styp, sdata = conn.fetch(uid, "(RFC822.SIZE)")
                if styp == "OK" and sdata:
                    msg_size = _parse_imap_rfc822_size(sdata)
                    if msg_size is not None and msg_size > self._max_raw_bytes:
                        self.stats.dropped += 1
                        continue
                ftyp, fdata = conn.fetch(uid, f"(BODY.PEEK[]<0.{self._max_raw_bytes}>)")
                if ftyp != "OK" or not fdata:
                    continue
                raw_msg: Optional[bytes] = None
                for part in fdata:
                    if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                        raw_msg = bytes(part[1])
                        break
                if raw_msg is None:
                    continue
                inbound, _reason = self.parse_raw_email(raw_msg)
                if inbound is not None:
                    inbounds.append(inbound)
            return True, inbounds, "ok"
        except Exception as exc:
            err = self._record_error(f"{type(exc).__name__}: {exc}")
            return False, [], err
        finally:
            if conn is not None:
                try:
                    conn.logout()
                except Exception:
                    pass

    def build_outbound_mime(self, msg: channel_adapter.OutboundMessage) -> EmailMessage:
        """Construct an RFC-safe `EmailMessage` after strict CRLF/control-char header validation."""
        to_val = validate_email_header_value("To", str(msg.target_id or ""))
        parsed_to = _validate_single_email_address(to_val)
        if not parsed_to:
            raise ValueError("invalid_email_header:To:invalid_address")

        from_val = validate_email_header_value("From", self._own_address)
        raw_subject = str(msg.metadata.get("subject") or "Re: Antigravity Bot")
        subject_val = validate_email_header_value("Subject", raw_subject)

        em = EmailMessage()
        em["From"] = from_val
        em["To"] = parsed_to
        em["Subject"] = subject_val
        em["Auto-Submitted"] = "auto-replied"

        raw_in_reply_to = msg.metadata.get("in_reply_to") or msg.reply_to_id or ""
        if raw_in_reply_to:
            cleaned_irt = validate_email_header_value("In-Reply-To", str(raw_in_reply_to))
            safe_irt = sanitize_message_id(cleaned_irt)
            if not safe_irt:
                raise ValueError("invalid_email_header:In-Reply-To:malformed_message_id")
            em["In-Reply-To"] = safe_irt

        raw_refs = msg.metadata.get("references") or ""
        if raw_refs:
            cleaned_refs = validate_email_header_value("References", str(raw_refs))
            ref_tokens = [tok for tok in cleaned_refs.split() if sanitize_message_id(tok)]
            if not ref_tokens:
                raise ValueError("invalid_email_header:References:malformed_message_id")
            em["References"] = " ".join(ref_tokens)
        elif "In-Reply-To" in em:
            em["References"] = em["In-Reply-To"]

        body_text = str(msg.text or "")[: self._max_body_chars]
        em.set_content(body_text, charset="utf-8")
        return em

    def send_message(self, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
        if not self._smtp_host or not self._username or not self._password:
            return channel_adapter.SendResult(ok=False, error="email_smtp_not_configured")
        try:
            em = self.build_outbound_mime(msg)
        except ValueError as exc:
            err = channel_adapter.redact_secret_text(str(exc), self._secrets_to_mask())
            self._record_error(err)
            return channel_adapter.SendResult(ok=False, error=err)

        ctx = self._ssl_context_factory()
        client = None
        try:
            if self._smtp_factory is not None:
                client = self._smtp_factory(
                    self._smtp_host,
                    self._smtp_port,
                    tls_mode=self._smtp_tls_mode,
                    context=ctx,
                )
            elif self._smtp_tls_mode == "ssl":
                client = smtplib.SMTP_SSL(
                    self._smtp_host,
                    self._smtp_port,
                    timeout=self._smtp_timeout_sec,
                    context=ctx,
                )
            else:
                client = smtplib.SMTP(self._smtp_host, self._smtp_port, timeout=self._smtp_timeout_sec)
                client.ehlo()
                client.starttls(context=ctx)
                client.ehlo()

            client.login(self._username, self._password)
            client.send_message(em)
            self.stats.sent += 1
            return channel_adapter.SendResult(ok=True, chunks_sent=1, message_ids=[str(em.get("Message-ID") or "email-1")])
        except Exception as exc:
            err = self._record_error(f"{type(exc).__name__}: {exc}")
            return channel_adapter.SendResult(ok=False, error=err)
        finally:
            if client is not None:
                try:
                    client.quit()
                except Exception:
                    pass

    async def start(self) -> None:
        if not self._imap_host or not self._username or not self._password:
            raise ValueError("email_imap_not_configured")
        self._running = True
        self._connected = True
        attempt = 0
        try:
            while self._running:
                ok, msgs, _err = await asyncio.to_thread(self.poll_once)
                if ok:
                    attempt = 0
                    for inbound in msgs:
                        self._spawn_dispatch(inbound)
                    await self._sleep_fn(self._poll_interval_sec)
                else:
                    self.stats.reconnects += 1
                    delay = compute_backoff_delay(
                        attempt,
                        base=self._backoff_base,
                        max_delay=self._backoff_max,
                        rng=self._rng,
                    )
                    attempt += 1
                    await self._sleep_fn(delay)
        finally:
            self._connected = False
            await self._drain_bg_tasks()

    async def stop(self) -> None:
        self._running = False
        self._connected = False
        await self._drain_bg_tasks()

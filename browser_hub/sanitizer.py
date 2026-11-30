"""Input validation, SSRF/path guards, secret/path redaction, and untrusted text wrapping.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import socket
import stat
import time
from pathlib import Path
from typing import Any, Sequence
from urllib.parse import urlsplit

DEFAULT_TEXT_MAX_BYTES = 32768
DEFAULT_META_MAX_BYTES = 1024

UNTRUSTED_OPEN_TAG = "<untrusted_webpage_content>"
UNTRUSTED_CLOSE_TAG = "</untrusted_webpage_content>"

SENSITIVE_LOOPBACK_PORTS: frozenset[int] = frozenset(
    {
        22,
        23,
        25,
        53,
        80,
        443,
        3306,
        5432,
        6379,
        8200,
        8201,
        18795,
        18796,
        18799,
        37701,
    }
)

CLOUD_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)

_METADATA_V4_LINK_LOCAL = ipaddress.IPv4Network((bytes((169, 254, 0, 0)), 16))
_METADATA_V4_ALIBABA = ipaddress.IPv4Address(bytes((100, 100, 100, 200)))
_METADATA_V6_LINK_LOCAL = ipaddress.IPv6Network((0xFE80 << 112, 10))
_METADATA_V6_AWS = ipaddress.IPv6Address(0xFD00_0EC2_0000_0000_0000_0000_0000_0254)

_ALLOWED_NAV_SCHEMES: frozenset[str] = frozenset({"http", "https"})
_ALLOWED_PROXY_SCHEMES: frozenset[str] = frozenset({"http", "https", "socks5", "socks5h", "socks4", "socks4a"})
_ALLOWED_SCREENSHOT_EXTS: frozenset[str] = frozenset({".png", ".jpg", ".webp"})

_PROFILE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
_NODE_NAME_RE = re.compile(r"\A[a-z0-9][a-z0-9_-]{0,63}\Z")
_OWNER_ID_RE = re.compile(r"\A[a-z0-9][a-z0-9._-]{0,31}\Z")
_COUNTRY_CODE_RE = re.compile(r"\A[A-Z]{2}\Z")
_VAULT_REF_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.-]*(?:/[A-Za-z0-9][A-Za-z0-9_.-]*)+\Z")
_SCREENSHOT_NAME_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.(?:png|jpg|webp)\Z", re.IGNORECASE)

_FORBIDDEN_CLI_TOKEN_FLAGS: frozenset[str] = frozenset(
    {
        "-t",
        "--token",
        "--api-key",
        "--apikey",
        "--bearer",
        "--secret",
        "--auth-token",
        "--access-token",
        "--x-live-token",
    }
)

_BARE_SECRET_ARG_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{8,}", re.IGNORECASE),
    re.compile(r"\bhvs\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\bsk-(?:proj-|ant-|svcacct-|admin-)?[A-Za-z0-9_-]{12,}"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}"),
    re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{8,}"),
    re.compile(r"\bbot\d{6,12}:[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b"),
    re.compile(r"(?:^|\s)Bearer\s+[A-Za-z0-9_.~+/=-]{12,}", re.IGNORECASE),
    re.compile(r"(?:https?|socks5h?|socks4a?|wss?)://[^\s:@\"'<>]+:[^\s@\"'<>]+@", re.IGNORECASE),
)

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_INJECTION_TAG_RE = re.compile(
    r"<\s*/?\s*(?:untrusted_webpage_content|system|developer|assistant|user|tool_call|tool_response)\b[^>]*>",
    re.IGNORECASE,
)
_ACB_TAG_RE = re.compile(r"\[\s*/?\s*ACB_[A-Z0-9_:-]*[^\]]*\]", re.IGNORECASE)

_REDACTION_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    # Private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    # Credentialed URLs (http/https/socks5/socks5h/socks4/ws/wss)
    (
        re.compile(
            r"((?:https?|socks5h?|socks4a?|wss?)://)[^\s:@\"'<>]+:[^\s@\"'<>]+@",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]@",
    ),
    # Header-like tokens
    (
        re.compile(r"(\bX-Live-Token\s*[:=]\s*)([^\s,;\"'<>]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(\bAuthorization\s*[:=]\s*(?:Bearer|Basic|Token)\s+)([^\s,;\"'<>]+)", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    (
        re.compile(r"(\bBearer\s+)([A-Za-z0-9_.~+/=-]{8,})", re.IGNORECASE),
        r"\1[REDACTED]",
    ),
    # Well-known token formats
    (re.compile(r"\bbot\d{6,12}:[A-Za-z0-9_-]{16,}"), "[REDACTED_BOT_TOKEN]"),
    (re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{25,}\b"), "[REDACTED_BOT_TOKEN]"),
    (re.compile(r"\bhvs\.[A-Za-z0-9_-]{8,}"), "[REDACTED_VAULT_TOKEN]"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{8,}"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-(?:proj-|ant-|svcacct-|admin-)?[A-Za-z0-9_-]{12,}"), "[REDACTED_SK_TOKEN]"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{16,}"), "[REDACTED_API_KEY]"),
    (re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{8,}"), "[REDACTED_SLACK_TOKEN]"),
    # Key=Value / JSON key: "value" secrets
    (
        re.compile(
            r"""(\b(?:access_token|auth_token|api_key|apikey|bot_token|password|passwd|secret|token)\b["']?\s*[:=]\s*["']?)([^\s,"'&;<>}\]]{4,})""",
            re.IGNORECASE,
        ),
        r"\1[REDACTED]",
    ),
    # Sensitive host filesystem paths
    (
        re.compile(
            r"(?<![A-Za-z0-9_.-])/(?:home|root|etc|var|tmp|usr|opt|srv|proc|sys|mnt|Users)/[^\s\"'<>|;,)\]}]+"
        ),
        "[REDACTED_PATH]",
    ),
)


def _has_control_or_whitespace(val: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in val)


def _parse_ip_loose(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    clean = host.strip().strip("[]").rstrip(".")
    if not clean:
        return None
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        pass
    # Catch integer / octal / hex IPv4 literals accepted by OS resolvers (e.g. 0x7f000001)
    if re.fullmatch(r"[0-9a-fA-FxX.]+", clean):
        try:
            packed = socket.inet_aton(clean)
            return ipaddress.IPv4Address(packed)
        except OSError:
            pass
    return None


def _is_cloud_metadata_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]").rstrip(".")
    if not norm:
        return True
    if norm in CLOUD_METADATA_HOSTS:
        return True
    ip_obj = _parse_ip_loose(norm)
    if ip_obj is None:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_link_local:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _METADATA_V4_LINK_LOCAL or ip_obj == _METADATA_V4_ALIBABA:
            return True
    else:
        if ip_obj in _METADATA_V6_LINK_LOCAL or ip_obj == _METADATA_V6_AWS:
            return True
    return False


def _is_loopback_or_unspecified_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]").rstrip(".")
    if (
        norm in ("localhost", "localhost.localdomain")
        or norm.endswith(".localhost")
        or norm.endswith(".localhost.localdomain")
    ):
        return True
    ip_obj = _parse_ip_loose(norm)
    if ip_obj is None:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_loopback or ip_obj.is_unspecified)


def _is_strict_loopback_hub_host(host: str) -> bool:
    norm = host.strip().lower().strip("[]").rstrip(".")
    if norm in ("localhost", "127.0.0.1", "::1"):
        return True
    return False


def reject_cli_token_args(argv: Sequence[str]) -> None:
    """Fail-fast if CLI argv passes tokens/secrets via flags or bare secret values."""
    for arg in argv:
        if not isinstance(arg, str):
            continue
        low = arg.strip().lower()
        if low in _FORBIDDEN_CLI_TOKEN_FLAGS:
            raise ValueError(
                f"Refusing secret/token CLI flag {arg!r}; use a 0600 token file or OpenBao reference instead"
            )
        for flag in _FORBIDDEN_CLI_TOKEN_FLAGS:
            if low.startswith(flag + "="):
                raise ValueError(
                    f"Refusing secret/token CLI flag {flag!r}; use a 0600 token file or OpenBao reference instead"
                )
        for rx in _BARE_SECRET_ARG_PATTERNS:
            if rx.search(arg):
                raise ValueError(
                    "Refusing raw secret/token or credentialed URL in CLI arguments; use a 0600 token file or Vault ref"
                )


def validate_hub_url(url: str, *, allow_remote: bool = False) -> str:
    """Validate Hub base URL (http/https, no userinfo, loopback-only unless explicitly allowed)."""
    if not isinstance(url, str):
        raise ValueError("Hub URL must be a string")
    raw = url.strip()
    if not raw:
        raise ValueError("Hub URL must not be empty")
    if raw.startswith("-"):
        raise ValueError("Hub URL must not start with '-'")
    if _has_control_or_whitespace(raw):
        raise ValueError("Hub URL must not contain whitespace or control characters")

    parsed = urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported Hub URL scheme: {scheme!r} (only http/https allowed)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Hub URL must not contain embedded credentials (userinfo@)")
    host = parsed.hostname
    if not host:
        raise ValueError("Hub URL must specify a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid Hub URL port: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Hub URL port out of range: {port}")
    if _is_cloud_metadata_host(host):
        raise ValueError(f"Refusing cloud metadata host in Hub URL: {host!r}")
    if not allow_remote and not _is_strict_loopback_hub_host(host):
        raise ValueError(
            f"Refusing non-loopback Hub URL host {host!r}; set BROWSER_HUB_ALLOW_REMOTE_HUB=1 to allow remote hubs"
        )
    return raw.rstrip("/")


def validate_navigation_url(url: str) -> str:
    """Validate browser navigation URL against SSRF, dangerous schemes, and option injection."""
    if not isinstance(url, str):
        raise ValueError("URL must be a string")
    raw = url.strip()
    if not raw:
        raise ValueError("URL must not be empty")
    if raw.startswith("-"):
        raise ValueError("URL must not start with '-'")
    if _has_control_or_whitespace(raw):
        raise ValueError("URL must not contain whitespace or control characters")
    if raw == "about:blank":
        return raw

    parsed = urlsplit(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in _ALLOWED_NAV_SCHEMES:
        raise ValueError(f"Refusing disallowed navigation URL scheme: {scheme!r} (only http/https/about:blank allowed)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Refusing navigation URL with embedded credentials")
    host = parsed.hostname
    if not host:
        raise ValueError("Navigation URL must include a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid port in navigation URL: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Navigation URL port out of range: {port}")

    if _is_cloud_metadata_host(host):
        raise ValueError("Refusing cloud metadata or link-local address in navigation URL")
    if _is_loopback_or_unspecified_host(host):
        eff_port = port if port is not None else (443 if scheme == "https" else 80)
        if eff_port in SENSITIVE_LOOPBACK_PORTS:
            raise ValueError(f"Refusing loopback navigation to sensitive port {eff_port}")
    return raw


def validate_proxy_args(
    proxy: str | None = None,
    proxy_bao: str | None = None,
) -> tuple[str | None, str | None]:
    """Validate proxy URL and/or Vault proxy reference (no plaintext creds, no metadata/sensitive loopback)."""
    clean_proxy = proxy.strip() if isinstance(proxy, str) and proxy.strip() else None
    clean_bao = proxy_bao.strip() if isinstance(proxy_bao, str) and proxy_bao.strip() else None

    if proxy is not None and not isinstance(proxy, str):
        raise ValueError("proxy must be a string")
    if proxy_bao is not None and not isinstance(proxy_bao, str):
        raise ValueError("proxy_bao must be a string")
    if clean_proxy and clean_bao:
        raise ValueError("Cannot specify both proxy and proxy_bao simultaneously")

    if clean_proxy is not None:
        if clean_proxy.startswith("-"):
            raise ValueError("proxy must not start with '-'")
        if _has_control_or_whitespace(clean_proxy):
            raise ValueError("proxy must not contain whitespace or control characters")
        parsed = urlsplit(clean_proxy)
        scheme = (parsed.scheme or "").lower()
        if scheme not in _ALLOWED_PROXY_SCHEMES:
            raise ValueError(f"Unsupported proxy scheme: {scheme!r}")
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("Refusing proxy URL with embedded credentials; use proxy_bao instead")
        host = parsed.hostname
        if not host:
            raise ValueError("Proxy URL must include a hostname")
        try:
            port = parsed.port
        except ValueError as exc:
            raise ValueError(f"Invalid proxy port: {exc}") from exc
        if port is None or not (1 <= port <= 65535):
            raise ValueError("Proxy URL must include an explicit port in 1..65535")
        if _is_cloud_metadata_host(host):
            raise ValueError("Refusing cloud metadata or link-local address in proxy URL")
        if _is_loopback_or_unspecified_host(host) and port in SENSITIVE_LOOPBACK_PORTS:
            raise ValueError(f"Refusing loopback proxy targeting sensitive port {port}")

    if clean_bao is not None:
        if clean_bao.startswith("-") or clean_bao.startswith("/") or clean_bao.endswith("/"):
            raise ValueError("Invalid proxy_bao vault reference")
        if _has_control_or_whitespace(clean_bao) or ".." in clean_bao or "//" in clean_bao:
            raise ValueError("Invalid proxy_bao vault reference")
        if not _VAULT_REF_RE.fullmatch(clean_bao):
            raise ValueError("Invalid proxy_bao vault reference format")

    return clean_proxy, clean_bao


def validate_profile_name(name: str) -> str:
    if not isinstance(name, str) or not _PROFILE_NAME_RE.fullmatch(name):
        raise ValueError(
            "Invalid profile name: must match ^[a-z0-9][a-z0-9_-]{0,63}$"
        )
    return name


def validate_node_name(name: str) -> str:
    if not isinstance(name, str) or not _NODE_NAME_RE.fullmatch(name):
        raise ValueError(
            "Invalid node name: must match ^[a-z0-9][a-z0-9_-]{0,63}$"
        )
    return name


def validate_owner_id(owner_id: str) -> str:
    if not isinstance(owner_id, str) or not _OWNER_ID_RE.fullmatch(owner_id):
        raise ValueError(
            "Invalid owner_id: must match ^[a-z0-9][a-z0-9._-]{0,31}$"
        )
    return owner_id


def validate_country_code(code: str) -> str:
    if not isinstance(code, str) or not _COUNTRY_CODE_RE.fullmatch(code):
        raise ValueError("Invalid country code: must be a 2-letter uppercase ISO code (e.g. US, JP)")
    return code


def assert_no_symlink_components(path: Path) -> None:
    """Reject symlinks on `path` itself and on any existing parent directory component."""
    cur = Path(os.path.abspath(str(path)))
    checked: list[Path] = [cur, *cur.parents]
    for component in checked:
        if component == Path(component.anchor):
            continue
        try:
            st = os.lstat(component)
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(st.st_mode):
            raise PermissionError(f"Refusing symlink path component: {component}")


def resolve_screenshot_path(screenshot_dir: str | Path, filename: str | None = None) -> Path:
    """Resolve and validate a safe screenshot path inside a 0700 non-symlink directory."""
    raw_dir = Path(os.path.expanduser(str(screenshot_dir)))
    abs_dir = Path(os.path.abspath(str(raw_dir)))
    assert_no_symlink_components(abs_dir)

    if abs_dir.exists():
        st = os.lstat(abs_dir)
        if not stat.S_ISDIR(st.st_mode):
            raise PermissionError(f"Screenshot directory is not a regular directory: {abs_dir}")
        if stat.S_IMODE(st.st_mode) & 0o077 != 0:
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise PermissionError(f"Insecure screenshot directory permissions on {abs_dir}")
            os.chmod(abs_dir, 0o700)
    else:
        abs_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(abs_dir, 0o700)

    if filename is None or (isinstance(filename, str) and not filename.strip()):
        fname = f"shot-{int(time.time())}-{secrets.token_hex(4)}.png"
    else:
        if not isinstance(filename, str):
            raise ValueError("Screenshot filename must be a string")
        fname = filename.strip()
        if (
            not fname
            or fname.startswith("-")
            or "/" in fname
            or "\\" in fname
            or ".." in fname
            or _has_control_or_whitespace(fname)
        ):
            raise ValueError("Invalid screenshot filename: path traversal, separators, or leading '-' forbidden")
        if not _SCREENSHOT_NAME_RE.fullmatch(fname):
            raise ValueError("Invalid screenshot filename: only safe filenames ending in .png, .jpg, or .webp allowed")

    target = abs_dir / fname
    try:
        st_target = os.lstat(target)
        if stat.S_ISLNK(st_target.st_mode):
            raise PermissionError(f"Refusing symlink screenshot target: {target}")
        if not stat.S_ISREG(st_target.st_mode):
            raise PermissionError(f"Refusing non-regular screenshot target: {target}")
    except FileNotFoundError:
        pass

    resolved_base = abs_dir.resolve(strict=True)
    resolved_parent = target.parent.resolve(strict=True)
    if resolved_parent != resolved_base:
        raise PermissionError("Screenshot target escaped controlled screenshot directory")
    return target


def strip_ansi_and_control(raw: str) -> str:
    text = _ANSI_ESCAPE_RE.sub("", raw)
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _CTRL_CHARS_RE.sub("", text)
    return text


def neutralize_injection_tags(text: str) -> str:
    """Neutralize untrusted wrapper/role/system/ACB tags before truncation and wrapping."""
    cleaned = _INJECTION_TAG_RE.sub("[NEUTRALIZED_TAG]", text)
    cleaned = _ACB_TAG_RE.sub("[NEUTRALIZED_ACB]", cleaned)
    # Defense-in-depth against partial/split literal closing tokens
    cleaned = re.sub(r"untrusted_webpage_content", "untrusted_content", cleaned, flags=re.IGNORECASE)
    return cleaned


def redact_secrets_and_paths(raw: Any) -> str:
    """Strip ANSI/control chars and redact secrets, tokens, credentialed URLs, and host paths."""
    text = "" if raw is None else str(raw)
    text = strip_ansi_and_control(text)
    for rx, repl in _REDACTION_RULES:
        text = rx.sub(repl, text)
    return text


def truncate_utf8_bytes(text: str, max_bytes: int, *, suffix: str = "\n...[truncated]") -> str:
    """Truncate `text` strictly so `len(out.encode('utf-8')) <= max_bytes` on valid UTF-8 boundary."""
    if max_bytes <= 0:
        return ""
    encoded = text.encode("utf-8")
    if len(encoded) <= max_bytes:
        return text
    suffix_bytes = suffix.encode("utf-8")
    if max_bytes <= len(suffix_bytes):
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suffix_bytes)
    prefix = encoded[:budget].decode("utf-8", errors="ignore")
    return prefix + suffix


def sanitize_untrusted_text(
    raw: Any,
    *,
    max_bytes: int = DEFAULT_TEXT_MAX_BYTES,
    wrap: bool = True,
) -> str:
    """Sanitize untrusted webpage/handback text: strip ANSI -> neutralize tags -> redact -> truncate -> wrap.

    When `wrap=True`, guarantees:
    - All nested wrapper/role/system/ACB tags are neutralized before wrapping.
    - Secrets, credentialed URLs, and host paths are redacted.
    - Total UTF-8 byte length of the returned wrapped string is strictly `<= max_bytes`.
    """
    text = "" if raw is None else str(raw)
    text = strip_ansi_and_control(text)
    text = neutralize_injection_tags(text)
    text = redact_secrets_and_paths(text)

    if not wrap:
        return truncate_utf8_bytes(text, max_bytes)

    wrapper_prefix = f"{UNTRUSTED_OPEN_TAG}\n"
    wrapper_suffix = f"\n{UNTRUSTED_CLOSE_TAG}"
    wrapper_overhead = len(wrapper_prefix.encode("utf-8")) + len(wrapper_suffix.encode("utf-8"))
    if max_bytes <= wrapper_overhead:
        # Even for tiny custom limits, never exceed max_bytes
        return truncate_utf8_bytes(text, max_bytes, suffix="")

    inner_budget = max_bytes - wrapper_overhead
    inner = truncate_utf8_bytes(text, inner_budget)
    return f"{wrapper_prefix}{inner}{wrapper_suffix}"

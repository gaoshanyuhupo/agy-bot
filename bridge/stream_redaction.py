"""Dependency-free credential redaction shared by Bridge producers and Studio."""
from __future__ import annotations

import re
from typing import Any

_PEM_DASH = "-" * 5
_PEM_TYPE_WORDS = r"(?:[A-Z0-9-]{1,24}[ \t]+){0,4}"
_PEM_BEGIN_RE = re.compile(rf"{_PEM_DASH}BEGIN[ \t]+{_PEM_TYPE_WORDS}PRIVATE[ \t]+KEY{_PEM_DASH}")
_PEM_END_RE = re.compile(rf"{_PEM_DASH}END[ \t]+{_PEM_TYPE_WORDS}PRIVATE[ \t]+KEY{_PEM_DASH}")
_PEM_BLOCK_RE = re.compile(
    rf"{_PEM_DASH}BEGIN[ \t]+{_PEM_TYPE_WORDS}PRIVATE[ \t]+KEY{_PEM_DASH}[\s\S]*?{_PEM_DASH}END[ \t]+{_PEM_TYPE_WORDS}PRIVATE[ \t]+KEY{_PEM_DASH}"
)
_PEM_REMNANT_RE = re.compile(
    rf"{_PEM_DASH}(?:BEGIN|END)[ \t]+{_PEM_TYPE_WORDS}PRIVATE[ \t]+KEY{_PEM_DASH}[^\r\n]*"
)

_COOKIE_LINE_RE = re.compile(r"(?im)^(?:set-)?cookie\s*:\s*[^\r\n]+")
_COOKIE_INLINE_RE = re.compile(r"(?i)\b(?:set-)?cookie\s*:\s*[^\r\n]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\b")
_QUOTED_CRED_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?[A-Za-z0-9_.-]{0,40}(?:token|apikey|api_key|key|secret|password|passwd|pwd|cookie|session|authorization|auth|sig|signature|credential)(?:"|')?\s*[:=]\s*(?:"(?:[^"\\]|\\.)+"|'(?:[^'\\]|\\.)+')"""
)
_UNQUOTED_CRED_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?\b[A-Za-z0-9_.-]{0,40}(?:token|apikey|api_key|key|secret|password|passwd|pwd|cookie|session|authorization|auth|sig|signature|credential)\b(?:"|')?\s*[:=]\s*[^\s,;\"'`&)\]}]+"""
)

# Unclosed sensitive structure prefixes for StreamRedactor cross-chunk hold & bounded swallowing
_UNCLOSED_HEADER_RE = re.compile(
    r"(?i)(?:\b(?:set-)?cookie[ \t]*:|\bauthorization[ \t]*:|\bagy_studio_session[ \t]*=)[^\r\n]*$"
)
_UNCLOSED_QUOTED_CRED_RE = re.compile(
    r"""(?i)(?<![A-Za-z0-9_.-])(?:"|')?[A-Za-z0-9_.-]{0,40}"""
    r"""(?:token|apikey|api_key|key|secret|password|passwd|pwd|cookie|session|authorization|auth|sig|signature|credential)"""
    r"""(?:"|')?[ \t]*[:=][ \t]*(?:(?P<dq>")(?:[^"\\]|\\[\s\S])*\\?|(?P<sq>')(?:[^'\\]|\\[\s\S])*\\?)$"""
)
_UNCLOSED_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]*){0,2}$"
)
_NON_BASE64URL_RE = re.compile(r"[^A-Za-z0-9_.-]")
_TOKEN_BOUNDARY_RE = re.compile(r"""[\s,;\"'`&)\]}]""")

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    _PEM_BLOCK_RE,
    _PEM_REMNANT_RE,
    _COOKIE_LINE_RE,
    _COOKIE_INLINE_RE,
    re.compile(r"(?i)\bagy_studio_session\s*=\s*[^\s;,\"'`)\]}]+"),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{8,}\b"),
    re.compile(r"(?<![A-Za-z0-9_.-])\d{8,11}:[A-Za-z0-9_-]{24,45}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{16,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-|svcacct-|admin-)?[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:cfut|cfsd|cfat|ibk|ibssh|alt)_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"(?<![A-Za-z0-9])agy_fed_[A-Za-z0-9._-]{12,}"),
    re.compile(r"\bhvs\.[A-Za-z0-9_-]{10,}\b"),
    _JWT_RE,
    re.compile(r"\b(?:lv[12]|kv/data|secret/data)/[A-Za-z0-9_./*-]+\b"),
    re.compile(r"(?i)\b(?:bearer|basic)\s+[^\s,;\"'`)\]}]+"),
    re.compile(r"(?i)\btoken\s+[A-Za-z0-9_.~+/=-]{6,}"),
    # Quoted JSON / dict credentials: "token": "...", "api_key": "...", "secret": "...", "password": "...", "authorization": "..."
    # Negative lookbehind + bounded prefix `{0,40}` eliminates O(N^2) backtracking on long alphanumeric runs.
    _QUOTED_CRED_RE,
    # Unquoted key=value / key: value credentials
    _UNQUOTED_CRED_RE,
)


def redact_secrets_only(raw: Any, max_len: int | None = None) -> str:
    """Redact credentials, tokens, PEM private keys, and session cookies while preserving normal code/markdown."""
    text = str(raw if raw is not None else "")
    if not text:
        return ""
    for pat in _SECRET_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    if max_len is not None and max_len > 0 and len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text



class StreamRedactor:
    """Cross-chunk streaming credential redactor with >=256-char sliding tail window,
    convergent cut-boundary stabilization, unclosed-prefix holding, and bounded swallow states."""

    def __init__(self, *, window_size: int = 256, max_hold: int = 4096) -> None:
        self.window_size = max(256, int(window_size))
        self.max_hold = max(self.window_size * 2, int(max_hold))
        self._buf: str = ""
        self._in_pem: bool = False
        self._swallow_mode: str | None = None
        self._swallow_quote: str = ""
        self._swallow_escape: bool = False

    @staticmethod
    def _find_unclosed_prefix(buf: str) -> tuple[int, str, str] | None:
        """Return `(start_idx, swallow_mode, quote_char)` for the earliest unclosed sensitive prefix."""
        best: tuple[int, str, str] | None = None

        last_nl = buf.rfind("\n")
        m_hdr = _UNCLOSED_HEADER_RE.search(buf, last_nl + 1)
        if m_hdr is not None:
            best = (m_hdr.start(), "line", "")

        m_q = _UNCLOSED_QUOTED_CRED_RE.search(buf)
        if m_q is not None:
            q_char = '"' if m_q.group("dq") else "'"
            if best is None or m_q.start() < best[0]:
                best = (m_q.start(), "quote", q_char)

        m_jwt = _UNCLOSED_JWT_RE.search(buf)
        if m_jwt is not None:
            if best is None or m_jwt.start() < best[0]:
                best = (m_jwt.start(), "base64url", "")

        return best

    @staticmethod
    def _swallow_mode_for_pattern(pat: re.Pattern[str]) -> str | None:
        if pat is _QUOTED_CRED_RE:
            return None
        if pat is _COOKIE_LINE_RE or pat is _COOKIE_INLINE_RE:
            return "line"
        if pat is _JWT_RE:
            return "base64url"
        return "token"

    def _enter_swallow(self, mode: str, quote_char: str = "", tail_buf: str = "") -> None:
        self._swallow_mode = mode
        if mode == "quote":
            self._swallow_quote = quote_char
            bs = 0
            for ch in reversed(tail_buf):
                if ch == "\\":
                    bs += 1
                else:
                    break
            self._swallow_escape = (bs % 2) == 1
        else:
            self._swallow_quote = ""
            self._swallow_escape = False

    def feed(self, chunk: Any) -> str:
        if chunk is None:
            return ""
        s = str(chunk)
        if not s:
            return ""
        self._buf += s
        out_parts: list[str] = []

        while self._buf:
            if self._in_pem:
                m_end = _PEM_END_RE.search(self._buf)
                if m_end is not None:
                    self._buf = self._buf[m_end.end():]
                    self._in_pem = False
                    continue
                # Discard swallowed PEM body except a small tail to catch a split END marker
                if len(self._buf) > 128:
                    self._buf = self._buf[-128:]
                break

            if self._swallow_mode is not None:
                mode = self._swallow_mode
                if mode == "line":
                    nl = self._buf.find("\n")
                    if nl == -1:
                        self._buf = ""
                        break
                    keep = nl - 1 if (nl > 0 and self._buf[nl - 1] == "\r") else nl
                    self._buf = self._buf[keep:]
                    self._swallow_mode = None
                    continue
                if mode == "quote":
                    found_close = -1
                    for idx, ch in enumerate(self._buf):
                        if self._swallow_escape:
                            self._swallow_escape = False
                            continue
                        if ch == "\\":
                            self._swallow_escape = True
                            continue
                        if ch == self._swallow_quote:
                            found_close = idx
                            break
                    if found_close == -1:
                        self._buf = ""
                        break
                    self._buf = self._buf[found_close + 1:]
                    self._swallow_mode = None
                    self._swallow_quote = ""
                    self._swallow_escape = False
                    continue
                if mode == "base64url":
                    m_nb = _NON_BASE64URL_RE.search(self._buf)
                    if m_nb is None:
                        self._buf = ""
                        break
                    self._buf = self._buf[m_nb.start():]
                    self._swallow_mode = None
                    continue
                # mode == "token"
                m_tb = _TOKEN_BOUNDARY_RE.search(self._buf)
                if m_tb is None:
                    self._buf = ""
                    break
                self._buf = self._buf[m_tb.start():]
                self._swallow_mode = None
                continue

            m_begin = _PEM_BEGIN_RE.search(self._buf)
            if m_begin is not None:
                prefix = self._buf[: m_begin.start()]
                if prefix:
                    out_parts.append(redact_secrets_only(prefix))
                out_parts.append("[REDACTED]")
                self._buf = self._buf[m_begin.end():]
                self._in_pem = True
                continue

            if len(self._buf) <= self.window_size:
                break

            unclosed = self._find_unclosed_prefix(self._buf)
            cut = len(self._buf) - self.window_size
            if unclosed is not None:
                u_start, u_mode, u_quote = unclosed
                if cut > u_start:
                    if u_start == 0:
                        if len(self._buf) < self.max_hold:
                            break
                        out_parts.append("[REDACTED]")
                        self._enter_swallow(u_mode, u_quote, self._buf)
                        self._buf = ""
                        break
                    cut = u_start

            hold_for_tail = False
            tail_swallow: tuple[int, str, str] | None = None
            changed = True
            while changed:
                changed = False
                for pat in _SECRET_PATTERNS:
                    for m in pat.finditer(self._buf):
                        if m.start() < cut <= m.end():
                            if m.end() >= len(self._buf) - 1:
                                if len(self._buf) < self.max_hold:
                                    hold_for_tail = True
                                    break
                                sw_mode = (
                                    self._swallow_mode_for_pattern(pat)
                                    if m.end() == len(self._buf)
                                    else None
                                )
                                if sw_mode is not None:
                                    if tail_swallow is None or m.start() < tail_swallow[0]:
                                        tail_swallow = (m.start(), sw_mode, "")
                                    hold_for_tail = True
                                    break
                            if m.end() > cut:
                                cut = m.end()
                                changed = True
                                break
                    if hold_for_tail or changed:
                        break
                if not hold_for_tail and unclosed is not None and cut > unclosed[0]:
                    if len(self._buf) < self.max_hold:
                        hold_for_tail = True
                    else:
                        u_start, u_mode, u_quote = unclosed
                        if tail_swallow is None or u_start < tail_swallow[0]:
                            tail_swallow = (u_start, u_mode, u_quote)
                        hold_for_tail = True
                    break

            if tail_swallow is not None:
                if unclosed is not None and unclosed[0] < tail_swallow[0]:
                    tail_swallow = unclosed
                sw_start, sw_mode, sw_quote = tail_swallow
                if sw_start > 0:
                    out_parts.append(redact_secrets_only(self._buf[:sw_start]))
                out_parts.append("[REDACTED]")
                self._enter_swallow(sw_mode, sw_quote, self._buf)
                self._buf = ""
                break

            if hold_for_tail:
                break

            emit_raw = self._buf[:cut]
            self._buf = self._buf[cut:]
            out_parts.append(redact_secrets_only(emit_raw))

        return "".join(out_parts)

    def flush(self) -> str:
        if self._in_pem:
            self._buf = ""
            self._in_pem = False
            return ""
        if self._swallow_mode is not None:
            self._buf = ""
            self._swallow_mode = None
            self._swallow_quote = ""
            self._swallow_escape = False
            return ""
        if not self._buf:
            return ""
        m_unclosed_q = _UNCLOSED_QUOTED_CRED_RE.search(self._buf)
        if m_unclosed_q is not None:
            u_start = m_unclosed_q.start()
            prefix = redact_secrets_only(self._buf[:u_start]) if u_start > 0 else ""
            self._buf = ""
            return prefix + "[REDACTED]"
        rem = redact_secrets_only(self._buf)
        self._buf = ""
        return rem

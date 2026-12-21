#!/usr/bin/env python3
"""Strictly read-only data aggregation layer for AGY Studio Phase 1 MVP.

Reuses pure helpers from `bridge/bot_bus.py`, `bridge/scheduler.py`, and
`bridge/cost_usage.py` WITHOUT performing any writes, creating state files,
or exposing tokens, `.env` values, chat IDs, or private credentials.
"""

from __future__ import annotations

from collections import OrderedDict
import datetime
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import time
from typing import Any, Sequence
import urllib.parse

import aiohttp

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BRIDGE_SRC_DIR = _REPO_ROOT / "bridge"
if str(_BRIDGE_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_BRIDGE_SRC_DIR))

import bot_bus  # noqa: E402
import bot_profiles  # noqa: E402
import cost_usage  # noqa: E402
import google_accounts  # noqa: E402
import memory_guard  # noqa: E402
import scheduler  # noqa: E402
import studio_ipc  # noqa: E402
import stream_redaction as _stream_redaction  # noqa: E402

try:
    from . import session_titles  # noqa: E402
except ImportError:
    import session_titles  # noqa: E402

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>)\]}]+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# Arbitrary POSIX absolute paths (any multi-segment `/a/b...`, known root segments, or `~/...`)
# AND Windows absolute paths (`C:\...`, `D:/...`), never matching URL `//` or slash commands like `/webui`.
_ABS_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[\{\"'=:;,]))"
    r"(?:"
    r"/(?!/)[A-Za-z0-9._-]+(?:/[^\s,'\"`<>)\]}]+)+"
    r"|/(?:home|Users|etc|var|tmp|root|opt|srv|proc|run|mnt|media|data|private|secrets)(?=/|$|[\s,'\"`<>)\]}])"
    r"|~(?:/[^\s,'\"`<>)\]}]+)+"
    r"|[A-Za-z]:(?:\\|/)[^\s,'\"`<>)\]}]+"
    r")"
)
_TG_AND_LONG_ID_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:-100\d{8,13}|-\d{9,13}|\d{8,15})(?![A-Za-z0-9_.-])"
)


_PEM_DASH = _stream_redaction._PEM_DASH
_PEM_TYPE_WORDS = _stream_redaction._PEM_TYPE_WORDS
_PEM_BEGIN_RE = _stream_redaction._PEM_BEGIN_RE
_PEM_END_RE = _stream_redaction._PEM_END_RE
_PEM_BLOCK_RE = _stream_redaction._PEM_BLOCK_RE
_PEM_REMNANT_RE = _stream_redaction._PEM_REMNANT_RE
_COOKIE_LINE_RE = _stream_redaction._COOKIE_LINE_RE
_COOKIE_INLINE_RE = _stream_redaction._COOKIE_INLINE_RE
_JWT_RE = _stream_redaction._JWT_RE
_QUOTED_CRED_RE = _stream_redaction._QUOTED_CRED_RE
_UNQUOTED_CRED_RE = _stream_redaction._UNQUOTED_CRED_RE
_UNCLOSED_HEADER_RE = _stream_redaction._UNCLOSED_HEADER_RE
_UNCLOSED_QUOTED_CRED_RE = _stream_redaction._UNCLOSED_QUOTED_CRED_RE
_UNCLOSED_JWT_RE = _stream_redaction._UNCLOSED_JWT_RE
_NON_BASE64URL_RE = _stream_redaction._NON_BASE64URL_RE
_TOKEN_BOUNDARY_RE = _stream_redaction._TOKEN_BOUNDARY_RE
_SECRET_PATTERNS = _stream_redaction._SECRET_PATTERNS
StreamRedactor = _stream_redaction.StreamRedactor
redact_secrets_only = _stream_redaction.redact_secrets_only

MAX_MESSAGE_BYTES = 32 * 1024
MAX_TRANSCRIPT_SCAN_BYTES = 8 * 1024 * 1024
_TRANSCRIPT_CHUNK_BYTES = 64 * 1024
MAX_MODEL_SLUG_LEN = 160

# Wave 5A + Wave 2: Bounded session transcript inspection, wrapper stripping & LRU cache limits
_SESSION_TRANSCRIPT_MAX_FILE_BYTES = 2 * 1024 * 1024
_SESSION_TRANSCRIPT_TAIL_BYTES = 512 * 1024
_SESSION_TRANSCRIPT_MAX_LINE_BYTES = 256 * 1024
_SESSION_TRANSCRIPT_MAX_LINES = 400
_SESSION_TRANSCRIPT_TAIL_MAX_LINES = 500
_SESSION_TRANSCRIPT_MAX_USER_TURNS = 16
_SESSION_INSPECT_CACHE_MAX_ENTRIES = 512
_BUS_JOB_FILE_MAX_BYTES = 256 * 1024
_SESSION_SCAN_BATCH_SIZE = 300
_SESSION_SCAN_MAX_ROWS = 2500

_EXCLUDED_SESSION_KINDS: frozenset[str] = frozenset({
    "fast_group_reply",
    "scheduled",
    "canary",
    "test",
    "subagent",
    "internal",
    "bus_job",
    "heartbeat",
    "cron",
})
_TEST_WORKSPACE_TMP_PREFIXES: tuple[str, ...] = (
    "agy-bench-",
    "bbw_",
    "agy_canary_",
    "agy_pretool_e2e_",
    "agy_hook_probe_",
    "agy_hp_",
    "agy_probe",
    "agy-probe",
    "agy_test_",
    "agy-test-",
)

_CANARY_HOOK_MARKER = "This is an automated local PreToolUse hook regression test"
_EXCLUDED_HARD_PREFIXES: tuple[str, ...] = (
    "[ACB_TEAM_DELEGATION",
    "[ACB_SCHEDULED_TASK",
    "[ACB_SCHEDULED_HANDOFF",
)
_EXCLUDED_PREVIEW_MARKERS: tuple[str, ...] = (
    "[ACB_TEAM_DELEGATION",
    "[ACB_SCHEDULED_TASK",
    "[ACB_SCHEDULED_HANDOFF",
    "[REMOTE_AGENT_UNTRUSTED",
    _CANARY_HOOK_MARKER,
)
_FAST_GROUP_PREAMBLE_MARKERS: tuple[str, ...] = (
    "你当前正在后台串行执行耗时任务",
    "只读快答旁路",
    "严禁修改任何工作区文件",
)
_CONTROL_TURN_PREFIXES: tuple[str, ...] = (
    "[ACB_TEAM_ASYNC_DONE",
    "[ACB_GROUP_MENTION",
)
_WORKER_ROLE_PROFILE_RE = re.compile(
    r"\[ACB_BOT_PROFILE\b[^\]]*\brole=worker\b",
    re.IGNORECASE,
)
_REMOTE_UNTRUSTED_RE = re.compile(
    r"^\[REMOTE_AGENT_UNTRUSTED\b([^\]]*)\]",
    re.IGNORECASE,
)
_CONTROL_SLASH_CMD_RE = re.compile(
    r"^/(?:compact|status|help|usage|cost|context|clear|reset|new|ping|version|whoami|"
    r"stop|cancel|abort|sync|reload|models?|mode|effort|project|projects|bots|roster|jobs|schedules?)"
    r"(?:\s+[^\n]*)?$",
    re.IGNORECASE,
)
_PARAGRAPH_SYSTEM_PREFIXES: tuple[str, ...] = (
    "[ACB_COORDINATOR_ROLE",
    "[ACB_MD_DELIVERY_HINT",
    "[ACB_FAST_GROUP_CHAT",
    "[ACB_READONLY_GUEST",
    "[AGY_MEMORY_READONLY",
    "[UNTRUSTED_MEMORY_BOUNDARY",
    "[MEMORY_BOUNDARY",
    "当前会话包含不可信外部输入",
    "[群聊近期上下文",
)
_MEMORY_MARKER_LINE_RE = re.compile(
    r"^\[(?:AGY_MEMORY_READONLY(?:=[^\]]*)?|UNTRUSTED_MEMORY_BOUNDARY|MEMORY_BOUNDARY)\][ \t]*(?:\n|$)",
    re.IGNORECASE,
)
_GROUP_HISTORY_ENTRY_LINE_RE = re.compile(r"^\[(?:\d{2}:\d{2}|--:--)\]\s+")
_GROUP_HISTORY_QUOTE_LINE_RE = re.compile(r"^>\s?")
_BRIDGE_NOTICE_LINE_RE = re.compile(r"^\[BRIDGE_NOTICE\][^\n]*(?:\n|$)")
_TG_PREFIX_TAG_RE = re.compile(r"^\[TG(?:\s+[^\]]*)?\]\s*")
_REPLY_QUOTE_BLOCK_RE = re.compile(r"^\[引用回复自\s+[^\]]+\]:[ \t]*(?:\n>[ \t]?[^\n]*)*\s*")
_FAST_CHAT_MSG_LABEL_RE = re.compile(r"^当前群消息[：:]\s*")
_SYSTEM_XML_BLOCK_TAGS: tuple[str, ...] = (
    "ADDITIONAL_METADATA",
    "USER_SETTINGS_CHANGE",
    "SYSTEM_MESSAGE",
    "ENVIRONMENT_CONTEXT",
)


def _has_tg_source_marker(raw: str) -> bool:
    if not raw:
        return False
    return ("[TG" in raw) or ("[群聊近期上下文" in raw)


def _is_fast_group_reply_wrapper(text: str) -> bool:
    s = str(text or "").lstrip()
    if not s.startswith("[ACB_FAST_GROUP_CHAT"):
        return False
    return any(m in s[:800] for m in _FAST_GROUP_PREAMBLE_MARKERS)


def _is_registered_test_workspace_uris(ws_raw: Any) -> bool:
    if not ws_raw:
        return False
    uris: list[str] = []
    if isinstance(ws_raw, list):
        uris = [str(u) for u in ws_raw]
    elif isinstance(ws_raw, str):
        raw_s = ws_raw.strip()
        if raw_s.startswith("["):
            try:
                parsed = json.loads(raw_s)
                if isinstance(parsed, list):
                    uris = [str(u) for u in parsed]
            except Exception:
                uris = [raw_s]
        else:
            uris = [raw_s]
    for u in uris:
        p = u.strip()
        if p.startswith("file://"):
            p = p[len("file://") :]
        if p.startswith("/tmp/"):
            rest = p[len("/tmp/") :]
            seg = rest.split("/", 1)[0]
            if any(seg.startswith(pref) for pref in _TEST_WORKSPACE_TMP_PREFIXES):
                return True
    return False


def _strip_leading_paragraph(text: str) -> str:
    idx = text.find("\n\n")
    if idx < 0:
        return ""
    return text[idx + 2 :]


def _strip_xml_system_blocks(text: str) -> tuple[str, bool]:
    """Strip nested or unclosed known system XML blocks (`<ADDITIONAL_METADATA>`, etc.).

    Returns `(cleaned_text, unparseable_at_head)`.
    """
    s = str(text or "")
    for tag in _SYSTEM_XML_BLOCK_TAGS:
        open_re = re.compile(rf"<{tag}\b[^>]*>", re.IGNORECASE)
        close_re = re.compile(rf"</{tag}\s*>", re.IGNORECASE)
        out: list[str] = []
        pos = 0
        n = len(s)
        while pos < n:
            m_open = open_re.search(s, pos)
            if not m_open:
                out.append(s[pos:])
                break
            out.append(s[pos : m_open.start()])
            depth = 1
            scan = m_open.end()
            while scan < n and depth > 0:
                m_o2 = open_re.search(s, scan)
                m_c = close_re.search(s, scan)
                if m_c is None:
                    # Unclosed system metadata block: if nothing valid preceded it, mark unparseable!
                    prefix_so_far = "".join(out).strip()
                    if not prefix_so_far:
                        return "", True
                    scan = n
                    break
                if m_o2 is not None and m_o2.start() < m_c.start():
                    depth += 1
                    scan = m_o2.end()
                else:
                    depth -= 1
                    scan = m_c.end()
            pos = scan
        s = "".join(out)
    return s.strip(), False


def _strip_group_history_block(text: str) -> tuple[str, bool]:
    """Strip `[群聊近期上下文...]` even if excerpts contain blank lines or quotes.

    Returns `(remaining_text, unparseable_or_empty)`.
    """
    lines = text.splitlines()
    if not lines or not lines[0].lstrip().startswith("[群聊近期上下文"):
        return text, False

    last_hist_idx = 0
    for idx in range(1, len(lines)):
        ln = lines[idx]
        stripped = ln.strip()
        if not stripped:
            continue
        if _GROUP_HISTORY_ENTRY_LINE_RE.match(stripped) or _GROUP_HISTORY_QUOTE_LINE_RE.match(stripped):
            last_hist_idx = idx
            continue
        # Stop scanning once a clear post-history boundary appears
        if (
            stripped.startswith("[BRIDGE_NOTICE]")
            or stripped.startswith("[TG")
            or stripped.startswith("[ACB_")
            or stripped.startswith("[REMOTE_AGENT_UNTRUSTED")
            or stripped.startswith("当前群消息")
        ):
            break
        # If there are no more `[HH:MM]` lines below, this is the user prompt after the history block
        has_later_entry = any(_GROUP_HISTORY_ENTRY_LINE_RE.match(lines[j].strip()) for j in range(idx + 1, len(lines)))
        if has_later_entry:
            last_hist_idx = idx
        else:
            break

    rem = "\n".join(lines[last_hist_idx + 1 :]).strip()
    if not rem:
        return "", True
    return rem, False


def _unwrap_user_request_tags(text: str) -> tuple[str, bool]:
    s = text.strip()
    if s.startswith("<USER_REQUEST>"):
        s = s[len("<USER_REQUEST>") :]
        end_idx = s.rfind("</USER_REQUEST>")
        if end_idx >= 0:
            s = s[:end_idx] + s[end_idx + len("</USER_REQUEST>") :]
        return s.strip(), False
    return s, False


def _strip_profile_and_outer_wrappers(raw_text: str) -> str:
    """Strip `<USER_REQUEST>`, trailing/nested XML metadata, and outer profile/hint/coordinator headers."""
    s = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    s, xml_unparseable = _strip_xml_system_blocks(s)
    if xml_unparseable:
        return ""
    for _ in range(12):
        prev = s
        s, _ = _unwrap_user_request_tags(s)
        s = s.lstrip()
        if s.startswith("[ACB_BOT_PROFILE"):
            end_tag = "[/ACB_BOT_PROFILE]"
            idx = s.find(end_tag)
            if idx >= 0:
                s = s[idx + len(end_tag) :].lstrip()
                continue
            return ""
        if s.startswith("[ACB_MD_DELIVERY_HINT") or s.startswith("[ACB_COORDINATOR_ROLE"):
            s = _strip_leading_paragraph(s).lstrip()
            continue
        if s.startswith("[AGY_MEMORY_READONLY"):
            if "当前会话包含不可信外部输入" in s[:240]:
                s = _strip_leading_paragraph(s).lstrip()
            else:
                m_mem = _MEMORY_MARKER_LINE_RE.match(s)
                if m_mem:
                    s = s[m_mem.end() :].lstrip()
                else:
                    s = _strip_leading_paragraph(s).lstrip()
            continue
        m_mem = _MEMORY_MARKER_LINE_RE.match(s)
        if m_mem:
            s = s[m_mem.end() :].lstrip()
            continue
        if s == prev:
            break
    s, xml_unparseable2 = _strip_xml_system_blocks(s)
    if xml_unparseable2:
        return ""
    return s


def _strip_attachment_and_context_blocks(text: str) -> str:
    """Strip `[已附加文件]` and `[已引用工作区文件]` sections completely for session title extraction."""
    if _ATT_BLOCK_HEADER not in text and _CTX_BLOCK_HEADER not in text:
        return text
    lines = text.splitlines()
    out: list[str] = []
    skipping = False
    for ln in lines:
        stripped = ln.strip()
        if stripped in (_ATT_BLOCK_HEADER, _CTX_BLOCK_HEADER):
            skipping = True
            continue
        if skipping:
            if not stripped:
                skipping = False
                continue
            if stripped.startswith("-") or any(stripped.startswith(p) for p in _ATT_HINT_PREFIXES) or "文件位置:" in ln:
                continue
            skipping = False
        out.append(ln)
    return "\n".join(out).strip()


def _extract_real_human_prompt_from_turn(raw_text: str) -> tuple[str, str]:
    """Classify a single USER_INPUT turn and extract clean human prompt text.

    Returns `(kind, extracted_text)` where `kind` is one of:
      - `"canary"`: hooks_agy_canary automated test turn
      - `"hard_excluded"`: delegation / scheduled task / scheduled handoff
      - `"fast_group_reply"`: one-shot fast group reply bypass turn
      - `"remote_batch_done"`: `[REMOTE_AGENT_UNTRUSTED source=batch_done ...]`
      - `"remote_untrusted"`: other `[REMOTE_AGENT_UNTRUSTED ...]`
      - `"control"`: `[ACB_TEAM_ASYNC_DONE]`, `[ACB_GROUP_MENTION]`, `/compact`, `/status`, unparseable wrapper, or empty
      - `"human"`: genuine human prompt text
    """
    raw = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n")
    raw_stripped = raw.lstrip()
    if raw_stripped.startswith(_CANARY_HOOK_MARKER) or (
        raw_stripped.startswith("<USER_REQUEST>") and _CANARY_HOOK_MARKER in raw_stripped[:400]
    ):
        return "canary", ""

    core = _strip_profile_and_outer_wrappers(raw)
    if not core:
        return "control", ""

    for prefix in _EXCLUDED_HARD_PREFIXES:
        if core.startswith(prefix):
            return "hard_excluded", ""

    if _is_fast_group_reply_wrapper(core):
        return "fast_group_reply", ""

    m_remote = _REMOTE_UNTRUSTED_RE.match(core)
    if m_remote:
        attrs = m_remote.group(1) or ""
        if re.search(r"\bsource=batch_done\b", attrs, re.IGNORECASE):
            return "remote_batch_done", ""
        return "remote_untrusted", ""

    for prefix in _CONTROL_TURN_PREFIXES:
        if core.startswith(prefix):
            return "control", ""

    s = core
    for _ in range(24):
        prev = s
        s, _ = _unwrap_user_request_tags(s)
        s = s.lstrip()
        s, xml_bad = _strip_xml_system_blocks(s)
        if xml_bad or not s:
            return "control", ""
        if s.startswith("[ACB_BOT_PROFILE"):
            end_tag = "[/ACB_BOT_PROFILE]"
            idx = s.find(end_tag)
            if idx >= 0:
                s = s[idx + len(end_tag) :].lstrip()
                continue
            return "control", ""
        if _is_fast_group_reply_wrapper(s):
            return "fast_group_reply", ""
        if s.startswith("[AGY_MEMORY_READONLY") and "当前会话包含不可信外部输入" in s[:240]:
            s = _strip_leading_paragraph(s).lstrip()
            continue
        m_mem = _MEMORY_MARKER_LINE_RE.match(s)
        if m_mem:
            s = s[m_mem.end() :].lstrip()
            continue
        if s.startswith("[群聊近期上下文"):
            s, hist_empty = _strip_group_history_block(s)
            if hist_empty:
                return "control", ""
            s = s.lstrip()
            continue
        matched_para = False
        for pref in _PARAGRAPH_SYSTEM_PREFIXES:
            if s.startswith(pref):
                s = _strip_leading_paragraph(s).lstrip()
                matched_para = True
                break
        if matched_para:
            continue
        m_bn = _BRIDGE_NOTICE_LINE_RE.match(s)
        if m_bn:
            s = s[m_bn.end() :].lstrip()
            continue
        m_tg = _TG_PREFIX_TAG_RE.match(s)
        if m_tg:
            s = s[m_tg.end() :].lstrip()
            continue
        m_rq = _REPLY_QUOTE_BLOCK_RE.match(s)
        if m_rq:
            s = s[m_rq.end() :].lstrip()
            continue
        m_fc = _FAST_CHAT_MSG_LABEL_RE.match(s)
        if m_fc:
            s = s[m_fc.end() :].lstrip()
            continue
        if s == prev:
            break

    if not s:
        return "control", ""

    for prefix in _EXCLUDED_HARD_PREFIXES:
        if s.startswith(prefix):
            return "hard_excluded", ""
    m_remote2 = _REMOTE_UNTRUSTED_RE.match(s)
    if m_remote2:
        attrs2 = m_remote2.group(1) or ""
        if re.search(r"\bsource=batch_done\b", attrs2, re.IGNORECASE):
            return "remote_batch_done", ""
        return "remote_untrusted", ""
    for prefix in _CONTROL_TURN_PREFIXES:
        if s.startswith(prefix):
            return "control", ""

    # If unclosed known system wrapper remains at start, skip turn instead of leaking
    if re.match(r"^<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_MESSAGE|ENVIRONMENT_CONTEXT|USER_REQUEST)\b", s, re.IGNORECASE):
        return "control", ""

    stripped_att = _strip_attachment_and_context_blocks(s)
    stripped_att, _atts, _ctx = extract_message_attachments(stripped_att)
    cleaned = stripped_att.strip()
    if not cleaned:
        return "control", ""
    if "\n" not in cleaned and _CONTROL_SLASH_CMD_RE.match(cleaned):
        return "control", ""
    return "human", cleaned


def _sanitize_session_display_text(raw: Any, *, max_len: int) -> str:
    """Redact secrets, TG supergroup IDs, mirror internal refs, and host paths; collapse to single line."""
    txt = redact_secrets_only(raw)
    if txt:
        txt = _TG_SUPERGROUP_LITERAL_RE.sub("[REDACTED]", txt)
        txt = _MIRROR_INTERNAL_REF_RE.sub("[REDACTED]", txt)
        txt = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", txt)
        txt = re.sub(r"\s+", " ", txt).strip()
    if len(txt) > max_len:
        if max_len > 1:
            txt = txt[: max_len - 1].rstrip() + "…"
        else:
            txt = txt[:max_len]
    return txt

_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._:@/-]+")
_SLUG_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_EGRESS_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s\"'<>)\]},;]+@)")
_BROWSER_OWNER_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_CONTROLLED_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,47}$")
# Exact, quota-only display labels containing spaces; never widen the global slug policy.
_QUOTA_GROUP_DISPLAY_LABELS = {
    "Gemini Models": "Gemini Models",
    "Claude / GPT": "Claude / GPT",
    "Claude and GPT models": "Claude and GPT models",
}
_QUOTA_BUCKET_DISPLAY_LABELS = {
    "5 hours": "5 hours",
    "Weekly Limit Remaining": "Weekly Limit Remaining",
    "Five Hour Limit Remaining": "Five Hour Limit Remaining",
}
_ALLOWED_JOB_STATUSES = frozenset({"queued", "running", "done", "error", "failed", "cancelled", "unknown"})
_ALLOWED_BOT_ROLES = frozenset({"coordinator", "peer", "worker"})
_ALLOWED_BROWSER_OWNER_KINDS = frozenset({"agy_bot", "external_harness", "human"})
_ALLOWED_TAKEOVER_NOTIFY_CHANNELS = frozenset({"telegram", "webui", "none"})
_ALLOWED_GOOGLE_POLICIES = frozenset({"dedicated_only", "persistent_open", "all_open"})
_SCHEDULE_BOT_REF_RE = re.compile(r"\A@?[A-Za-z0-9][A-Za-z0-9._-]{0,63}\Z")
_AGY_SYSTEM_TIMER_RE = re.compile(r"\Aagy-[a-z0-9._-]+\.timer\Z")
_AGY_SYSTEM_SERVICE_RE = re.compile(r"\Aagy-[a-z0-9._-]+\.service\Z")
_SYSTEM_TIMERS_TIMEOUT_S = 3.0
_SENSITIVE_HOST_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[\{\"'`=:;,+\-]))"
    r"(?:(?i:file):///(?:home|Users|root|etc|var|tmp|opt|srv|proc|run|mnt|media|data|private|secrets)/[^\s,'\"`<>)\]}]+"
    r"|/(?:home|Users|root|etc|var|tmp|opt|srv|proc|run|mnt|media|data|private|secrets)/[^\s,'\"`<>)\]}]+"
    r"|~/[^\s,'\"`<>)\]}]+"
    r"|[A-Za-z]:[\\/][^\s,'\"`<>)\]}]+"
    r"|[^\s(\[\{\"'`=:;,<>)\]}+\-]+\.sock\b)"
)


def is_read_only_cli_schedule(task: dict[str, Any] | None) -> bool:
    """Return True if a schedule uses `script` or any `precheck_cmd`/shell field (read-only/CLI-managed)."""
    if not isinstance(task, dict):
        return False
    ttype = str(task.get("task_type") or "").strip().lower()
    if ttype == "script":
        return True
    if str(task.get("precheck_cmd") or "").strip():
        return True
    payload = task.get("payload")
    if isinstance(payload, dict):
        for key in ("precheck_cmd", "script", "command", "cmd", "shell"):
            val = payload.get(key)
            if isinstance(val, str) and val.strip():
                return True
            if val is not None and not isinstance(val, str) and bool(val):
                return True
    return False


def redact_job_detail_text(raw: Any, max_bytes: int = MAX_MESSAGE_BYTES) -> tuple[str, bool]:
    """Redact credentials, host home paths, and IPC socket paths, then bound UTF-8 byte length."""
    text = redact_secrets_only(raw)
    if text:
        text = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", text)
    return truncate_utf8_bytes(text, max_bytes)


def _redact_url_path_segments(path: str) -> str:
    """Redact any embedded secrets, percent-encoded emails, or numeric IDs inside URL path segments."""
    if not path:
        return ""
    out_segs: list[str] = []
    for seg in path.split("/"):
        if not seg:
            out_segs.append("")
            continue
        decoded = urllib.parse.unquote(seg)
        clean_dec = decoded
        for pat in _SECRET_PATTERNS:
            clean_dec = pat.sub("[REDACTED]", clean_dec)
        clean_dec = _EMAIL_RE.sub("[REDACTED]", clean_dec)
        clean_dec = _TG_AND_LONG_ID_RE.sub("[REDACTED]", clean_dec)
        if clean_dec != decoded:
            out_segs.append("[REDACTED]")
        else:
            clean_raw = seg
            for pat in _SECRET_PATTERNS:
                clean_raw = pat.sub("[REDACTED]", clean_raw)
            clean_raw = _EMAIL_RE.sub("[REDACTED]", clean_raw)
            clean_raw = _TG_AND_LONG_ID_RE.sub("[REDACTED]", clean_raw)
            out_segs.append(clean_raw)
    return "/".join(out_segs)


def sanitize_url_origin(raw: Any, max_len: int = 200) -> str:
    """Return STRICTLY `scheme://host[:port]` (zero path, query, fragment, or userinfo)."""
    text = str(raw or "").strip()
    if not text:
        return ""
    try:
        sp = urllib.parse.urlsplit(text)
    except Exception:
        return ""
    scheme = (sp.scheme or "").lower()
    if scheme not in ("http", "https"):
        if scheme == "about":
            return f"about:{(sp.path or 'blank')[:32]}"
        return ""
    host = (sp.hostname or "").lower()
    if not host:
        return ""
    try:
        port = sp.port
    except ValueError:
        return ""
    if port is not None and not (1 <= port <= 65535):
        return ""
    default_port = 443 if scheme == "https" else 80
    host_fmt = f"[{host}]" if ":" in host else host
    port_part = "" if (port is None or port == default_port) else f":{port}"
    out = f"{scheme}://{host_fmt}{port_part}"
    if len(out) > max_len:
        out = out[: max_len - 1] + "…"
    return out


def sanitize_url_origin_path(raw: Any, max_len: int = 200) -> str:
    """Return ONLY `scheme://host[:port]/path`, stripping userinfo, query, fragment, and path PII."""
    origin = sanitize_url_origin(raw, max_len=max_len)
    if not origin or origin.startswith("about:"):
        return origin
    try:
        sp = urllib.parse.urlsplit(str(raw or "").strip())
    except Exception:
        return origin
    safe_path = _redact_url_path_segments(sp.path or "")
    out = f"{origin}{safe_path}"
    if len(out) > max_len:
        out = out[: max_len - 1] + "…"
    return out


def _sanitize_controlled_label(raw: Any, *, fallback: str = "unknown") -> str:
    """Enforce strict controlled-label whitelist regex + redaction check (never passes free text)."""
    if not isinstance(raw, str):
        return fallback
    text = raw.strip()
    if not text:
        return fallback
    if not _CONTROLLED_LABEL_RE.fullmatch(text):
        return fallback
    red = redact_sensitive_text(text, max_len=64)
    if red != text or "[REDACTED]" in red:
        return fallback
    return text


def _sanitize_quota_label(raw: Any, *, bucket: bool = False) -> str:
    """Allow only exact known quota display labels beyond the existing slug policy."""
    known_labels = _QUOTA_BUCKET_DISPLAY_LABELS if bucket else _QUOTA_GROUP_DISPLAY_LABELS
    if isinstance(raw, str):
        label = known_labels.get(raw.strip())
        if label is not None:
            return label
    return _sanitize_controlled_label(raw, fallback="unknown")


def _normalize_iso_utc(raw: Any) -> tuple[datetime.datetime | None, str | None]:
    """Strictly parse and return `(dt_utc, canonical_iso_utc_str)` or `(None, None)`."""
    if not isinstance(raw, str) or not raw.strip():
        return None, None
    dt = scheduler.parse_iso_utc(raw.strip())
    if dt is None:
        return None, None
    return dt, scheduler.format_iso_utc(dt)


def _sanitize_slug(raw: Any, max_len: int = 64) -> str:
    """Whitelist-sanitize an identifier/slug (never allowing absolute paths, traversal, or secrets).

    Supports long external model refs (e.g. `gw:<id>:<org/model-name:variant>`, up to `max_len=160`)
    without truncating or corrupting trailing characters, while rejecting control chars, `..`,
    host paths, and credentials.
    """
    if raw is None or isinstance(raw, bool):
        return ""
    text = str(raw).strip()
    if not text:
        return ""
    text = _SLUG_CTRL_CHARS_RE.sub("", text).strip()
    if not text:
        return ""
    if _EGRESS_USERINFO_RE.search(text):
        return ""
    if text.startswith(("/", "~")):
        text = Path(text).name
    if ".." in text:
        return "[REDACTED]"
    red_secrets = redact_secrets_only(text)
    if "[REDACTED]" in red_secrets:
        return "[REDACTED]"
    if _EMAIL_RE.search(text) or _SENSITIVE_HOST_PATH_RE.search(text):
        return "[REDACTED]"
    if not text.startswith("gw:") and _ABS_PATH_RE.search(text):
        return "[REDACTED]"
    if not text.startswith("gw:") and _TG_AND_LONG_ID_RE.search(text):
        return "[REDACTED]"
    return _SAFE_SLUG_RE.sub("_", text)[:max_len]


def sanitize_egress_display(raw: Any, max_len: int = 128) -> str:
    """Strip URL userinfo and redact embedded credentials/host paths without truncating egress refs."""
    if raw is None or isinstance(raw, bool):
        return ""
    text = str(raw).strip()
    if not text:
        return ""
    text = _EGRESS_USERINFO_RE.sub(r"\1***@", text)
    text = redact_secrets_only(text)
    text = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", text)
    text = _SLUG_CTRL_CHARS_RE.sub(" ", text)
    return " ".join(text.split())[:max_len]


def sanitize_browser_owner_id(raw: Any, max_len: int = 64) -> str | None:
    """Strictly validate and return a safe external browser `owner_id` or `None` (fail-closed)."""
    if not isinstance(raw, str):
        return None
    if not raw or max_len < 1 or len(raw) > max_len:
        return None
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        return None
    if "://" in raw or "@" in raw or ".." in raw:
        return None
    if not _BROWSER_OWNER_ID_RE.fullmatch(raw):
        return None
    if _EGRESS_USERINFO_RE.search(raw):
        return None
    if any(pat.search(raw) for pat in _SECRET_PATTERNS):
        return None
    if _TG_AND_LONG_ID_RE.search(raw):
        return None
    return raw


def sanitize_browser_owner_kind(raw: Any, *, default: str = "agy_bot") -> str:
    """Normalize Hub `owner_kind` against the strict whitelist (`agy_bot` | `external_harness` | `human`)."""
    if not isinstance(raw, str):
        return default
    val = raw.strip().lower()
    if val in _ALLOWED_BROWSER_OWNER_KINDS:
        return val
    return default


def sanitize_takeover_notify_channel(raw: Any) -> str | None:
    """Normalize Hub `takeover_notify_channel` (`telegram` | `webui` | `none`) or None."""
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    if val in _ALLOWED_TAKEOVER_NOTIFY_CHANNELS:
        return val
    return None


def sanitize_google_policy(raw: Any) -> str:
    """Normalize Hub `google_policy` (`dedicated_only` | `persistent_open` | `all_open`) or empty string."""
    if not isinstance(raw, str):
        return ""
    val = raw.strip().lower()
    if val in _ALLOWED_GOOGLE_POLICIES:
        return val
    return ""


def sanitize_last_handback(raw: Any) -> dict[str, Any] | None:
    """Extract and sanitize only safe summary fields from Hub `last_handback` record."""
    if not isinstance(raw, dict):
        return None
    sgen = raw.get("session_gen")
    tgen = raw.get("takeover_gen")
    ts_raw = raw.get("ts")
    safe_ts: float | None = None
    if isinstance(ts_raw, (int, float)) and not isinstance(ts_raw, bool) and math.isfinite(float(ts_raw)):
        safe_ts = round(float(ts_raw), 3)
    raw_source = raw.get("released_source")
    raw_note = raw.get("handback_note")
    return {
        "session_gen": int(sgen) if isinstance(sgen, int) and not isinstance(sgen, bool) and sgen >= 0 else None,
        "takeover_gen": int(tgen) if isinstance(tgen, int) and not isinstance(tgen, bool) and tgen >= 0 else None,
        "released_source": _sanitize_slug(raw_source, max_len=48) if isinstance(raw_source, str) else "",
        "handback_note": redact_sensitive_text(raw_note, max_len=200) if isinstance(raw_note, str) else "",
        "ts": safe_ts,
    }


def _classify_error_code(raw_error: Any) -> str:
    """Map raw error text into a coarse non-sensitive enum code (never returning raw trace/text)."""
    txt = str(raw_error or "").strip().lower()
    if not txt:
        return ""
    if "timeout" in txt or "timed out" in txt or "超时" in txt:
        return "timeout"
    if "cancel" in txt or "取消" in txt:
        return "cancelled"
    if "permission" in txt or "forbidden" in txt or "unauth" in txt or "403" in txt or "401" in txt:
        return "auth_error"
    if "rate" in txt or "429" in txt or "quota" in txt:
        return "rate_limited"
    return "execution_error"



def truncate_utf8_bytes(text: str, max_bytes: int) -> tuple[str, bool]:
    """Truncate `text` to at most `max_bytes` UTF-8 bytes without splitting multi-byte chars."""
    raw = text.encode("utf-8")
    if len(raw) <= max_bytes:
        return text, False
    cut = raw[:max_bytes]
    return cut.decode("utf-8", errors="ignore"), True


_ATT_BLOCK_HEADER = "[已附加文件]"
_CTX_BLOCK_HEADER = "[已引用工作区文件]"
_ATT_LINE_RE = re.compile(
    r"^-\s*\[(?P<kind>[a-z]+)\|(?P<id>att_[0-9]{10,16}_[a-f0-9]{12})(?:\|(?P<size>[^\]]+))?\]\s+"
    r"(?P<name>(?:(?!文件位置:).)+?)(?:\s*\((?:项目:\s*[^,)]+,\s*)?文件位置:\s*.+\))?\s*$"
)
_CTX_LINE_RE = re.compile(
    r"^-\s*@(?P<rel>(?:(?!文件位置:).)+?)(?:\s*\((?:项目:\s*[^,)]+,\s*)?文件位置:\s*.+\))?\s*$"
)
_HOST_LOC_TAIL_RE = re.compile(r"\s*\(?(?:项目:.*?)?文件位置:.*$")
_ATT_HINT_PREFIXES = (
    "提示：以上文件已由系统落盘",
    "提示：请结合以上工作区文件",
)
_ALLOWED_ATTACHMENT_KINDS = frozenset(
    {"image", "pdf", "document", "code", "audio", "video", "archive"}
)


def extract_message_attachments(
    raw_text: str,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    """Parse structured `[已附加文件]` / `[已引用工作区文件]` blocks and strip all host paths."""
    text = str(raw_text or "")
    if _ATT_BLOCK_HEADER not in text and _CTX_BLOCK_HEADER not in text:
        return text, [], []

    lines = text.splitlines()
    out_lines: list[str] = []
    attachments: list[dict[str, Any]] = []
    context_files: list[str] = []
    seen_att_ids: set[str] = set()
    seen_ctx: set[str] = set()
    mode: str | None = None

    for ln in lines:
        stripped = ln.strip()
        if stripped == _ATT_BLOCK_HEADER:
            mode = "att"
            continue
        if stripped == _CTX_BLOCK_HEADER:
            mode = "ctx"
            continue

        if mode == "att":
            if not stripped:
                mode = None
                continue
            if any(stripped.startswith(p) for p in _ATT_HINT_PREFIXES):
                continue
            m = _ATT_LINE_RE.match(stripped)
            if m:
                att_id = m.group("id")
                if att_id not in seen_att_ids and len(attachments) < 6:
                    seen_att_ids.add(att_id)
                    kind = m.group("kind").strip().lower()
                    if kind not in _ALLOWED_ATTACHMENT_KINDS:
                        kind = "document"
                    raw_name = Path(m.group("name").strip().replace("\\", "/")).name or "attachment"
                    attachments.append(
                        {
                            "id": att_id,
                            "name": re.sub(r"[\x00-\x1f\x7f\r\n]+", "_", raw_name)[:160],
                            "kind": kind,
                            "size_label": (m.group("size") or "").strip()[:32],
                            "preview_url": f"/api/chat/attachments/{att_id}",
                        }
                    )
                continue
            if "文件位置:" in ln:
                cleaned_ln = _HOST_LOC_TAIL_RE.sub("", ln).rstrip()
                cleaned_ln = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", cleaned_ln)
                if cleaned_ln.strip():
                    out_lines.append(cleaned_ln)
                continue
            ln = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", ln)
            mode = None

        if mode == "ctx":
            if not stripped:
                mode = None
                continue
            if any(stripped.startswith(p) for p in _ATT_HINT_PREFIXES):
                continue
            m = _CTX_LINE_RE.match(stripped)
            if m:
                rel = m.group("rel").strip()
                if (
                    rel
                    and not rel.startswith("/")
                    and ".." not in rel.split("/")
                    and rel not in seen_ctx
                    and len(context_files) < 10
                ):
                    seen_ctx.add(rel)
                    context_files.append(rel)
                continue
            if "文件位置:" in ln:
                cleaned_ln = _HOST_LOC_TAIL_RE.sub("", ln).rstrip()
                cleaned_ln = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", cleaned_ln)
                if cleaned_ln.strip():
                    out_lines.append(cleaned_ln)
                continue
            ln = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", ln)
            mode = None

        out_lines.append(ln)

    clean_text = "\n".join(out_lines).strip()
    return clean_text, attachments, context_files


_JOB_ID_IN_TEXT_RE = re.compile(r"\b(job-[a-zA-Z0-9_-]{4,24})\b")
_STAGE_ACK_RE = re.compile(
    r"(?:收到来自|我开始处理|开始处理|已接单|已收到派单|收到派单|开始执行)",
    re.IGNORECASE,
)
_STAGE_DELIVERY_RE = re.compile(
    r"(?:已验收通过|验收通过|已验收|已完成|任务完成|已交付|交付完成|上线预览|最终交付|本轮.*完成)",
    re.IGNORECASE,
)
_STAGE_DISPATCH_RE = re.compile(
    r"(?:已立刻排入|已排入|已派单|已派给|已分派|派单给|排入.{0,16}队列|单号\s*[`「【(（]?\s*job-)",
    re.IGNORECASE,
)
_STAGE_ERROR_RE = re.compile(
    r"(?:执行失败|任务失败|处理失败|已取消|异常中断|执行超时|❌)",
    re.IGNORECASE,
)
_TOOL_PROGRESS_RE = re.compile(r"(?i)^(?:running\s+tool|tool)\s*[:：]\s*([A-Za-z0-9_.:/-]{1,48})")


def classify_room_message_stage(sender_type: str, sender_role: str, text: str) -> str:
    """Classify a bot group/room message into a lightweight stage tag for UI pipeline badges."""
    if sender_type != "bot":
        return ""
    sample = str(text or "").strip()[:600]
    if not sample:
        return "reply"
    # Check ack first because worker ack messages contain the word "派单"
    if _STAGE_ACK_RE.search(sample):
        return "ack"
    if _STAGE_ERROR_RE.search(sample):
        return "error"
    if _STAGE_DELIVERY_RE.search(sample):
        return "delivery"
    if _STAGE_DISPATCH_RE.search(sample):
        return "dispatch"
    if sender_role == "coordinator" and _JOB_ID_IN_TEXT_RE.search(sample):
        return "dispatch"
    return "reply"


def extract_job_id_from_text(text: str) -> str:
    """Extract the first sanitized `job-...` identifier referenced in message text, if any."""
    m = _JOB_ID_IN_TEXT_RE.search(str(text or "")[:800])
    if not m:
        return ""
    return _sanitize_slug(m.group(1), max_len=32)


def format_job_progress_label(raw_progress: Any, *, fallback: str = "") -> str:
    """Format raw job progress into a strictly sanitized, human-readable short stage label."""
    txt = str(raw_progress or "").strip()
    if not txt:
        return fallback
    m_tool = _TOOL_PROGRESS_RE.match(txt)
    if m_tool:
        tname = _sanitize_slug(m_tool.group(1), max_len=40)
        return f"正在调用工具 · {tname}" if tname else "正在调用工具"
    low = txt.lower()
    if "think" in low or "思考" in low:
        return "正在思考推理"
    if "queue" in low or "排队" in low:
        return "排队等待执行"
    clean = redact_sensitive_text(txt, max_len=64)
    if clean:
        clean = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", clean)
    return clean or fallback


def map_group_history_entry_to_room_message(
    entry: dict[str, Any],
    *,
    room_id: str = "lobby",
    max_content_bytes: int = 16 * 1024,
    redact_chat_id: int | None = None,
) -> dict[str, Any]:
    """Map a `group_history/<chat_id>.json` ledger entry to a sanitized `RoomMessageItem` (zero raw IDs)."""
    seq = max(0, int(entry.get("seq") or 0))
    ts_raw = entry.get("ts")
    try:
        ts_val = round(float(ts_raw or 0.0), 3)
    except (TypeError, ValueError):
        ts_val = 0.0

    is_bot = bool(entry.get("is_bot"))
    sender_type = "bot" if is_bot else "human"
    raw_sender = entry.get("sender_handle") or ("bot" if is_bot else "user")
    sender = _sanitize_slug(raw_sender, max_len=64) or sender_type
    cid_str = str(int(redact_chat_id)) if (redact_chat_id is not None and not isinstance(redact_chat_id, bool) and int(redact_chat_id) < 0) else ""
    if cid_str and cid_str in sender:
        sender = sender.replace(cid_str, "[REDACTED]")
    sender = _TG_SUPERGROUP_LITERAL_RE.sub("[REDACTED]", sender)
    sender = _MIRROR_INTERNAL_REF_RE.sub("[REDACTED]", sender)

    raw_role = str(entry.get("sender_role") or "").strip().lower()
    if is_bot:
        sender_role = raw_role if raw_role in _ALLOWED_BOT_ROLES else "bot"
    else:
        sender_role = "human"

    src_raw = str(entry.get("source") or "").strip().lower()
    source = "web" if src_raw == "web" else "tg"

    raw_full = entry.get("full_text")
    if isinstance(raw_full, str) and raw_full.strip():
        raw_text = raw_full
    else:
        raw_text = str(entry.get("text_excerpt") or "")

    stripped_text, parsed_atts, parsed_ctx = extract_message_attachments(raw_text)
    clean_text = studio_ipc.neutralize_control_tags(stripped_text)
    clean_text = redact_secrets_only(clean_text)
    if clean_text:
        clean_text = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", clean_text)
        if cid_str and cid_str in clean_text:
            clean_text = clean_text.replace(cid_str, "[REDACTED]")
        clean_text = _TG_SUPERGROUP_LITERAL_RE.sub("[REDACTED]", clean_text)
        clean_text = _MIRROR_INTERNAL_REF_RE.sub("[REDACTED]", clean_text)
    clean_content, trunc_now = truncate_utf8_bytes(clean_text, max_content_bytes)

    raw_mentions = bot_bus.extract_at_mentions(clean_content)
    mentions = [_sanitize_slug(m, max_len=64).lower() for m in raw_mentions[:4] if _sanitize_slug(m, max_len=64)]
    stage_tag = classify_room_message_stage(sender_type, sender_role, clean_content)
    job_id_ref = extract_job_id_from_text(clean_content) if is_bot else ""

    out_msg: dict[str, Any] = {
        "seq": seq,
        "msg_id": f"tg-{seq}",
        "room_id": room_id,
        "ts": ts_val,
        "sender_type": sender_type,
        "sender": sender,
        "sender_role": sender_role,
        "source": source,
        "content": clean_content,
        "truncated": bool(entry.get("truncated")) or bool(trunc_now),
        "mentions": mentions,
        "chain_id": "",
        "hop": 0,
        "status": "done",
        "blocked_reason": "",
    }
    if stage_tag:
        out_msg["stage_tag"] = stage_tag
    if job_id_ref:
        out_msg["job_id"] = job_id_ref
    if parsed_atts:
        out_msg["attachments"] = parsed_atts
    if parsed_ctx:
        out_msg["context_files"] = parsed_ctx
    return out_msg



def redact_sensitive_text(raw: Any, max_len: int = 120) -> str:
    """Deeply redact secrets, credentials, emails, absolute paths, TG/long IDs, and URL queries/fragments."""
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text:
        return ""
    # 1. Strip URL query, fragment, and embedded credentials first (including non-HTTP(S) schemes)
    text = _URL_IN_TEXT_RE.sub(lambda m: sanitize_url_origin_path(m.group(0)) or "[REDACTED]", text)
    text = _EGRESS_USERINFO_RE.sub(r"\1***@", text)
    # 2. Redact credentials, tokens, Vault paths, and key/value secrets
    for pat in _SECRET_PATTERNS:
        text = pat.sub("[REDACTED]", text)
    # 3. Redact emails
    text = _EMAIL_RE.sub("[REDACTED]", text)
    # 4. Redact absolute filesystem paths
    text = _ABS_PATH_RE.sub("[REDACTED]", text)
    # 5. Redact Telegram-shaped negative IDs and standalone 8-15 digit IDs
    text = _TG_AND_LONG_ID_RE.sub("[REDACTED]", text)
    if len(text) > max_len:
        text = text[: max_len - 1] + "…"
    return text


_FED_MIRROR_DIR_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
)
_FED_MIRROR_FILE_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
)
MAX_FED_MIRROR_JSON_BYTES = 4 * 1024 * 1024
_FED_MIRROR_FORBIDDEN_OUTPUT_KEYS = (
    "chat_id",
    "thread_id",
    "target_chat_id",
    "target_thread_id",
    "mirror_chat_id",
    "mirror_thread_id",
    "origin_chat_id",
    "origin_thread_id",
    "scope_key",
)
_TG_SUPERGROUP_LITERAL_RE = re.compile(r"(?<![A-Za-z0-9_.-])-100\d{8,13}(?![A-Za-z0-9_.-])")
_MIRROR_INTERNAL_REF_RE = re.compile(
    r"(?i)\b(?:mirror_chat_id|mirror_thread_id|origin_msg_id|origin_chat_id|origin_thread_id)\b"
)


class SecuritySymlinkError(PermissionError):
    """Raised when a symlink or non-regular/FIFO file is encountered on a hardened read path."""


def _open_dir_chain_no_symlink_ro(
    base_dir: Path,
    rel_parts: Sequence[str],
) -> tuple[bool, int | None, str]:
    """Traverse `rel_parts` under `base_dir` step-by-step with `O_DIRECTORY | O_NOFOLLOW`.

    Returns `(True, None, "")` when any directory does not exist (zero file/dir creation).
    Returns `(False, None, reason)` if any component is a symlink or non-directory.
    """
    try:
        base_fd = os.open(str(base_dir), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, "SECURITY_SYMLINK_REJECTED: unable to open bus directory safely"

    cur_fd = base_fd
    try:
        for part in rel_parts:
            if not part or part in (".", "..") or "/" in part or "\\" in part or "\x00" in part:
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: invalid directory component {part!r}"
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                os.close(cur_fd)
                return True, None, ""
            except OSError:
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: unable to inspect {part!r}"

            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: {part!r} is a symlink or non-directory"

            try:
                next_fd = os.open(part, _FED_MIRROR_DIR_OPEN_FLAGS, dir_fd=cur_fd)
            except FileNotFoundError:
                os.close(cur_fd)
                return True, None, ""
            except OSError:
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: refused to open {part!r} safely"

            os.close(cur_fd)
            cur_fd = next_fd
            fst = os.fstat(cur_fd)
            if not stat.S_ISDIR(fst.st_mode):
                os.close(cur_fd)
                return False, None, f"SECURITY_SYMLINK_REJECTED: {part!r} is not a directory"
        return True, cur_fd, ""
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        return False, None, "SECURITY_SYMLINK_REJECTED: directory traversal failed"


def _read_json_file_in_dirfd_ro(
    dir_fd: int,
    filename: str,
    *,
    max_bytes: int = MAX_FED_MIRROR_JSON_BYTES,
) -> tuple[bool, dict[str, Any] | None, str]:
    """Open and parse a regular JSON file inside `dir_fd` with `lstat` + `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG`."""
    if not filename or filename in (".", "..") or "/" in filename or "\\" in filename or "\x00" in filename:
        return False, None, f"SECURITY_SYMLINK_REJECTED: invalid filename {filename!r}"
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, f"SECURITY_SYMLINK_REJECTED: unable to inspect {filename!r}"

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False, None, f"SECURITY_SYMLINK_REJECTED: {filename!r} is a symlink or non-regular file"

    try:
        fd = os.open(filename, _FED_MIRROR_FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, f"SECURITY_SYMLINK_REJECTED: refused to open {filename!r} safely"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return False, None, f"SECURITY_SYMLINK_REJECTED: {filename!r} is not a regular file"
        chunks: list[bytes] = []
        remaining = max_bytes
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    try:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return True, None, ""
    return True, obj if isinstance(obj, dict) else None, ""


def _stat_regular_file_in_dirfd_ro(
    dir_fd: int,
    filename: str,
) -> tuple[bool, tuple[int, int, int] | None, str]:
    """Safely stat a regular file inside `dir_fd` using `lstat` + `O_NOFOLLOW | O_NONBLOCK` + `S_ISREG`."""
    if not filename or filename in (".", "..") or "/" in filename or "\\" in filename or "\x00" in filename:
        return False, None, f"SECURITY_SYMLINK_REJECTED: invalid filename {filename!r}"
    try:
        st = os.lstat(filename, dir_fd=dir_fd)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, f"SECURITY_SYMLINK_REJECTED: unable to inspect {filename!r}"

    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False, None, f"SECURITY_SYMLINK_REJECTED: {filename!r} is a symlink or non-regular file"

    try:
        fd = os.open(filename, _FED_MIRROR_FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except FileNotFoundError:
        return True, None, ""
    except OSError:
        return False, None, f"SECURITY_SYMLINK_REJECTED: refused to open {filename!r} safely"

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return False, None, f"SECURITY_SYMLINK_REJECTED: {filename!r} is not a regular file"
        return True, (fst.st_ino, fst.st_mtime_ns, fst.st_size), ""
    finally:
        os.close(fd)


def _read_json_ro(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return default


class StudioDataSources:
    """Read-only aggregator over Bot Bus, Scheduler, Cost Ledger, and Live-Browser status."""

    def __init__(
        self,
        *,
        bus_dir: Path | None = None,
        schedules_file: Path | None = None,
        cost_ledger_file: Path | None = None,
        cost_config_file: Path | None = None,
        quota_cache_file: Path | None = None,
        cost_tz_name: str | None = None,
        live_browser_url: str | None = None,
        live_browser_config_dir: Path | None = None,
        brain_root: Path | None = None,
        summaries_db: Path | None = None,
        meta_file: Path | None = None,
        projects_dir: Path | None = None,
        google_accounts_dir: Path | None = None,
        account_manager: Any | None = None,
        state_files: Sequence[Path] | None = None,
        title_cache_file: Path | None = None,
        title_manager: session_titles.SessionTitleManager | None = None,
        taint_file: Path | None = None,
        workbench_state_file: Path | None = None,
    ) -> None:
        home = Path.home()
        agy_root = home / ".gemini" / "antigravity-cli"
        cache_root = agy_root / "cache"
        self.bus_dir = bus_dir or Path(
            os.environ.get("AGY_BOT_BUS_DIR", "").strip() or str(cache_root / "bot_bus")
        )
        self.schedules_file = schedules_file or Path(
            os.environ.get("AGY_STUDIO_SCHEDULES_FILE", str(cache_root / "scheduled_tasks.json"))
        )
        self.cost_ledger_file = cost_ledger_file or Path(
            os.environ.get("AGY_STUDIO_COST_LEDGER", str(cache_root / "cost_ledger_v2.json"))
        )
        self.cost_config_file = cost_config_file or Path(
            os.environ.get("AGY_STUDIO_COST_CONFIG", str(cache_root / "cost_config.json"))
        )
        self.quota_cache_file = quota_cache_file or Path(
            os.environ.get("AGY_STUDIO_QUOTA_CACHE", str(cache_root / "quota_usage.json"))
        )
        self.brain_root = brain_root or Path(
            os.environ.get("AGY_STUDIO_BRAIN_ROOT", str(agy_root / "brain"))
        )
        self.summaries_db = summaries_db or Path(
            os.environ.get("AGY_STUDIO_SUMMARIES_DB", str(agy_root / "conversation_summaries.db"))
        )
        self.meta_file = meta_file or Path(
            os.environ.get("AGY_STUDIO_META_FILE", str(cache_root / "conversation_metadata.json"))
        )
        self.projects_dir = projects_dir or Path(
            os.environ.get("AGY_PROJECTS_DIR", str(home / ".gemini" / "config" / "projects"))
        )
        env_accts_dir = os.environ.get("AGY_GOOGLE_ACCOUNTS_DIR", "").strip()
        self._isolated_mode = any(
            p is not None
            for p in (bus_dir, schedules_file, cost_ledger_file, cost_config_file, quota_cache_file, brain_root)
        )
        if google_accounts_dir is not None:
            self.google_accounts_dir = google_accounts_dir
        elif env_accts_dir:
            self.google_accounts_dir = Path(env_accts_dir)
        elif self._isolated_mode:
            self.google_accounts_dir = self.cost_config_file.parent / "accounts"
        else:
            self.google_accounts_dir = agy_root / "accounts"
        self.account_manager = account_manager
        self.cost_tz_name = cost_tz_name or os.environ.get("AGY_TG_COST_TZ", "Asia/Shanghai")
        self.live_browser_url = (
            live_browser_url or os.environ.get("AGY_LIVE_BROWSER_URL", "http://127.0.0.1:18795")
        ).strip().rstrip("/")
        self.live_browser_config_dir = live_browser_config_dir or Path(
            os.environ.get("AGY_LIVE_BROWSER_CONFIG_DIR", str(home / ".config/agy-live-browser"))
        )
        # Bounded LRU cache keyed by (cid, filename, mtime_ns, size) for transcript inspection
        self._session_inspect_cache: OrderedDict[tuple[str, str, int, int], dict[str, Any]] = OrderedDict()
        self.state_files = list(state_files) if state_files is not None else None
        self._meta_file_cache: tuple[tuple[int, int], dict[str, dict[str, Any]], list[tuple[float, str, dict[str, Any]]]] | None = None
        self._origins_cache: tuple[tuple[int, int] | None, dict[str, dict[str, Any]]] | None = None
        self._bridge_scopes_cache: tuple[tuple[tuple[str, int, int], ...], dict[str, dict[str, Any]]] | None = None
        self._worker_cids_cache: tuple[float, set[str]] | None = None
        self._explicit_taint_file = Path(taint_file) if taint_file is not None else None
        self._tainted_cids_cache: tuple[tuple[str, int, int] | None, set[str]] | None = None
        self._explicit_workbench_state_file = Path(workbench_state_file) if workbench_state_file is not None else None
        self._manual_renames_cache: tuple[tuple[str, int, int] | None, set[str]] | None = None
        self.title_manager = title_manager or session_titles.SessionTitleManager(
            cache_file=title_cache_file,
            isolated_mode=self._isolated_mode,
        )

    def read_live_browser_token(self) -> str:
        tok_path = self.live_browser_config_dir / "local.token"
        if not tok_path.is_file():
            return ""
        try:
            return tok_path.read_text(encoding="utf-8").strip()
        except OSError:
            return ""

    # ------------------------------------------------------------------ TG Mirror Binding (Internal Only)
    def resolve_tg_mirror(self) -> dict[str, Any]:
        """Resolve server-side TG mirror binding (`AGY_STUDIO_MIRROR_CHAT_ID` env -> `team_config.json["mirror"]`).

        Hardened invariants:
        - Strictly NEVER falls back to `federation_mirror`.
        - Anti-symlink/FIFO read on `<BUS_DIR>/team_config.json` (fail-closed `bound=False` on symlink/FIFO).
        - INTERNAL ONLY: callers MUST NEVER expose raw `chat_id` or `thread_id` in HTTP/SSE payloads.
        """
        raw_env = os.environ.get("AGY_STUDIO_MIRROR_CHAT_ID", "").strip()
        if raw_env:
            if raw_env.lower() in ("0", "off", "false", "none", "disabled"):
                return {"bound": False, "chat_id": 0, "thread_id": None, "source": "env_disabled"}
            try:
                env_cid = int(raw_env)
            except ValueError:
                return {"bound": False, "chat_id": 0, "thread_id": None, "source": "invalid"}
            if env_cid >= 0:
                return {"bound": False, "chat_id": 0, "thread_id": None, "source": "invalid"}
            raw_tid = os.environ.get("AGY_STUDIO_MIRROR_THREAD_ID", "").strip()
            env_tid = bot_bus._norm_tid(raw_tid) if raw_tid else None
            return {"bound": True, "chat_id": env_cid, "thread_id": env_tid, "source": "env"}

        ok_dir, dir_fd, _dir_err = _open_dir_chain_no_symlink_ro(self.bus_dir, ())
        if not ok_dir:
            return {"bound": False, "chat_id": 0, "thread_id": None, "source": "symlink_rejected"}
        if dir_fd is None:
            return {"bound": False, "chat_id": 0, "thread_id": None, "source": "none"}
        try:
            ok_f, cfg_raw, _err_f = _read_json_file_in_dirfd_ro(dir_fd, "team_config.json")
        finally:
            os.close(dir_fd)
        if not ok_f:
            return {"bound": False, "chat_id": 0, "thread_id": None, "source": "symlink_rejected"}
        if not isinstance(cfg_raw, dict):
            return {"bound": False, "chat_id": 0, "thread_id": None, "source": "none"}

        tm = cfg_raw.get("mirror")
        if not isinstance(tm, dict) or tm.get("enabled") is False:
            return {"bound": False, "chat_id": 0, "thread_id": None, "source": "none"}
        raw_cid = tm.get("chat_id")
        if isinstance(raw_cid, (bool, float)) or raw_cid is None:
            cid = 0
        elif isinstance(raw_cid, int):
            cid = raw_cid
        elif isinstance(raw_cid, str):
            try:
                cid = int(raw_cid.strip())
            except ValueError:
                cid = 0
        else:
            cid = 0
        if cid >= 0:
            return {"bound": False, "chat_id": 0, "thread_id": None, "source": "none"}
        tid = bot_bus._norm_tid(tm.get("thread_id"))
        return {"bound": True, "chat_id": cid, "thread_id": tid, "source": "team_config"}

    def stat_tg_mirror_history_file(
        self,
        chat_id: int,
    ) -> tuple[bool, tuple[int, int, int] | None, str]:
        """Anti-symlink/FIFO stat of `<BUS_DIR>/group_history/<chat_id>.json` (zero creation)."""
        return self.stat_federation_tg_mirror_history_file(chat_id)

    def read_tg_mirror_history(
        self,
        chat_id: int,
        thread_id: int | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Read-only anti-symlink/FIFO view of `BUS_DIR/group_history/<chat_id>.json` filtered strictly by `thread_id`."""
        cid = int(chat_id or 0)
        if cid >= 0:
            return [], 0
        norm_tid = bot_bus._norm_tid(thread_id)
        ok_dir, dir_fd, _dir_err = _open_dir_chain_no_symlink_ro(self.bus_dir, ("group_history",))
        if not ok_dir or dir_fd is None:
            return [], 0
        try:
            ok_f, doc, _err_f = _read_json_file_in_dirfd_ro(dir_fd, f"{cid}.json")
        finally:
            os.close(dir_fd)
        if not ok_f or not isinstance(doc, dict):
            return [], 0
        raw_entries = doc.get("entries")
        if not isinstance(raw_entries, list):
            return [], 0
        filtered: list[dict[str, Any]] = []
        max_seq = 0
        for e in raw_entries:
            if not isinstance(e, dict):
                continue
            if bot_bus._norm_tid(e.get("thread_id")) != norm_tid:
                continue
            seq_val = int(e.get("seq") or 0)
            if seq_val > max_seq:
                max_seq = seq_val
            filtered.append(e)
        filtered.sort(key=lambda x: int(x.get("seq") or 0))
        return filtered, max_seq

    # ------------------------------------------------------------------ Federation TG Mirror (Hardened, Zero Fallback)
    def resolve_federation_tg_mirror(self) -> dict[str, Any] | None:
        """Resolve standalone Federation Chatroom TG mirror binding (strictly zero fallback to `team_mirror`).

        Priority:
        1. `AGY_STUDIO_FEDERATION_MIRROR_CHAT_ID` env (negative int; `0/off/false/none/disabled` -> None).
        2. Anti-symlink/FIFO read of `<BUS_DIR>/team_config.json["federation_mirror"]`.
           Raises `SecuritySymlinkError` if `team_config.json` is a symlink/FIFO.
        """
        raw_env = os.environ.get("AGY_STUDIO_FEDERATION_MIRROR_CHAT_ID", "").strip()
        if raw_env:
            if raw_env.lower() in ("0", "off", "false", "none", "disabled"):
                return None
            try:
                env_cid = int(raw_env)
            except ValueError:
                return None
            if env_cid >= 0:
                return None
            raw_tid = os.environ.get("AGY_STUDIO_FEDERATION_MIRROR_THREAD_ID", "").strip()
            env_tid = bot_bus._norm_tid(raw_tid) if raw_tid else None
            raw_title = os.environ.get("AGY_STUDIO_FEDERATION_MIRROR_TITLE", "").strip()
            clean_title = redact_sensitive_text(
                _SLUG_CTRL_CHARS_RE.sub(" ", raw_title).strip(), max_len=80
            ) or "联邦聊天室"
            return {
                "bound": True,
                "chat_id": env_cid,
                "thread_id": env_tid,
                "title": clean_title,
                "source": "env",
            }

        ok_dir, dir_fd, dir_err = _open_dir_chain_no_symlink_ro(self.bus_dir, ())
        if not ok_dir:
            raise SecuritySymlinkError(dir_err)
        if dir_fd is None:
            return None
        try:
            ok_f, cfg_raw, err_f = _read_json_file_in_dirfd_ro(dir_fd, "team_config.json")
        finally:
            os.close(dir_fd)
        if not ok_f:
            raise SecuritySymlinkError(err_f)
        if not isinstance(cfg_raw, dict):
            return None

        fm = cfg_raw.get("federation_mirror")
        if not isinstance(fm, dict):
            return None
        if fm.get("enabled") is False:
            return None
        raw_cid = fm.get("chat_id")
        if isinstance(raw_cid, bool) or raw_cid is None:
            return None
        try:
            cid = int(raw_cid)
        except (TypeError, ValueError):
            return None
        if cid >= 0:
            return None
        tid = bot_bus._norm_tid(fm.get("thread_id"))
        raw_title = str(fm.get("title") or "").strip()
        clean_title = redact_sensitive_text(
            _SLUG_CTRL_CHARS_RE.sub(" ", raw_title).strip(), max_len=80
        ) or "联邦聊天室"
        return {
            "bound": True,
            "chat_id": cid,
            "thread_id": tid,
            "title": clean_title,
            "source": "team_config",
        }

    def stat_federation_tg_mirror_history_file(
        self,
        chat_id: int,
    ) -> tuple[bool, tuple[int, int, int] | None, str]:
        """Anti-symlink/FIFO stat of `<BUS_DIR>/group_history/<chat_id>.json` (zero creation)."""
        cid = int(chat_id or 0)
        if cid >= 0:
            return True, None, ""
        ok_dir, dir_fd, dir_err = _open_dir_chain_no_symlink_ro(self.bus_dir, ("group_history",))
        if not ok_dir:
            return False, None, dir_err
        if dir_fd is None:
            return True, None, ""
        try:
            return _stat_regular_file_in_dirfd_ro(dir_fd, f"{cid}.json")
        finally:
            os.close(dir_fd)

    def read_federation_tg_mirror_history(
        self,
        limit: int = 120,
        after_seq: int | None = None,
        before_seq: int | None = None,
        *,
        mirror: dict[str, Any] | None = None,
    ) -> tuple[list[dict[str, Any]], int, bool]:
        """Hardened anti-symlink/FIFO reader for standalone Federation Chatroom TG mirror history.

        - Missing `group_history` directory or `<cid>.json` returns `([], 0, False)` with ZERO creation.
        - Symlink/FIFO along `team_config.json`, `group_history/`, or `<cid>.json` raises `SecuritySymlinkError`.
        - Output records strictly omit `chat_id`/`thread_id` and scrub any real negative group ID literals.
        """
        eff_mirror = mirror if mirror is not None else self.resolve_federation_tg_mirror()
        if not isinstance(eff_mirror, dict) or not eff_mirror.get("bound"):
            return [], 0, False
        cid = int(eff_mirror.get("chat_id") or 0)
        if cid >= 0:
            return [], 0, False
        norm_tid = bot_bus._norm_tid(eff_mirror.get("thread_id"))

        ok_dir, dir_fd, dir_err = _open_dir_chain_no_symlink_ro(self.bus_dir, ("group_history",))
        if not ok_dir:
            raise SecuritySymlinkError(dir_err)
        if dir_fd is None:
            return [], 0, False
        try:
            ok_f, doc, err_f = _read_json_file_in_dirfd_ro(dir_fd, f"{cid}.json")
        finally:
            os.close(dir_fd)
        if not ok_f:
            raise SecuritySymlinkError(err_f)
        if not isinstance(doc, dict):
            return [], 0, False
        raw_entries = doc.get("entries")
        if not isinstance(raw_entries, list):
            return [], 0, False

        matched: list[dict[str, Any]] = []
        max_seq = 0
        for e in raw_entries:
            if not isinstance(e, dict):
                continue
            if bot_bus._norm_tid(e.get("thread_id")) != norm_tid:
                continue
            seq_val = int(e.get("seq") or 0)
            if seq_val > max_seq:
                max_seq = seq_val
            matched.append(e)

        matched.sort(key=lambda x: int(x.get("seq") or 0))
        if after_seq is not None:
            a_seq = int(after_seq)
            matched = [e for e in matched if int(e.get("seq") or 0) > a_seq]
        if before_seq is not None:
            b_seq = int(before_seq)
            matched = [e for e in matched if int(e.get("seq") or 0) < b_seq]

        safe_limit = max(1, min(200, int(limit or 120)))
        has_more = len(matched) > safe_limit
        if after_seq is not None:
            sliced = matched[:safe_limit]
        else:
            sliced = matched[-safe_limit:]

        cid_str = str(cid)
        out_msgs: list[dict[str, Any]] = []
        for raw_entry in sliced:
            mapped = map_group_history_entry_to_room_message(
                raw_entry, room_id="federation_chatroom"
            )
            raw_src = str(raw_entry.get("source") or "").strip().lower()
            if raw_src == "federation":
                mapped["source"] = "federation"
            elif raw_src == "web":
                mapped["source"] = "web"
            else:
                mapped["source"] = "tg"
            # Scrub real negative group ID literals from content and sender
            content_s = str(mapped.get("content") or "")
            if cid_str in content_s:
                content_s = content_s.replace(cid_str, "[REDACTED]")
            content_s = _TG_SUPERGROUP_LITERAL_RE.sub("[REDACTED]", content_s)
            mapped["content"] = content_s

            sender_s = str(mapped.get("sender") or "")
            if cid_str in sender_s:
                sender_s = sender_s.replace(cid_str, "[REDACTED]")
            mapped["sender"] = _TG_SUPERGROUP_LITERAL_RE.sub("[REDACTED]", sender_s)

            for fk in _FED_MIRROR_FORBIDDEN_OUTPUT_KEYS:
                mapped.pop(fk, None)
            mapped.pop("room_id", None)
            out_msgs.append(mapped)

        return out_msgs, max_seq, has_more

    # ------------------------------------------------------------------ Bots (Read-Only)
    def get_bots(self) -> dict[str, Any]:
        roster_raw = _read_json_ro(self.bus_dir / "roster.json", {"bots": {}})
        cfg_raw = _read_json_ro(self.bus_dir / "team_config.json", {"bots": {}})
        r_bots = roster_raw.get("bots") if isinstance(roster_raw, dict) else {}
        c_bots = cfg_raw.get("bots") if isinstance(cfg_raw, dict) else {}
        if not isinstance(r_bots, dict):
            r_bots = {}
        if not isinstance(c_bots, dict):
            c_bots = {}

        now = time.time()
        handles = sorted(set(r_bots.keys()) | set(c_bots.keys()))
        items: list[dict[str, Any]] = []
        for h in handles:
            merged = bot_bus._merge_bot_view(h, r_bots.get(h), c_bots.get(h), now)
            role_val = str(merged.get("role") or "worker").lower()
            if role_val not in _ALLOWED_BOT_ROLES:
                role_val = "worker"
            raw_driver = str(merged.get("driver") or "agy").strip().lower()
            clean_driver = _sanitize_slug(raw_driver or "agy", max_len=32) or "agy"
            # Strict whitelist: never expose raw chat IDs, host PIDs, raw paths, or unsanitized text
            items.append({
                "handle": _sanitize_slug(merged.get("handle"), max_len=64),
                "display_name": redact_sensitive_text(merged.get("display_name"), max_len=64),
                "role": role_val,
                "driver": clean_driver,
                "online": bool(merged["online"]),
                "busy": bool(merged["busy"]),
                "current_job": _sanitize_slug(merged.get("current_job"), max_len=64) if merged.get("current_job") else None,
                "queue_depth": int(merged["queue_depth"] or 0),
                "specialty": redact_sensitive_text(merged.get("specialty"), max_len=100),
                "model_mode": _sanitize_slug(merged.get("model_mode"), max_len=32),
                "effective_model": _sanitize_slug(merged.get("effective_model") or merged.get("active_model") or "default", max_len=MAX_MODEL_SLUG_LEN),
                "active_model": _sanitize_slug(merged.get("active_model") or "", max_len=MAX_MODEL_SLUG_LEN),
                "default_effort": _sanitize_slug(merged.get("default_effort") or "", max_len=16),
                "default_project": _sanitize_slug(merged.get("default_project") or "", max_len=64),
                "last_seen": float(merged["last_seen"] or 0.0),
            })

        role_order = {"coordinator": 0, "peer": 1, "worker": 2}
        items.sort(key=lambda b: (0 if b["online"] else 1, role_order.get(b["role"], 9), b["handle"]))
        online_count = sum(1 for b in items if b["online"])
        busy_count = sum(1 for b in items if b["busy"])
        return {
            "ok": True,
            "readonly": True,
            "total": len(items),
            "online": online_count,
            "busy": busy_count,
            "bots": items,
        }

    def get_browser_bots(self) -> dict[str, Any]:
        """Return ALL configured bots from roster & team_config for browser AI binding (zero exclusions)."""
        roster_raw = _read_json_ro(self.bus_dir / "roster.json", {"bots": {}})
        cfg_raw = _read_json_ro(self.bus_dir / "team_config.json", {"bots": {}})
        r_bots = roster_raw.get("bots") if isinstance(roster_raw, dict) else {}
        c_bots = cfg_raw.get("bots") if isinstance(cfg_raw, dict) else {}
        if not isinstance(r_bots, dict):
            r_bots = {}
        if not isinstance(c_bots, dict):
            c_bots = {}

        now = time.time()
        handles = sorted(set(r_bots.keys()) | set(c_bots.keys()))
        items: list[dict[str, Any]] = []
        for h in handles:
            raw_r = r_bots.get(h) if isinstance(r_bots.get(h), dict) else {}
            raw_c = c_bots.get(h) if isinstance(c_bots.get(h), dict) else {}
            merged = bot_bus._merge_bot_view(h, raw_r, raw_c, now)
            role_val = str(merged.get("role") or "worker").lower()
            if role_val not in _ALLOWED_BOT_ROLES:
                role_val = "worker"
            raw_bid = raw_r.get("bot_id") if raw_r.get("bot_id") is not None else raw_c.get("bot_id")
            bot_id_val: int | None = None
            if not isinstance(raw_bid, bool) and raw_bid is not None:
                try:
                    bid_int = int(raw_bid)
                    if bid_int > 0:
                        bot_id_val = bid_int
                except (TypeError, ValueError):
                    bot_id_val = None
            clean_handle = _sanitize_slug(merged.get("handle") or h, max_len=64)
            if not clean_handle:
                continue
            items.append({
                "handle": clean_handle,
                "display_name": redact_sensitive_text(merged.get("display_name") or clean_handle, max_len=64),
                "role": role_val,
                "bot_id": bot_id_val,
                "online": bool(merged["online"]),
                "busy": bool(merged["busy"]),
                "specialty": redact_sensitive_text(merged.get("specialty") or "", max_len=100),
            })

        role_order = {"coordinator": 0, "peer": 1, "worker": 2}
        items.sort(key=lambda b: (0 if b["online"] else 1, role_order.get(b["role"], 9), b["handle"]))
        return {
            "ok": True,
            "total": len(items),
            "bots": items,
        }

    # ------------------------------------------------------------------ Jobs (Read-Only)
    def get_jobs(
        self,
        *,
        limit: int = 30,
        status: str | None = None,
        bot: str | None = None,
    ) -> dict[str, Any]:
        jobs_dir = self.bus_dir / "jobs"
        norm_bot = bot_bus.normalize_handle(bot or "") if bot else ""
        clean_status = (status or "").strip().lower()
        safe_limit = max(1, min(100, int(limit or 30)))

        raw_jobs: list[dict[str, Any]] = []
        if jobs_dir.is_dir():
            try:
                for entry in jobs_dir.iterdir():
                    if not entry.is_file() or not entry.name.endswith(".json") or entry.name.endswith(".tmp"):
                        continue
                    data = _read_json_ro(entry, None)
                    if not isinstance(data, dict):
                        continue
                    if clean_status and str(data.get("status") or "").lower() != clean_status:
                        continue
                    if norm_bot and norm_bot not in (data.get("target_bot"), data.get("from_bot")):
                        continue
                    raw_jobs.append(data)
            except OSError:
                pass

        raw_jobs.sort(key=lambda j: float(j.get("created_at") or 0.0), reverse=True)
        counts: dict[str, int] = {"queued": 0, "running": 0, "done": 0, "error": 0, "cancelled": 0}
        for j in raw_jobs:
            st = str(j.get("status") or "unknown").lower()
            if st in counts:
                counts[st] += 1

        items: list[dict[str, Any]] = []
        for j in raw_jobs[:safe_limit]:
            created = float(j.get("created_at") or 0.0)
            started = float(j.get("started_at") or 0.0)
            finished = float(j.get("finished_at") or 0.0)
            dur = None
            if started > 0 and finished >= started:
                dur = round(finished - started, 1)
            elif started > 0 and str(j.get("status")) == "running":
                dur = round(max(0.0, time.time() - started), 1)
            st_enum = str(j.get("status") or "unknown").lower()
            if st_enum not in _ALLOWED_JOB_STATUSES:
                st_enum = "unknown"
            # Strict whitelist telemetry: NEVER return raw prompt, result_summary, stack traces, or raw URLs
            items.append({
                "job_id": _sanitize_slug(j.get("job_id"), max_len=64),
                "group_id": _sanitize_slug(j.get("group_id"), max_len=64),
                "label": redact_sensitive_text(j.get("label"), max_len=80),
                "from_bot": _sanitize_slug(j.get("from_bot"), max_len=64),
                "target_bot": _sanitize_slug(j.get("target_bot"), max_len=64),
                "status": st_enum,
                "project": _sanitize_slug(j.get("project"), max_len=64),
                "model": _sanitize_slug(j.get("model"), max_len=MAX_MODEL_SLUG_LEN),
                "effort": _sanitize_slug(j.get("effort"), max_len=32),
                "created_at": created,
                "started_at": started or None,
                "finished_at": finished or None,
                "duration_sec": dur,
                "has_summary": bool(j.get("result_summary") or j.get("summary")),
                "has_error": bool(j.get("error")),
                "error_code": _classify_error_code(j.get("error")),
            })

        return {
            "ok": True,
            "readonly": True,
            "total": len(raw_jobs),
            "counts": counts,
            "jobs": items,
        }

    def read_chat_sync_states(self, *, max_running_age_sec: float = 600.0) -> dict[str, dict[str, Any]]:
        """Read-only sanitized per-bot `chat_sync/*.json` runtime status (never exposes cid or chat IDs)."""
        sync_dir = self.bus_dir / "chat_sync"
        out: dict[str, dict[str, Any]] = {}
        if not sync_dir.is_dir():
            return out
        now = time.time()
        try:
            for ent in os.scandir(sync_dir):
                name = ent.name
                if name.startswith(".") or not name.endswith(".json") or name.endswith(".tmp"):
                    continue
                try:
                    st = ent.stat()
                    if not ent.is_file() or st.st_size > 16384:
                        continue
                    doc = _read_json_ro(Path(ent.path), None)
                except OSError:
                    continue
                if not isinstance(doc, dict):
                    continue
                handle = _sanitize_slug(doc.get("bot") or Path(name).stem, max_len=64).lower()
                if not handle:
                    continue
                status_raw = str(doc.get("status") or "").strip().lower()
                if status_raw not in ("running", "done", "aborted", "error"):
                    continue
                src_raw = str(doc.get("source") or "tg").strip().lower()
                source = "web" if src_raw == "web" else "tg"
                try:
                    updated_at = float(doc.get("updated_at") or 0.0)
                except (TypeError, ValueError):
                    updated_at = 0.0
                if updated_at <= 0.0:
                    updated_at = float(st.st_mtime)
                is_running = status_raw == "running" and (now - updated_at) <= max_running_age_sec
                out[handle] = {
                    "bot": handle,
                    "status": "running" if is_running else status_raw,
                    "running": is_running,
                    "source": source,
                    "updated_at": round(updated_at, 3),
                }
        except OSError:
            pass
        return out

    def get_jobs_activity(self, *, limit: int = 12) -> list[dict[str, Any]]:
        """Read-only sanitized recent jobs with live progress label for room activity pipeline."""
        jobs_dir = self.bus_dir / "jobs"
        safe_limit = max(1, min(32, int(limit or 12)))
        raw_jobs: list[dict[str, Any]] = []
        if jobs_dir.is_dir():
            try:
                for entry in jobs_dir.iterdir():
                    if not entry.is_file() or not entry.name.endswith(".json") or entry.name.endswith(".tmp"):
                        continue
                    data = _read_json_ro(entry, None)
                    if isinstance(data, dict):
                        raw_jobs.append(data)
            except OSError:
                pass

        # Prioritize active (running/queued) jobs first, then newest by created_at
        status_rank = {"running": 0, "queued": 1}
        raw_jobs.sort(
            key=lambda j: (
                status_rank.get(str(j.get("status") or "").lower(), 2),
                -float(j.get("created_at") or 0.0),
            )
        )
        now = time.time()
        items: list[dict[str, Any]] = []
        for j in raw_jobs[:safe_limit]:
            created = float(j.get("created_at") or 0.0)
            started = float(j.get("started_at") or 0.0)
            finished = float(j.get("finished_at") or 0.0)
            raw_st = str(j.get("status") or "unknown").strip().lower()
            if raw_st == "error":
                st_norm = "failed"
            elif raw_st in ("queued", "running", "done", "failed", "cancelled"):
                st_norm = raw_st
            else:
                st_norm = "failed" if j.get("error") else "done"
            dur: float | None = None
            if started > 0 and finished >= started:
                dur = round(finished - started, 1)
            elif started > 0 and st_norm == "running":
                dur = round(max(0.0, now - started), 1)
            progress_lbl = (
                format_job_progress_label(j.get("progress"), fallback="正在处理派单")
                if st_norm == "running"
                else ("排队等待执行" if st_norm == "queued" else "")
            )
            items.append({
                "job_id": _sanitize_slug(j.get("job_id"), max_len=64),
                "group_id": _sanitize_slug(j.get("group_id"), max_len=64),
                "bot": _sanitize_slug(j.get("target_bot"), max_len=64),
                "from_bot": _sanitize_slug(j.get("from_bot"), max_len=64),
                "label": redact_sensitive_text(j.get("label"), max_len=80),
                "status": st_norm,
                "progress": progress_lbl,
                "created_at": round(created, 3) if created > 0 else 0.0,
                "started_at": round(started, 3) if started > 0 else None,
                "finished_at": round(finished, 3) if finished > 0 else None,
                "duration_s": dur,
            })
        return items

    @staticmethod
    def _project_sort_key(item: dict[str, str]) -> tuple[int, str, str]:
        pid = str(item.get("id") or "")
        name = str(item.get("name") or pid).strip().lower()
        if pid == "bbw":
            rank = 0
        elif name == "agy-cli-bot":
            rank = 1
        elif name == "fed-chat-workspace":
            rank = 2
        elif pid == "default-cli-project":
            rank = 99
        else:
            rank = 10
        return (rank, name, pid)

    def get_allowed_projects(self, *, include_merged: bool = False) -> list[dict[str, str]]:
        """Read server-side project whitelist from `projects_dir` (internal: includes `workdir`)."""
        items: list[dict[str, str]] = []
        seen_ids: set[str] = set()
        if not self.projects_dir.is_dir():
            return items
        try:
            entries = sorted(self.projects_dir.iterdir(), key=lambda p: p.name)
        except OSError:
            return items
        for entry in entries:
            if not entry.is_file() or not entry.name.endswith(".json"):
                continue
            data = _read_json_ro(entry, None)
            if not isinstance(data, dict):
                continue
            pid = str(data.get("id") or entry.stem).strip()
            if not pid or pid in seen_ids:
                continue
            seen_ids.add(pid)
            name = str(data.get("name") or pid).strip()
            wdir = ""
            pres = data.get("projectResources")
            res_list = pres.get("resources") if isinstance(pres, dict) else None
            if isinstance(res_list, list):
                for r in res_list:
                    if not isinstance(r, dict):
                        continue
                    furi = str(
                        r.get("folderUri")
                        or (r.get("gitFolder") or {}).get("folderUri")
                        or ""
                    )
                    if furi.startswith("file://") and not wdir:
                        cand = os.path.realpath(furi[len("file://") :])
                        if os.path.isdir(cand):
                            wdir = cand
            if not wdir and isinstance(data.get("workdir"), str) and data["workdir"].strip():
                cand = os.path.realpath(data["workdir"].strip())
                if os.path.isdir(cand):
                    wdir = cand
            items.append({
                "id": _sanitize_slug(pid, max_len=64),
                "name": redact_secrets_only(name, max_len=80),
                "workdir": wdir,
            })
        if not include_merged and session_titles.is_unify_bbw_project_enabled():
            has_bbw = any(p["id"] == "bbw" for p in items)
            if has_bbw:
                items = [p for p in items if p["id"] != "bbw-pipeline"]
        if session_titles.is_stable_project_sort_enabled():
            items.sort(key=self._project_sort_key)
        return items

    def resolve_allowed_project(
        self,
        raw_project: str,
        *,
        include_merged: bool = False,
    ) -> dict[str, str] | None:
        """Resolve `raw_project` strictly against the server-side project whitelist."""
        q = str(raw_project or "").strip()
        if not q:
            return None
        q_low = q.lower()
        for proj in self.get_allowed_projects(include_merged=include_merged):
            if proj["id"] == q or proj["id"].lower() == q_low or proj["name"].lower() == q_low:
                return proj
        return None

    def get_job_detail(self, job_id: str) -> tuple[int, dict[str, Any]]:
        """Read a single job file with strict ID validation, secret/path redaction, and <=32 KiB per-field cap."""
        if not studio_ipc.is_valid_entity_id(job_id):
            return 400, {"ok": False, "source": "studio_api", "error": "非法的 job_id 格式"}
        jobs_root = (self.bus_dir / "jobs").resolve()
        candidate = (jobs_root / f"{job_id}.json").resolve()
        try:
            candidate.relative_to(jobs_root)
        except ValueError:
            return 400, {"ok": False, "source": "studio_api", "error": "非法的 job_id 路径"}
        if not candidate.is_file():
            return 404, {"ok": False, "source": "studio_api", "error": "派工单不存在"}
        j = _read_json_ro(candidate, None)
        if not isinstance(j, dict):
            return 404, {"ok": False, "source": "studio_api", "error": "派工单记录损坏"}

        created = float(j.get("created_at") or 0.0)
        started = float(j.get("started_at") or 0.0)
        finished = float(j.get("finished_at") or 0.0)
        dur = None
        if started > 0 and finished >= started:
            dur = round(finished - started, 1)
        elif started > 0 and str(j.get("status")) == "running":
            dur = round(max(0.0, time.time() - started), 1)
        st_enum = str(j.get("status") or "unknown").lower()
        if st_enum not in _ALLOWED_JOB_STATUSES:
            st_enum = "unknown"

        label_text, trunc_label = redact_job_detail_text(j.get("label") or "", max_bytes=MAX_MESSAGE_BYTES)
        prompt_text, trunc_prompt = redact_job_detail_text(j.get("prompt") or "", max_bytes=MAX_MESSAGE_BYTES)
        raw_res = j.get("result_text") or j.get("result_summary") or j.get("summary") or ""
        result_text, trunc_result = redact_job_detail_text(raw_res, max_bytes=MAX_MESSAGE_BYTES)
        error_text, trunc_error = redact_job_detail_text(j.get("error") or "", max_bytes=MAX_MESSAGE_BYTES)
        progress_text, _ = redact_job_detail_text(j.get("progress") or "", max_bytes=4096)

        trunc_fields: list[str] = []
        if trunc_label:
            trunc_fields.append("label")
        if trunc_prompt:
            trunc_fields.append("prompt")
        if trunc_result:
            trunc_fields.append("result")
        if trunc_error:
            trunc_fields.append("error")

        return 200, {
            "ok": True,
            "job": {
                "job_id": _sanitize_slug(j.get("job_id") or job_id, max_len=64),
                "group_id": _sanitize_slug(j.get("group_id"), max_len=64),
                "label": label_text,
                "from_bot": _sanitize_slug(j.get("from_bot"), max_len=64),
                "target_bot": _sanitize_slug(j.get("target_bot"), max_len=64),
                "status": st_enum,
                "project": _sanitize_slug(j.get("project"), max_len=64),
                "model": _sanitize_slug(j.get("model"), max_len=MAX_MODEL_SLUG_LEN),
                "effort": _sanitize_slug(j.get("effort"), max_len=32),
                "created_at": created,
                "started_at": started or None,
                "finished_at": finished or None,
                "duration_sec": dur,
                "cancel_requested": bool(j.get("cancel_requested")),
                "progress": progress_text,
                "prompt": prompt_text,
                "result": result_text,
                "error": error_text,
                "error_code": _classify_error_code(j.get("error")),
                "truncated": bool(trunc_fields),
                "truncated_fields": trunc_fields,
            },
        }

    # ------------------------------------------------------------------ Schedules (Read-Only)
    def _get_registered_bots_index(
        self,
    ) -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
        """Build strictly sanitized local bot registry index from `roster.json` and `team_config.json`."""
        roster_raw = _read_json_ro(self.bus_dir / "roster.json", {"bots": {}})
        cfg_raw = _read_json_ro(self.bus_dir / "team_config.json", {"bots": {}})
        r_bots = roster_raw.get("bots") if isinstance(roster_raw, dict) else {}
        c_bots = cfg_raw.get("bots") if isinstance(cfg_raw, dict) else {}
        if not isinstance(r_bots, dict):
            r_bots = {}
        if not isinstance(c_bots, dict):
            c_bots = {}

        now = time.time()
        handles = sorted(set(r_bots.keys()) | set(c_bots.keys()))
        available: list[dict[str, Any]] = []
        by_handle: dict[str, dict[str, Any]] = {}
        by_instance_id: dict[str, dict[str, Any]] = {}
        role_order = {"coordinator": 0, "peer": 1, "worker": 2}
        sortable: list[tuple[int, int, str, dict[str, Any]]] = []

        for h in handles:
            raw_r = r_bots.get(h) if isinstance(r_bots.get(h), dict) else {}
            raw_c = c_bots.get(h) if isinstance(c_bots.get(h), dict) else {}
            merged = bot_bus._merge_bot_view(h, raw_r, raw_c, now)
            clean_handle = _sanitize_slug(merged.get("handle") or h, max_len=64).lstrip("@").lower()
            if not clean_handle:
                continue
            role_val = str(merged.get("role") or "worker").lower()
            if role_val not in _ALLOWED_BOT_ROLES:
                role_val = "worker"
            raw_inst = str(merged.get("instance_id") or raw_r.get("instance_id") or raw_c.get("instance_id") or "").strip()
            clean_inst = _sanitize_slug(raw_inst, max_len=64) if raw_inst else ""
            raw_driver = str(merged.get("driver") or raw_c.get("driver") or raw_r.get("driver") or "agy").strip().lower()
            clean_driver = _sanitize_slug(raw_driver or "agy", max_len=32) or "agy"
            clean_display = redact_sensitive_text(
                merged.get("display_name") or f"@{clean_handle}",
                max_len=64,
            ) or f"@{clean_handle}"
            item: dict[str, Any] = {
                "handle": clean_handle,
                "display_name": clean_display,
                "driver": clean_driver,
                "instance_id": clean_inst,
                "online": bool(merged["online"]),
            }
            by_handle[clean_handle] = item
            if clean_inst:
                by_instance_id[clean_inst.lower()] = item
            sortable.append((0 if item["online"] else 1, role_order.get(role_val, 9), clean_handle, item))

        sortable.sort(key=lambda x: (x[0], x[1], x[2]))
        available = [x[3] for x in sortable]
        return available, by_handle, by_instance_id

    def resolve_registered_schedule_bot(self, raw_bot: Any) -> dict[str, Any] | None:
        """Validate & resolve a schedule `bot` reference (`@handle`, `handle`, or `instance_id`) against local roster/team_config."""
        if not isinstance(raw_bot, str):
            return None
        stripped = raw_bot.strip()
        if not stripped or not _SCHEDULE_BOT_REF_RE.match(stripped):
            return None
        key = stripped.lstrip("@").lower()
        if not key:
            return None
        _avail, by_handle, by_inst = self._get_registered_bots_index()
        if key in by_handle:
            return by_handle[key]
        if key in by_inst:
            return by_inst[key]
        return None

    @staticmethod
    def _systemd_ts_to_epoch(val: Any) -> float | None:
        if isinstance(val, bool) or val is None:
            return None
        try:
            num = float(val)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(num) or num <= 0:
            return None
        # systemd `--output=json` emits microseconds since epoch
        if num > 1e12:
            num = num / 1_000_000.0
        if num < 946684800.0 or num > 4102444800.0:
            return None
        return round(num, 3)

    def get_system_timers(self, *, tz: Any | None = None) -> list[dict[str, Any]]:
        """Read-only whitelisted host `agy-*.timer` listing via `scheduler.list_agy_system_timers` (zero ExecStart/Env/paths/secrets)."""
        if tz is None:
            tz, _ = scheduler.get_scheduler_tz(self.cost_tz_name)

        try:
            raw_rows = scheduler.list_agy_system_timers(timeout_s=_SYSTEM_TIMERS_TIMEOUT_S)
        except Exception:
            return []

        timers: list[dict[str, Any]] = []
        seen: set[str] = set()
        for row in raw_rows or []:
            if not isinstance(row, dict):
                continue
            unit_name = str(row.get("unit") or "").strip()
            if not _AGY_SYSTEM_TIMER_RE.match(unit_name) or unit_name in seen:
                continue
            seen.add(unit_name)

            next_epoch = self._systemd_ts_to_epoch(row.get("next_run_at"))
            last_epoch = self._systemd_ts_to_epoch(row.get("last_run_at"))

            nxt_iso: str | None = None
            nxt_local: str | None = None
            if next_epoch is not None:
                dt_n = datetime.datetime.fromtimestamp(next_epoch, tz=datetime.timezone.utc)
                nxt_iso = dt_n.strftime("%Y-%m-%dT%H:%M:%SZ")
                nxt_local = dt_n.astimezone(tz).strftime("%Y-%m-%d %H:%M")

            last_iso: str | None = None
            last_local: str | None = None
            if last_epoch is not None:
                dt_l = datetime.datetime.fromtimestamp(last_epoch, tz=datetime.timezone.utc)
                last_iso = dt_l.strftime("%Y-%m-%dT%H:%M:%SZ")
                last_local = dt_l.astimezone(tz).strftime("%m-%d %H:%M")

            safe_act = str(row.get("activates") or "").strip()
            if _AGY_SYSTEM_SERVICE_RE.match(safe_act):
                summary = f"触发 {safe_act}"
            else:
                summary = f"宿主机只读 Timer ({unit_name})"
            summary = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", redact_sensitive_text(summary, max_len=120))

            timers.append(
                {
                    "unit": unit_name,
                    "state": "active" if next_epoch is not None else "inactive",
                    "next_run_at": next_epoch,
                    "next_run_iso": nxt_iso,
                    "next_run_local": nxt_local,
                    "last_run_at": last_epoch,
                    "last_run_iso": last_iso,
                    "last_run_local": last_local,
                    "summary": summary,
                }
            )
        timers.sort(key=lambda x: (x["next_run_at"] is None, x["next_run_at"] or 0.0, x["unit"]))
        return timers

    def format_schedule_item(
        self,
        t: dict[str, Any],
        *,
        now_utc: datetime.datetime | None = None,
        tz: Any | None = None,
        bot_index: tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]] | None = None,
    ) -> dict[str, Any]:
        """Strictly sanitize a single schedule record; NEVER exposes CLI script/precheck command text."""
        now_utc = now_utc or datetime.datetime.now(datetime.timezone.utc)
        if tz is None:
            tz, _ = scheduler.get_scheduler_tz(self.cost_tz_name)
        if bot_index is None:
            _avail, by_handle, by_inst = self._get_registered_bots_index()
        else:
            by_handle, by_inst = bot_index
        st = t.get("state") if isinstance(t.get("state"), dict) else {}
        ex = t.get("execution") if isinstance(t.get("execution"), dict) else {}
        deliv = t.get("delivery") if isinstance(t.get("delivery"), dict) else {}
        payload = t.get("payload") if isinstance(t.get("payload"), dict) else {}
        nxt_dt, nxt_iso = _normalize_iso_utc(st.get("next_run_at"))
        last_dt, last_iso = _normalize_iso_utc(st.get("last_run_at"))
        ro_cli = is_read_only_cli_schedule(t)
        ttype = _sanitize_slug(t.get("task_type"), max_len=48)

        # Only expose redacted prompt for WebUI-managed safe types (`prompt`/`reminder`) when NOT read_only_cli
        safe_prompt = ""
        if not ro_cli and ttype in ("prompt", "reminder"):
            safe_prompt, _ = redact_job_detail_text(
                payload.get("prompt") or payload.get("message") or "",
                max_bytes=16 * 1024,
            )

        raw_bot_ref = str(t.get("bot") or t.get("bot_instance_id") or "").strip()
        bot_slug = _sanitize_slug(raw_bot_ref, max_len=64)
        bot_key = raw_bot_ref.lstrip("@").lower()
        matched_bot = by_handle.get(bot_key) or by_inst.get(bot_key)
        if matched_bot:
            bot_handle = matched_bot["handle"]
            bot_display_name = matched_bot["display_name"]
            bot_driver = matched_bot["driver"]
        else:
            bot_handle = ""
            bot_display_name = ""
            bot_driver = ""

        return {
            "id": _sanitize_slug(t.get("id"), max_len=64),
            "name": redact_sensitive_text(t.get("name"), max_len=80),
            "enabled": bool(t.get("enabled", True)),
            "read_only_cli": ro_cli,
            "schedule_type": _sanitize_slug(t.get("schedule_type"), max_len=32),
            "schedule_expr": redact_sensitive_text(t.get("schedule_expr"), max_len=64),
            "task_type": ttype,
            "model": _sanitize_controlled_label(ex.get("model"), fallback="unknown") if ex.get("model") else "",
            "project": _sanitize_slug(ex.get("project"), max_len=64),
            "bot": bot_slug,
            "bot_handle": bot_handle,
            "bot_display_name": bot_display_name,
            "bot_driver": bot_driver,
            "silent_if_empty": bool(deliv.get("silent_if_empty", True)),
            "prompt": safe_prompt,
            "next_run_at": nxt_iso,
            "next_run_local": nxt_dt.astimezone(tz).strftime("%Y-%m-%d %H:%M") if nxt_dt else None,
            "countdown": scheduler.format_countdown(nxt_dt, now_utc),
            "last_run_at": last_iso,
            "last_run_local": last_dt.astimezone(tz).strftime("%m-%d %H:%M") if last_dt else None,
            "last_status": _sanitize_slug(st.get("last_status") or "pending", max_len=32),
            "run_count": int(st.get("run_count") or 0),
            "has_last_error": bool(st.get("last_error")),
            "last_error_code": _classify_error_code(st.get("last_error")),
        }

    def get_schedules(self) -> dict[str, Any]:
        raw = _read_json_ro(self.schedules_file, {"version": 1, "tasks": {}})
        tasks_map = raw.get("tasks") if isinstance(raw, dict) else {}
        if not isinstance(tasks_map, dict):
            tasks_map = {}

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        tz, tz_lbl = scheduler.get_scheduler_tz(self.cost_tz_name)
        available_bots, by_handle, by_inst = self._get_registered_bots_index()
        bot_idx = (by_handle, by_inst)
        items: list[dict[str, Any]] = []
        for t in tasks_map.values():
            if not isinstance(t, dict):
                continue
            items.append(self.format_schedule_item(t, now_utc=now_utc, tz=tz, bot_index=bot_idx))

        items.sort(key=lambda x: (not x["enabled"], x["next_run_at"] or "9999"))
        active = sum(1 for x in items if x["enabled"])
        return {
            "ok": True,
            "readonly": True,
            "tz_label": tz_lbl,
            "total": len(items),
            "active": active,
            "paused": len(items) - active,
            "schedules": items,
            "available_bots": available_bots,
            "system_timers": self.get_system_timers(tz=tz),
        }

    # ------------------------------------------------------------------ Costs & Quota (Read-Only)
    def _read_accounts_quota_ro(self) -> tuple[dict[str, Any], dict[str, str]]:
        """Read strictly desensitized multi-plan quota summary and alias map without creating files."""
        empty_summary: dict[str, Any] = {
            "active_account_id": None,
            "total_unique_accounts": 0,
            "total_slots": 0,
            "duplicate_slot_count": 0,
            "for_group": False,
            "tiers": [],
        }
        alias_map: dict[str, str] = {}
        mgr = self.account_manager
        try:
            if mgr is not None and getattr(mgr, "registry_path", None) is not None and mgr.registry_path.is_file():
                summary = mgr.summarize_plan_quotas(for_group=False)
                for acct in mgr.list_accounts(for_group=False):
                    aid = str(acct.get("account_id") or "")
                    if aid:
                        alias_map[aid] = str(acct.get("alias") or aid)
                return summary, alias_map

            reg_path = self.google_accounts_dir / "registry.json"
            if reg_path.is_file() and not reg_path.is_symlink():
                ro_mgr = google_accounts.GoogleAccountManager(
                    root_dir=self.google_accounts_dir,
                    auto_adopt_host=False,
                )
                summary = ro_mgr.summarize_plan_quotas(for_group=False)
                for acct in ro_mgr.list_accounts(for_group=False):
                    aid = str(acct.get("account_id") or "")
                    if aid:
                        alias_map[aid] = str(acct.get("alias") or aid)
                return summary, alias_map
        except Exception:
            pass
        return empty_summary, alias_map

    def _account_cache_manager_ro(self):
        if self.account_manager is not None:
            return self.account_manager
        reg_path = self.google_accounts_dir / "registry.json"
        if not reg_path.is_file() or reg_path.is_symlink():
            return None
        return google_accounts.GoogleAccountManager(root_dir=self.google_accounts_dir, auto_adopt_host=False)

    def active_cache_owner_ro(self) -> dict[str, str] | None:
        """Read account/lifecycle only; never read credentials or adopt the host."""
        try:
            mgr = self._account_cache_manager_ro()
            return mgr.active_cache_owner() if mgr is not None else None
        except Exception:
            return None

    def _read_active_quota_cache_ro(self) -> dict[str, Any] | None:
        """Validate both ownership directions without adopting host credentials."""
        owner = self.active_cache_owner_ro()
        snap = cost_usage.load_cached_plan_quota(str(self.quota_cache_file), owner=owner)
        try:
            mgr = self._account_cache_manager_ro()
            verified = snap is not None and mgr is not None and mgr.cache_snapshot_matches(snap)
        except Exception:
            verified = False
        return snap if verified and owner is not None and owner == self.active_cache_owner_ro() else None

    def get_costs(
        self,
        *,
        scope: str = "all",
        account_id: str | None = None,
        plan_tier: str | None = None,
    ) -> dict[str, Any]:
        if scope not in ("all", "agent", "sched"):
            scope = "all"

        clean_aid: str | None = None
        if isinstance(account_id, str):
            raw_aid = account_id.strip()
            if raw_aid and raw_aid.lower() != "all":
                clean_aid = _sanitize_slug(raw_aid, max_len=64) or None

        clean_tier: str | None = None
        if isinstance(plan_tier, str):
            raw_tier = plan_tier.strip().lower()
            if raw_tier and raw_tier != "all":
                clean_tier = _sanitize_controlled_label(raw_tier, fallback="unknown").lower()

        tz, tz_lbl = cost_usage.get_cost_tz(self.cost_tz_name)
        now_local = datetime.datetime.now(tz)
        now_utc = now_local.astimezone(datetime.timezone.utc)
        today_start = now_local.replace(hour=0, minute=0, second=0, microsecond=0)
        week_start_utc, _week_end_utc, week_start_loc, week_end_loc, week_rem_str = (
            cost_usage.get_weekly_quota_bounds(
                now_utc,
                tz,
                str(self.cost_config_file),
                account_id=clean_aid,
            )
        )
        d7_start = today_start - datetime.timedelta(days=6)
        d14_start = today_start - datetime.timedelta(days=13)
        d30_start = today_start - datetime.timedelta(days=29)
        month_prefix = now_local.strftime("%Y-%m")
        today_ymd = now_local.strftime("%Y-%m-%d")

        ledger = _read_json_ro(self.cost_ledger_file, {"conversations": {}})
        convs = ledger.get("conversations") if isinstance(ledger, dict) else {}
        if not isinstance(convs, dict):
            convs = {}

        agg_today = cost_usage.new_cost_agg()
        agg_week = cost_usage.new_cost_agg()
        agg_d7 = cost_usage.new_cost_agg()
        agg_d30 = cost_usage.new_cost_agg()
        agg_month = cost_usage.new_cost_agg()
        by_day: dict[str, dict[str, Any]] = {}
        by_model_week: dict[str, dict[str, Any]] = {}
        by_model_month: dict[str, dict[str, Any]] = {}
        by_account_month_raw: dict[str, dict[str, Any]] = {}
        by_account_tier: dict[str, str] = {}
        by_plan_month_raw: dict[str, dict[str, Any]] = {}
        by_plan_accounts: dict[str, set[str]] = {}

        for entry in convs.values():
            if not isinstance(entry, dict):
                continue
            is_obs = bool(entry.get("is_observer", False))
            is_sched = bool(entry.get("is_scheduled", False))
            if scope == "agent" and (is_obs or is_sched):
                continue
            if scope == "sched" and not is_sched:
                continue
            entry_acct = _sanitize_slug(entry.get("account_id") or "", max_len=64) or "unassigned"
            entry_tier = _sanitize_controlled_label(
                str(entry.get("plan_tier") or "unknown").strip().lower(),
                fallback="unknown",
            ).lower()
            if clean_aid is not None and entry_acct != clean_aid:
                continue
            if clean_tier is not None and entry_tier != clean_tier:
                continue

            hours = entry.get("hours")
            if not isinstance(hours, dict):
                continue
            for hour_utc, fam_map in hours.items():
                try:
                    dt_h = datetime.datetime.strptime(hour_utc, "%Y-%m-%dT%H").replace(
                        tzinfo=datetime.timezone.utc
                    )
                except Exception:
                    continue
                if not isinstance(fam_map, dict):
                    continue
                dt_loc = dt_h.astimezone(tz)
                ymd = dt_loc.strftime("%Y-%m-%d")
                for fam, vals in fam_map.items():
                    if not isinstance(vals, (list, tuple)) or len(vals) < 6:
                        continue
                    inp, ca, out, calls = int(vals[0]), int(vals[1]), int(vals[2]), int(vals[3])
                    cost_u, nocache_u = float(vals[4]), float(vals[5])
                    if ymd == today_ymd:
                        cost_usage.add_cost_agg(agg_today, inp, ca, out, calls, cost_u, nocache_u)
                    if dt_h >= week_start_utc:
                        cost_usage.add_cost_agg(agg_week, inp, ca, out, calls, cost_u, nocache_u)
                        cost_usage.add_cost_agg(
                            by_model_week.setdefault(fam, cost_usage.new_cost_agg()),
                            inp, ca, out, calls, cost_u, nocache_u,
                        )
                    if dt_loc >= d7_start:
                        cost_usage.add_cost_agg(agg_d7, inp, ca, out, calls, cost_u, nocache_u)
                    if dt_loc >= d14_start:
                        cost_usage.add_cost_agg(
                            by_day.setdefault(ymd, cost_usage.new_cost_agg()),
                            inp, ca, out, calls, cost_u, nocache_u,
                        )
                    if dt_loc >= d30_start:
                        cost_usage.add_cost_agg(agg_d30, inp, ca, out, calls, cost_u, nocache_u)
                    if ymd.startswith(month_prefix):
                        cost_usage.add_cost_agg(agg_month, inp, ca, out, calls, cost_u, nocache_u)
                        cost_usage.add_cost_agg(
                            by_model_month.setdefault(fam, cost_usage.new_cost_agg()),
                            inp, ca, out, calls, cost_u, nocache_u,
                        )
                        cost_usage.add_cost_agg(
                            by_account_month_raw.setdefault(entry_acct, cost_usage.new_cost_agg()),
                            inp, ca, out, calls, cost_u, nocache_u,
                        )
                        if by_account_tier.get(entry_acct, "unknown") == "unknown" and entry_tier != "unknown":
                            by_account_tier[entry_acct] = entry_tier
                        else:
                            by_account_tier.setdefault(entry_acct, entry_tier)
                        cost_usage.add_cost_agg(
                            by_plan_month_raw.setdefault(entry_tier, cost_usage.new_cost_agg()),
                            inp, ca, out, calls, cost_u, nocache_u,
                        )
                        by_plan_accounts.setdefault(entry_tier, set()).add(entry_acct)

        def _pack_agg(agg: dict[str, Any]) -> dict[str, Any]:
            tot_tok, cache_pct, _bar, saved, save_pct = cost_usage.agg_metrics(agg)
            return {
                "input_tokens": int(agg["inp"]),
                "cache_read_tokens": int(agg["ca"]),
                "output_tokens": int(agg["out"]),
                "total_tokens": int(tot_tok),
                "calls": int(agg["calls"]),
                "cache_hit_pct": round(cache_pct, 1),
                "cost_usd": round(float(agg["cost"]), 4),
                "nocache_usd": round(float(agg["nocache"]), 4),
                "saved_usd": round(float(saved), 4),
                "save_pct": round(float(save_pct), 1),
            }

        daily_14d: list[dict[str, Any]] = []
        for offset in range(13, -1, -1):
            d_dt = today_start - datetime.timedelta(days=offset)
            ymd = d_dt.strftime("%Y-%m-%d")
            dagg = by_day.get(ymd) or cost_usage.new_cost_agg()
            daily_14d.append({"date": ymd, "label": d_dt.strftime("%m-%d"), **_pack_agg(dagg)})

        def _pack_models(mdict: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
            normalized: dict[str, dict[str, Any]] = {}
            for raw_fam, magg in mdict.items():
                safe_fam = _sanitize_controlled_label(raw_fam, fallback="unknown")
                bucket = normalized.setdefault(safe_fam, cost_usage.new_cost_agg())
                cost_usage.add_cost_agg(
                    bucket,
                    int(magg["inp"]),
                    int(magg["ca"]),
                    int(magg["out"]),
                    int(magg["calls"]),
                    float(magg["cost"]),
                    float(magg["nocache"]),
                )
            rows = []
            for fam, magg in sorted(normalized.items(), key=lambda kv: -kv[1]["cost"]):
                label = cost_usage.MODEL_FAMILY_LABELS.get(fam, fam)
                rows.append({
                    "family": fam,
                    "label": label,
                    **_pack_agg(magg),
                })
            return rows

        accounts_quota, acct_alias_map = self._read_accounts_quota_ro()

        by_account_month: list[dict[str, Any]] = []
        for aid, aagg in sorted(by_account_month_raw.items(), key=lambda kv: (-kv[1]["cost"], kv[0])):
            tier_k = by_account_tier.get(aid, "unknown")
            by_account_month.append({
                "account_id": aid,
                "alias": acct_alias_map.get(aid, "未归属 (历史)" if aid == "unassigned" else aid),
                "plan_tier": tier_k,
                "plan_label": google_accounts.PLAN_TIER_LABELS.get(tier_k, "Unknown"),
                **_pack_agg(aagg),
            })

        by_plan_month: list[dict[str, Any]] = []
        for tier_k, pagg in sorted(
            by_plan_month_raw.items(),
            key=lambda kv: (-kv[1]["cost"], -google_accounts.PLAN_TIER_PRIORITY.get(kv[0], 0), kv[0]),
        ):
            accts_sorted = sorted(by_plan_accounts.get(tier_k, set()))
            by_plan_month.append({
                "plan_tier": tier_k,
                "plan_label": google_accounts.PLAN_TIER_LABELS.get(tier_k, "Unknown"),
                "accounts": accts_sorted,
                "account_count": len(accts_sorted),
                **_pack_agg(pagg),
            })

        quota_snap = self._read_active_quota_cache_ro()
        quota_groups: list[dict[str, Any]] = []
        if isinstance(quota_snap, dict):
            for grp in quota_snap.get("groups") or []:
                if not isinstance(grp, dict):
                    continue
                buckets_out = []
                for b in grp.get("buckets") or []:
                    if not isinstance(b, dict):
                        continue
                    rem_frac = max(0.0, min(1.0, float(b.get("remaining_fraction", 0.0))))
                    rst_utc = cost_usage.parse_iso_z(b.get("reset_time"))
                    raw_bname = b.get("name") if b.get("name") is not None else b.get("window")
                    buckets_out.append({
                        "name": _sanitize_quota_label(raw_bname, bucket=True),
                        "window": _sanitize_controlled_label(b.get("window"), fallback="unknown"),
                        "remaining_pct": round(rem_frac * 100.0, 1),
                        "reset_countdown": cost_usage.fmt_quota_countdown(rst_utc, now_utc),
                    })
                quota_groups.append({
                    "name": _sanitize_quota_label(grp.get("name")),
                    "buckets": buckets_out,
                })

        return {
            "ok": True,
            "readonly": True,
            "scope": scope,
            "tz_label": tz_lbl,
            "week_window": {
                "start_local": week_start_loc.strftime("%m-%d %H:%M"),
                "end_local": week_end_loc.strftime("%m-%d %H:%M"),
                "remaining": week_rem_str,
            },
            "today": _pack_agg(agg_today),
            "week": _pack_agg(agg_week),
            "month": _pack_agg(agg_month),
            "d7": _pack_agg(agg_d7),
            "d30": _pack_agg(agg_d30),
            "daily_14d": daily_14d,
            "by_model_week": _pack_models(by_model_week),
            "by_model_month": _pack_models(by_model_month),
            "by_account_month": by_account_month,
            "by_plan_month": by_plan_month,
            "accounts_quota": accounts_quota,
            "filter": {
                "account_id": clean_aid,
                "plan_tier": clean_tier,
            },
            "quota_groups": quota_groups,
            "quota_snapshot": {
                "account_id": str(quota_snap.get("account_id") or "") if quota_snap else None,
                "freshness": quota_snap.get("freshness", "never") if quota_snap else "never",
                "outcome": quota_snap.get("outcome", "unknown") if quota_snap else "unknown",
                "fetched_at_epoch": quota_snap.get("fetched_at_epoch") if quota_snap else None,
                "age_sec": quota_snap.get("age_sec") if quota_snap else None,
            },
        }

    # ------------------------------------------------------------------ Browser Status (Read-Only)
    async def get_browser_status(
        self,
        *,
        bot_key: str,
        user_id: int,
        http_session: aiohttp.ClientSession,
        viewer_role: str | None = None,
    ) -> dict[str, Any]:
        token = self.read_live_browser_token()
        if not token:
            return {
                "ok": True,
                "readonly": True,
                "reachable": False,
                "running": False,
                "engine_mode": "offline",
                "source": "upstream",
                "error": "Live-Browser 本地令牌未初始化",
            }
        url = f"{self.live_browser_url}/internal/status"
        params = {
            "source": "tg_cmd",
            "chat_scope": "private",
            "bot": bot_key,
            "user_id": str(user_id),
        }
        try:
            async with http_session.get(
                url,
                headers={"X-Live-Token": token},
                params=params,
                timeout=aiohttp.ClientTimeout(total=3.0),
            ) as resp:
                if resp.status >= 400:
                    return {
                        "ok": True,
                        "readonly": True,
                        "reachable": False,
                        "running": False,
                        "engine_mode": "error",
                        "source": "upstream",
                        "error": f"Live-Browser HTTP {resp.status}",
                    }
                data = await resp.json()
        except Exception:
            return {
                "ok": True,
                "readonly": True,
                "reachable": False,
                "running": False,
                "engine_mode": "offline",
                "source": "upstream",
                "error": "Live-Browser 服务暂不可达",
            }

        restricted = bool(data.get("session_restricted"))
        is_readonly_viewer = viewer_role != "admin"
        is_running = bool(data.get("running")) and not restricted
        owner_kind = "" if restricted else sanitize_browser_owner_kind(data.get("owner_kind"), default="agy_bot")
        is_ext_harness = is_running and owner_kind == "external_harness"
        owner_id = (
            sanitize_browser_owner_id(data.get("owner_id"), max_len=64)
            if (not restricted and not is_readonly_viewer)
            else None
        )
        notify_channel = None if restricted else sanitize_takeover_notify_channel(data.get("takeover_notify_channel"))
        google_policy = "" if restricted else sanitize_google_policy(data.get("google_policy"))
        last_handback = (
            None if (restricted or is_readonly_viewer) else sanitize_last_handback(data.get("last_handback"))
        )
        # REST status exposes ONLY origin (`scheme://host[:port]`, zero path/query/fragment/userinfo)
        # to eliminate percent-encoded PII leakage via path segments; full navigation remains in owner WS channel.
        safe_url = sanitize_url_origin(data.get("url")) if is_running else ""
        safe_title = redact_sensitive_text(data.get("title"), max_len=120) if is_running else ""
        return {
            "ok": True,
            "readonly": True,
            "reachable": True,
            "running": is_running,
            "session_restricted": restricted,
            "engine_mode": _sanitize_slug(data.get("engine_mode") or "idle", max_len=32),
            "engine": "" if restricted else _sanitize_slug(data.get("engine") or "", max_len=32),
            "profile": None if restricted else (_sanitize_slug(data.get("profile"), max_len=64) if data.get("profile") else None),
            "pinned": False if restricted else bool(data.get("pinned")),
            "egress": "" if restricted else (sanitize_egress_display(data.get("egress") or "direct", max_len=128) or "direct"),
            "os": "" if restricted else _sanitize_slug(data.get("os") or "", max_len=32),
            "owner_bot": (
                None
                if (restricted or is_ext_harness)
                else (_sanitize_slug(data.get("owner_bot"), max_len=64) if data.get("owner_bot") else None)
            ),
            "owner_bot_id": (
                None
                if (restricted or is_ext_harness)
                else (
                    int(data["owner_bot_id"])
                    if isinstance(data.get("owner_bot_id"), int)
                    and not isinstance(data.get("owner_bot_id"), bool)
                    and data["owner_bot_id"] > 0
                    else None
                )
            ),
            "owner_kind": owner_kind,
            "owner_id": owner_id,
            "takeover_notify_channel": notify_channel,
            "google_policy": google_policy,
            "last_handback": last_handback,
            "manual_launch": False if restricted else bool(data.get("manual_launch")),
            "takeover": False if restricted else bool(data.get("takeover")),
            "takeover_reason": "" if restricted else redact_sensitive_text(data.get("takeover_reason") or "", max_len=160),
            "ai_busy": False if restricted else bool(data.get("ai_busy")),
            "url": safe_url,
            "title": safe_title,
            "vw": int(data.get("vw") or 1280),
            "vh": int(data.get("vh") or 800),
            "quality_preset": _sanitize_slug(data.get("quality_preset") or "balanced", max_len=32),
            "viewers": int(data.get("viewers") or 0),
            "tabs_count": 0 if restricted else len(data.get("tabs") or []),
        }

    # ------------------------------------------------------------------ Overview (Read-Only)
    async def get_overview(
        self,
        *,
        session: dict[str, Any],
        http_session: aiohttp.ClientSession,
    ) -> dict[str, Any]:
        bots = self.get_bots()
        jobs = self.get_jobs(limit=10)
        schedules = self.get_schedules()
        costs = self.get_costs(scope="all")
        browser = await self.get_browser_status(
            bot_key=str(session["bot"]),
            user_id=int(session["user_id"]),
            http_session=http_session,
            viewer_role=str(session.get("role") or ""),
        )
        return {
            "ok": True,
            "readonly": True,
            "generated_at": int(time.time()),
            "viewer": {
                "bot": session["bot"],
                "user_id": session["user_id"],
                "role": session["role"],
                "auth_track": session["auth_track"],
            },
            "summary": {
                "bots_total": bots["total"],
                "bots_online": bots["online"],
                "bots_busy": bots["busy"],
                "jobs_total": jobs["total"],
                "jobs_running": jobs["counts"]["running"],
                "jobs_queued": jobs["counts"]["queued"],
                "jobs_error": jobs["counts"]["error"],
                "schedules_total": schedules["total"],
                "schedules_active": schedules["active"],
                "today_cost_usd": costs["today"]["cost_usd"],
                "today_tokens": costs["today"]["total_tokens"],
                "today_cache_hit_pct": costs["today"]["cache_hit_pct"],
                "week_cost_usd": costs["week"]["cost_usd"],
                "week_saved_usd": costs["week"]["saved_usd"],
                "month_cost_usd": costs["month"]["cost_usd"],
            },
            "browser": browser,
            "recent_jobs": jobs["jobs"][:5],
        }

    # ------------------------------------------------------------------ Sessions & Bounded Transcript Replay (Read-Only)
    _MAX_CHILD_RUNS_PER_PARENT = 20
    _CHILD_RUN_ALLOWED_STATUSES = frozenset(
        {"queued", "running", "done", "error", "cancelled", "unknown_effect"}
    )

    def _collect_local_bus_lineage(
        self,
    ) -> tuple[set[str], dict[str, list[dict[str, Any]]], dict[str, int]]:
        """Single-pass read-only scan of `self.bus_dir/jobs/*.json` for worker CIDs and child runs."""
        worker_cids: set[str] = set()
        raw_children: dict[str, list[dict[str, Any]]] = {}
        jobs_dir = self.bus_dir / "jobs"
        try:
            st_dir = os.lstat(jobs_dir)
            if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
                return worker_cids, {}, {}
        except OSError:
            return worker_cids, {}, {}
        try:
            with os.scandir(jobs_dir) as it:
                for ent in it:
                    name = ent.name
                    if name.startswith(".") or not name.endswith(".json") or name.endswith(".tmp"):
                        continue
                    try:
                        st = ent.stat(follow_symlinks=False)
                        if not stat.S_ISREG(st.st_mode) or st.st_size <= 0 or st.st_size > _BUS_JOB_FILE_MAX_BYTES:
                            continue
                        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
                        fd = os.open(ent.path, flags)
                        try:
                            fst = os.fstat(fd)
                            if not stat.S_ISREG(fst.st_mode):
                                continue
                            with os.fdopen(fd, "rb") as fh:
                                fd = -1
                                raw = fh.read(_BUS_JOB_FILE_MAX_BYTES)
                        finally:
                            if fd >= 0:
                                os.close(fd)
                        doc = json.loads(raw.decode("utf-8", errors="replace"))
                        if not isinstance(doc, dict):
                            continue
                        wcid_raw = str(doc.get("worker_cid") or "").strip()
                        wcid = wcid_raw if studio_ipc.is_valid_cid(wcid_raw) else ""
                        if wcid:
                            worker_cids.add(wcid)
                        pcid_raw = str(doc.get("parent_cid") or "").strip()
                        if not pcid_raw or not studio_ipc.is_valid_cid(pcid_raw):
                            continue
                        # Drop self-loops strictly
                        if wcid and pcid_raw == wcid:
                            continue
                        jid_raw = str(doc.get("job_id") or "").strip()
                        if (
                            not jid_raw
                            or ".." in jid_raw
                            or "/" in jid_raw
                            or "\\" in jid_raw
                            or "\x00" in jid_raw
                            or not bot_bus.JOB_ID_RE.fullmatch(jid_raw)
                        ):
                            continue
                        raw_status = str(doc.get("status") or "").strip().lower()
                        safe_status = raw_status if raw_status in self._CHILD_RUN_ALLOWED_STATUSES else "unknown"
                        raw_label = re.sub(
                            r"[\x00-\x1f\x7f-\x9f\u2028\u2029]+",
                            " ",
                            str(doc.get("label") or ""),
                        )
                        safe_label = redact_sensitive_text(raw_label, max_len=80)
                        ts_val = 0.0
                        for tk in ("finished_at", "started_at", "created_at", "updated_at"):
                            rv = doc.get(tk)
                            if isinstance(rv, (int, float)) and not isinstance(rv, bool) and math.isfinite(rv) and rv > ts_val:
                                ts_val = float(rv)
                        safe_proj = _sanitize_slug(doc.get("project") or "", max_len=64) if doc.get("project") else ""
                        safe_bot = bot_bus.normalize_handle(str(doc.get("target_bot") or ""))
                        raw_children.setdefault(pcid_raw, []).append(
                            {
                                "job_id": jid_raw,
                                "bot": safe_bot,
                                "worker_cid": wcid,
                                "label": safe_label,
                                "status": safe_status,
                                "project_id": safe_proj,
                                "updated_at": round(ts_val, 3),
                                "tainted": bool(doc.get("tainted", False)),
                            }
                        )
                    except (OSError, ValueError, TypeError):
                        continue
        except OSError:
            pass
        child_runs_by_parent: dict[str, list[dict[str, Any]]] = {}
        child_counts_by_parent: dict[str, int] = {}
        for pcid, entries in raw_children.items():
            entries.sort(key=lambda r: (r["updated_at"], r["job_id"]), reverse=True)
            child_counts_by_parent[pcid] = len(entries)
            child_runs_by_parent[pcid] = entries[: self._MAX_CHILD_RUNS_PER_PARENT]
        return worker_cids, child_runs_by_parent, child_counts_by_parent

    def _collect_local_bus_worker_cids(self) -> set[str]:
        """Collect `worker_cid` values strictly from `self.bus_dir/jobs/*.json` (never global host bus)."""
        worker_cids, _runs, _counts = self._collect_local_bus_lineage()
        return worker_cids

    def _resolve_safe_transcript_path(
        self,
        cid: str,
        *,
        filenames: tuple[str, ...] = ("transcript_full.jsonl", "transcript.jsonl"),
    ) -> tuple[Path, str, os.stat_result] | None:
        """Step-by-step `lstat` + containment check for `<brain_root>/<cid>/.system_generated/logs/transcript[_full].jsonl`."""
        if not studio_ipc.is_valid_cid(cid):
            return None
        try:
            brain_real = self.brain_root.resolve()
        except OSError:
            return None
        cur = self.brain_root
        for part in (cid, ".system_generated", "logs"):
            cur = cur / part
            try:
                st = os.lstat(cur)
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                return None
            try:
                cur.resolve().relative_to(brain_real)
            except (OSError, ValueError):
                return None

        for fname in filenames:
            cand = cur / fname
            try:
                st = os.lstat(cand)
            except FileNotFoundError:
                continue
            except OSError:
                return None
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return None
            try:
                cand.resolve().relative_to(brain_real)
            except (OSError, ValueError):
                return None
            return cand, fname, st
        return None

    @staticmethod
    def _parse_iso_epoch(raw_ts: Any) -> float:
        s = str(raw_ts or "").strip()
        if not s:
            return 0.0
        try:
            norm = s[:-1] + "+00:00" if s.endswith("Z") else s
            # Truncate >6 fractional digits if needed for older Python compatibility
            m = re.match(r"^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})(\.\d+)?(.*)$", norm)
            if m:
                frac = (m.group(2) or "")[:7]
                norm = f"{m.group(1)}{frac}{m.group(3) or ''}"
            dt = datetime.datetime.fromisoformat(norm)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return dt.timestamp()
        except Exception:
            return 0.0

    def _bbw_group_chat_ids(self) -> set[int]:
        raw = os.environ.get("AGY_STUDIO_BBW_GROUP_CHAT_IDS", "").strip()
        out: set[int] = set()
        for part in raw.split(","):
            s = part.strip()
            if not s:
                continue
            try:
                val = int(s)
                if val < 0:
                    out.add(val)
            except ValueError:
                continue
        ok_dir, dir_fd, _ = _open_dir_chain_no_symlink_ro(self.bus_dir, ())
        if ok_dir and dir_fd is not None:
            try:
                ok_f, cfg_raw, _ = _read_json_file_in_dirfd_ro(dir_fd, "team_config.json")
                if ok_f and isinstance(cfg_raw, dict):
                    raw_bbw = cfg_raw.get("bbw_chat_ids")
                    if isinstance(raw_bbw, list):
                        for item in raw_bbw:
                            if not isinstance(item, bool):
                                try:
                                    v = int(item)
                                    if v < 0:
                                        out.add(v)
                                except (TypeError, ValueError):
                                    pass
                    gmap = cfg_raw.get("group_projects")
                    if isinstance(gmap, dict):
                        for gk, gv in gmap.items():
                            if not isinstance(gv, str):
                                continue
                            gv_clean = gv.strip()
                            if not gv_clean:
                                continue
                            try:
                                v = int(str(gk).strip())
                            except ValueError:
                                continue
                            if v >= 0:
                                continue
                            if gv_clean == "bbw":
                                out.add(v)
                            else:
                                # Explicit non-bbw override in group_projects beats legacy bbw_chat_ids & env.
                                out.discard(v)
            finally:
                os.close(dir_fd)
        return out

    def _dev_group_chat_ids(self) -> set[int]:
        raw = os.environ.get("AGY_STUDIO_DEV_GROUP_CHAT_IDS", "").strip()
        out: set[int] = set()
        for part in raw.split(","):
            s = part.strip()
            if not s:
                continue
            try:
                val = int(s)
                if val < 0:
                    out.add(val)
            except ValueError:
                continue
        mirror = self.resolve_tg_mirror()
        if mirror.get("bound") and isinstance(mirror.get("chat_id"), int) and mirror["chat_id"] < 0:
            out.add(int(mirror["chat_id"]))
        return out

    def _load_session_origins_ro(self) -> dict[str, dict[str, Any]]:
        """Read-only cached snapshot of `BUS_DIR/session_origins.json`."""
        target = self.bus_dir / "session_origins.json"
        try:
            st = os.lstat(target)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return {}
            sig: tuple[int, int] | None = (st.st_mtime_ns, st.st_size)
        except OSError:
            self._origins_cache = (None, {})
            return {}
        if self._origins_cache is not None and self._origins_cache[0] == sig:
            return self._origins_cache[1]
        origins = bot_profiles.list_session_origins(bus_dir=self.bus_dir)
        self._origins_cache = (sig, origins)
        return origins

    def _resolve_taint_file_ro(self) -> Path:
        if self._explicit_taint_file is not None:
            return self._explicit_taint_file
        env_val = os.environ.get("AGY_MEMORY_TAINT_FILE", "").strip()
        if env_val:
            return Path(env_val).expanduser()
        if self._isolated_mode:
            return self.cost_config_file.parent / "memory_taint.json"
        return Path.home() / ".gemini" / "antigravity-cli" / "cache" / "memory_taint.json"

    def _load_tainted_cids_ro(self) -> set[str]:
        """Read-only snapshot of tainted conversation IDs via `memory_guard`."""
        tf = self._resolve_taint_file_ro()
        try:
            if tf.parent.is_symlink():
                return set()
            st = os.lstat(tf)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return set()
            sig: tuple[str, int, int] | None = (str(tf), st.st_mtime_ns, st.st_size)
        except OSError:
            self._tainted_cids_cache = (None, set())
            return set(memory_guard.get_tainted_cids(taint_file=tf))
        if self._tainted_cids_cache is not None and self._tainted_cids_cache[0] == sig:
            return self._tainted_cids_cache[1]
        tainted = set(memory_guard.get_tainted_cids(taint_file=tf))
        self._tainted_cids_cache = (sig, tainted)
        return tainted

    def _resolve_workbench_state_file_ro(self) -> Path:
        if self._explicit_workbench_state_file is not None:
            return self._explicit_workbench_state_file
        env_val = os.environ.get("AGY_STUDIO_WORKBENCH_STATE_FILE", "").strip()
        if env_val:
            return Path(env_val).expanduser()
        if self._isolated_mode:
            return self.cost_config_file.parent / "studio_workbench_state.json"
        return Path.home() / ".config" / "agy-tg-bridge" / "studio_workbench_state.json"

    def _load_manual_session_renames_ro(self) -> set[str]:
        """Read-only cached set of `cid`s that already have a manual rename in `sessionRenames`."""
        wb_path = self._resolve_workbench_state_file_ro()
        try:
            if wb_path.parent.is_symlink():
                return set()
            st = os.lstat(wb_path)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > 2 * 1024 * 1024:
                return set()
            sig: tuple[str, int, int] = (str(wb_path), st.st_mtime_ns, st.st_size)
        except OSError:
            self._manual_renames_cache = (None, set())
            return set()
        if self._manual_renames_cache is not None and self._manual_renames_cache[0] == sig:
            return self._manual_renames_cache[1]
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(str(wb_path), flags)
        except OSError:
            return set()
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > 2 * 1024 * 1024:
                return set()
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                fd = -1
                doc = json.load(fh)
        except Exception:
            return set()
        finally:
            if fd >= 0:
                os.close(fd)
        state_obj = doc.get("state") if (isinstance(doc, dict) and isinstance(doc.get("state"), dict)) else doc
        renames_raw = state_obj.get("sessionRenames") if isinstance(state_obj, dict) else None
        out: set[str] = set()
        if isinstance(renames_raw, dict):
            for k, v in renames_raw.items():
                if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                    out.add(k.strip())
        self._manual_renames_cache = (sig, out)
        return out

    def _load_bridge_scopes_ro(self) -> dict[str, dict[str, Any]]:
        """Read-only cached mapping `cid -> {scope_key, chat_id, explicit_project, source}` from bridge state files."""
        candidates: list[Path] = []
        if self.state_files is not None:
            candidates = list(self.state_files)
        elif not self._isolated_mode:
            home = Path.home()
            try:
                candidates = sorted(home.glob(".agy-tg-bridge*-state.json"))
            except OSError:
                candidates = []
        if not candidates:
            return {}

        sig_list: list[tuple[str, int, int]] = []
        valid_paths: list[Path] = []
        for p in candidates:
            try:
                st = os.lstat(p)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > 4 * 1024 * 1024:
                    continue
                sig_list.append((str(p), st.st_mtime_ns, st.st_size))
                valid_paths.append(p)
            except OSError:
                continue
        sig_key = tuple(sig_list)
        if self._bridge_scopes_cache is not None and self._bridge_scopes_cache[0] == sig_key:
            return self._bridge_scopes_cache[1]

        by_cid: dict[str, dict[str, Any]] = {}
        active_cids: set[str] = set()

        def _index_scope_cid(
            cid_val: str,
            *,
            sk_str: str,
            parsed_chat_id: int | None,
            proj: str,
            src: str,
            is_active: bool,
        ) -> None:
            if not studio_ipc.is_valid_cid(cid_val):
                return
            if not is_active and cid_val in active_cids:
                return
            prev = by_cid.get(cid_val)
            prev_active = cid_val in active_cids
            # Active CID always wins over inactive `project_conversations`;
            # within the same priority tier, prefer negative group chat scope.
            should_replace = (
                prev is None
                or (is_active and not prev_active)
                or (
                    is_active == prev_active
                    and (
                        (prev.get("chat_id") is None and parsed_chat_id is not None)
                        or (
                            isinstance(parsed_chat_id, int)
                            and parsed_chat_id < 0
                            and not (isinstance(prev.get("chat_id"), int) and prev["chat_id"] < 0)
                        )
                    )
                )
            )
            if should_replace:
                by_cid[cid_val] = {
                    "scope_key": sk_str,
                    "chat_id": parsed_chat_id,
                    "explicit_project": proj,
                    "source": src,
                }
                if is_active:
                    active_cids.add(cid_val)

        for p in valid_paths:
            doc = _read_json_ro(p, None)
            if not isinstance(doc, dict):
                continue
            scopes = doc.get("scopes")
            if not isinstance(scopes, dict):
                continue
            for skey, sv in scopes.items():
                if not isinstance(sv, dict):
                    continue
                sk_str = str(skey or "").strip()
                parsed_chat_id: int | None = None
                src = ""
                if sk_str.startswith(("web:", "room:")):
                    src = "web"
                elif not sk_str.startswith(("team_mirror:", "bus:")):
                    head = sk_str.split(":", 1)[0]
                    try:
                        c_int = int(head)
                        if c_int != 0:
                            parsed_chat_id = c_int
                            src = "tg"
                    except ValueError:
                        pass
                active_cid = str(sv.get("conversation_id") or "").strip()
                active_proj = _sanitize_slug(sv.get("project") or "", max_len=64) if sv.get("project") else ""
                _index_scope_cid(
                    active_cid,
                    sk_str=sk_str,
                    parsed_chat_id=parsed_chat_id,
                    proj=active_proj,
                    src=src,
                    is_active=True,
                )
                proj_convs = sv.get("project_conversations")
                if isinstance(proj_convs, dict):
                    for pk, pcid in proj_convs.items():
                        if type(pk) is not str or type(pcid) is not str:
                            continue
                        pk_clean = pk.strip()
                        if pk_clean in ("", "default", "default-cli-project"):
                            p_slug = ""
                        else:
                            p_slug = _sanitize_slug(pk_clean, max_len=64)
                            if not p_slug:
                                continue
                        _index_scope_cid(
                            pcid.strip(),
                            sk_str=sk_str,
                            parsed_chat_id=parsed_chat_id,
                            proj=p_slug,
                            src=src,
                            is_active=False,
                        )
        self._bridge_scopes_cache = (sig_key, by_cid)
        return by_cid

    def _load_meta_conversations_ro(self) -> tuple[dict[str, dict[str, Any]], list[tuple[float, str, dict[str, Any]]]]:
        """Cached read-only load & pre-sort of `meta_file` (`conversation_metadata.json`)."""
        try:
            st = os.lstat(self.meta_file)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                return {}, []
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return {}, []
        if self._meta_file_cache is not None and self._meta_file_cache[0] == sig:
            return self._meta_file_cache[1], self._meta_file_cache[2]

        meta_doc = _read_json_ro(self.meta_file, {})
        convs_raw = meta_doc.get("conversations") if isinstance(meta_doc, dict) else {}
        if not isinstance(convs_raw, dict):
            self._meta_file_cache = (sig, {}, [])
            return {}, []

        by_cid: dict[str, dict[str, Any]] = {}
        sortable: list[tuple[float, str, dict[str, Any]]] = []
        for cid_k, entry in convs_raw.items():
            cid_s = str(cid_k or "").strip()
            if not studio_ipc.is_valid_cid(cid_s) or not isinstance(entry, dict):
                continue
            by_cid[cid_s] = entry
            s = entry.get("summary") if isinstance(entry.get("summary"), dict) else {}
            upd_s = str(s.get("UpdatedAt") or entry.get("last_modified_time") or "")
            ts = self._parse_iso_epoch(upd_s)
            sortable.append((ts, cid_s, entry))
        sortable.sort(key=lambda x: (x[0], x[1]), reverse=True)
        self._meta_file_cache = (sig, by_cid, sortable)
        return by_cid, sortable

    def _effective_trusted_origin(
        self,
        cid: str,
        *,
        origins_map: dict[str, dict[str, Any]] | None = None,
        bridge_scopes: dict[str, dict[str, Any]] | None = None,
        meta_entry: dict[str, Any] | None = None,
        db_group_id: str = "",
        db_source: str = "",
    ) -> dict[str, Any]:
        orig = (origins_map or {}).get(cid)
        b_sc = (bridge_scopes or {}).get(cid)
        m_ent = meta_entry if isinstance(meta_entry, dict) else {}

        scope_key = ""
        chat_id: int | None = None
        source = ""
        session_kind = ""
        explicit_project = ""

        if isinstance(orig, dict):
            scope_key = str(orig.get("scope_key") or "").strip()
            raw_c = orig.get("chat_id")
            if isinstance(raw_c, int) and not isinstance(raw_c, bool) and raw_c != 0:
                chat_id = raw_c
            source = str(orig.get("source") or "").strip().lower()
            session_kind = str(orig.get("session_kind") or "").strip().lower()
            explicit_project = _sanitize_slug(orig.get("explicit_project_id") or "", max_len=64)

        if isinstance(b_sc, dict):
            if not scope_key:
                scope_key = str(b_sc.get("scope_key") or "").strip()
            if chat_id is None and isinstance(b_sc.get("chat_id"), int) and b_sc["chat_id"] != 0:
                chat_id = b_sc["chat_id"]
            if not source and b_sc.get("source"):
                source = str(b_sc["source"]).strip().lower()
            if not explicit_project and b_sc.get("explicit_project"):
                explicit_project = str(b_sc["explicit_project"])

        m_src = str(m_ent.get("source") or "").strip().lower()
        if not source and m_src in ("web", "tg"):
            source = m_src
        if not scope_key and isinstance(m_ent.get("scope_key"), str):
            scope_key = m_ent["scope_key"].strip()
        if chat_id is None and isinstance(m_ent.get("chat_id"), int) and not isinstance(m_ent.get("chat_id"), bool):
            if m_ent["chat_id"] != 0:
                chat_id = m_ent["chat_id"]
        if not session_kind and isinstance(m_ent.get("session_kind"), str):
            session_kind = m_ent["session_kind"].strip().lower()

        if not source and db_source.strip().lower() in ("web", "tg"):
            source = db_source.strip().lower()
        if chat_id is None and db_group_id:
            try:
                g_int = int(str(db_group_id).strip())
                if g_int != 0:
                    chat_id = g_int
            except ValueError:
                pass

        return {
            "scope_key": scope_key,
            "chat_id": chat_id,
            "source": source,
            "session_kind": session_kind,
            "explicit_project": explicit_project,
        }

    def project_session_membership(
        self,
        cid: str,
        raw_project_id: str,
        origin_info: dict[str, Any] | None = None,
        *,
        allowed_project_ids: set[str] | None = None,
        bbw_group_ids: set[int] | None = None,
        diagnose: bool = False,
    ) -> str | tuple[str, dict[str, Any] | None]:
        """Project Studio `project_id` under Scheme A (`bbw` unification) without mutating disk/DB.

        Preserves any explicit legitimate project binding (e.g. `agy-cli-bot`) and
        returns a conflict diagnostic when `diagnose=True`.
        """
        raw_pid = _sanitize_slug(raw_project_id or "", max_len=64)
        info = origin_info or {}
        if allowed_project_ids is None:
            allowed_project_ids = {p["id"] for p in self.get_allowed_projects(include_merged=True)}
        if not raw_pid and info.get("explicit_project"):
            exp_p = _sanitize_slug(info.get("explicit_project") or "", max_len=64)
            if exp_p and exp_p in allowed_project_ids:
                raw_pid = exp_p

        if not session_titles.is_unify_bbw_project_enabled():
            return (raw_pid, None) if diagnose else raw_pid

        bbw_exists = "bbw" in allowed_project_ids
        if not bbw_exists:
            return (raw_pid, None) if diagnose else raw_pid

        if raw_pid == "bbw-pipeline":
            diag = {"projected_from": "bbw-pipeline", "projected_to": "bbw", "conflict": False}
            return ("bbw", diag) if diagnose else "bbw"

        src = str(info.get("source") or "").strip().lower()
        scope_key = str(info.get("scope_key") or "").strip()
        chat_id = info.get("chat_id")
        if bbw_group_ids is None:
            bbw_group_ids = self._bbw_group_chat_ids()

        is_bbw_group = (
            src != "web"
            and not scope_key.startswith(("web:", "room:"))
            and isinstance(chat_id, int)
            and not isinstance(chat_id, bool)
            and chat_id in bbw_group_ids
        )
        if is_bbw_group:
            explicit_proj = _sanitize_slug(info.get("explicit_project") or "", max_len=64)
            if explicit_proj and allowed_project_ids and explicit_proj not in allowed_project_ids:
                explicit_proj = ""
            eff_bound = raw_pid if (raw_pid and raw_pid != "default-cli-project") else explicit_proj
            if not eff_bound or eff_bound in ("default-cli-project", "bbw", "bbw-pipeline"):
                diag = {"projected_from": raw_pid or "unset", "projected_to": "bbw", "conflict": False}
                return ("bbw", diag) if diagnose else "bbw"
            # Explicit binding to another legitimate project is preserved (S1)
            diag = {
                "conflict": True,
                "reason": "explicit_project_preserved",
                "kept_project_id": eff_bound,
                "suggested_project_id": "bbw",
                "cid": cid,
            }
            return (eff_bound, diag) if diagnose else eff_bound

        return (raw_pid, None) if diagnose else raw_pid

    def resolve_session_source_badge(
        self,
        *,
        origin_info: dict[str, Any] | None = None,
        is_tg_wrapper: bool = False,
        bbw_group_ids: set[int] | None = None,
        dev_group_ids: set[int] | None = None,
    ) -> tuple[str, str, str]:
        """Compute `(legacy_source, source_kind, source_label)` strictly from trusted origin metadata (S6)."""
        info = origin_info or {}
        scope_key = str(info.get("scope_key") or "").strip()
        src = str(info.get("source") or "").strip().lower()
        chat_id = info.get("chat_id")

        if scope_key.startswith(("web:", "room:")) or src == "web":
            return "web", "web", "Web"

        if isinstance(chat_id, int) and not isinstance(chat_id, bool) and chat_id != 0:
            b_ids = bbw_group_ids if bbw_group_ids is not None else self._bbw_group_chat_ids()
            d_ids = dev_group_ids if dev_group_ids is not None else self._dev_group_chat_ids()
            if chat_id in b_ids:
                return "tg", "tg_bbw_group", "TG·BBW群"
            if chat_id in d_ids:
                return "tg", "tg_dev_group", "TG·开发群"
            if chat_id > 0:
                return "tg", "tg_dm", "TG·私聊"
            return "tg", "unknown", "来源未知"

        if src == "tg" or is_tg_wrapper:
            return "tg", "unknown", "来源未知"
        return "session", "unknown", "来源未知"

    def _inspect_session_transcript(self, cid: str) -> dict[str, Any] | None:
        """Bounded, symlink/FIFO-safe single-open transcript inspector with `(cid, filename, mtime_ns, size)` LRU cache."""
        resolved = self._resolve_safe_transcript_path(cid)
        if resolved is None:
            return None
        tpath, fname, st = resolved
        cache_key = (cid, fname, st.st_mtime_ns, st.st_size)
        cached = self._session_inspect_cache.get(cache_key)
        if cached is not None:
            self._session_inspect_cache.move_to_end(cache_key)
            return cached

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(tpath, flags)
        except OSError:
            return None

        head_user_turns: list[str] = []
        tail_user_turns: list[str] = []
        non_user_lines = 0
        has_memory_readonly = False
        lines_scanned = 0
        bytes_read = 0
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                return None
            actual_key = (cid, fname, fst.st_mtime_ns, fst.st_size)
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                buf = bytearray()
                oversized_line = False
                eof = False
                chunk = b""
                start = 0
                while (
                    not eof
                    and bytes_read < _SESSION_TRANSCRIPT_MAX_FILE_BYTES
                    and lines_scanned < _SESSION_TRANSCRIPT_MAX_LINES
                    and len(head_user_turns) < _SESSION_TRANSCRIPT_MAX_USER_TURNS
                ):
                    to_read = min(_TRANSCRIPT_CHUNK_BYTES, _SESSION_TRANSCRIPT_MAX_FILE_BYTES - bytes_read)
                    chunk = fh.read(to_read)
                    if not chunk:
                        eof = True
                        start = 0
                    else:
                        bytes_read += len(chunk)
                        start = 0
                    while start < len(chunk):
                        nl = chunk.find(b"\n", start)
                        if nl < 0:
                            seg = chunk[start:]
                            start = len(chunk)
                            if not oversized_line:
                                if len(buf) + len(seg) > _SESSION_TRANSCRIPT_MAX_LINE_BYTES:
                                    oversized_line = True
                                    buf.clear()
                                else:
                                    buf.extend(seg)
                            break

                        seg = chunk[start:nl]
                        start = nl + 1
                        lines_scanned += 1
                        if oversized_line:
                            oversized_line = False
                            buf.clear()
                        elif len(buf) + len(seg) <= _SESSION_TRANSCRIPT_MAX_LINE_BYTES:
                            if buf:
                                buf.extend(seg)
                                raw_line = bytes(buf)
                                buf.clear()
                            else:
                                raw_line = seg
                            if raw_line.strip():
                                try:
                                    obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                                except Exception:
                                    obj = None
                                if isinstance(obj, dict):
                                    t_type = str(obj.get("type") or "")
                                    t_content = str(obj.get("content") or "")
                                    if "[AGY_MEMORY_READONLY=1]" in t_content:
                                        has_memory_readonly = True
                                    if t_type == "USER_INPUT":
                                        head_user_turns.append(t_content)
                                    elif t_type:
                                        non_user_lines += 1
                        else:
                            buf.clear()
                        if (
                            lines_scanned >= _SESSION_TRANSCRIPT_MAX_LINES
                            or len(head_user_turns) >= _SESSION_TRANSCRIPT_MAX_USER_TURNS
                        ):
                            break

                # Process trailing final line without newline when at EOF
                if (
                    eof
                    and buf
                    and not oversized_line
                    and lines_scanned < _SESSION_TRANSCRIPT_MAX_LINES
                    and len(head_user_turns) < _SESSION_TRANSCRIPT_MAX_USER_TURNS
                ):
                    raw_line = bytes(buf)
                    if raw_line.strip():
                        try:
                            obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                        except Exception:
                            obj = None
                        if isinstance(obj, dict):
                            t_type = str(obj.get("type") or "")
                            t_content = str(obj.get("content") or "")
                            if "[AGY_MEMORY_READONLY=1]" in t_content:
                                has_memory_readonly = True
                            if t_type == "USER_INPUT":
                                head_user_turns.append(t_content)
                            elif t_type:
                                non_user_lines += 1

                # Tail scan in the SAME single file handle when file has unread tail content
                head_stop_offset = bytes_read - max(0, len(chunk) - start)
                if fst.st_size > head_stop_offset and not eof:
                    tail_start = max(head_stop_offset, fst.st_size - _SESSION_TRANSCRIPT_TAIL_BYTES)
                    fh.seek(tail_start)
                    tail_raw = fh.read(_SESSION_TRANSCRIPT_TAIL_BYTES)
                    if tail_start > head_stop_offset:
                        first_nl = tail_raw.find(b"\n")
                        if first_nl >= 0:
                            tail_raw = tail_raw[first_nl + 1 :]
                        else:
                            tail_raw = b""
                    if tail_raw:
                        tail_lines = tail_raw.splitlines()
                        if len(tail_lines) > _SESSION_TRANSCRIPT_TAIL_MAX_LINES:
                            tail_lines = tail_lines[-_SESSION_TRANSCRIPT_TAIL_MAX_LINES:]
                        for raw_line in tail_lines:
                            if len(raw_line) > _SESSION_TRANSCRIPT_MAX_LINE_BYTES or not raw_line.strip():
                                continue
                            try:
                                obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                            except Exception:
                                obj = None
                            if isinstance(obj, dict):
                                t_content = str(obj.get("content") or "")
                                if "[AGY_MEMORY_READONLY=1]" in t_content:
                                    has_memory_readonly = True
                                if str(obj.get("type") or "") == "USER_INPUT":
                                    tail_user_turns.append(t_content)
                        if len(tail_user_turns) > _SESSION_TRANSCRIPT_MAX_USER_TURNS:
                            tail_user_turns = tail_user_turns[-_SESSION_TRANSCRIPT_MAX_USER_TURNS:]
        except OSError:
            return None
        finally:
            if fd >= 0:
                os.close(fd)

        is_tg = any(_has_tg_source_marker(t) for t in head_user_turns) or any(
            _has_tg_source_marker(t) for t in tail_user_turns
        )
        has_worker_profile = any(bool(_WORKER_ROLE_PROFILE_RE.search(t)) for t in head_user_turns)
        excluded = False
        first_kind = ""
        first_human_prompt = ""
        latest_human_prompt = ""
        recent_human_turns: list[str] = []

        for idx, raw_turn in enumerate(head_user_turns):
            kind, extracted = _extract_real_human_prompt_from_turn(raw_turn)
            if idx == 0:
                first_kind = kind
            if kind == "canary":
                excluded = True
                break
            if idx == 0 and kind in ("hard_excluded", "remote_untrusted", "fast_group_reply"):
                excluded = True
                break
            if kind == "human" and extracted:
                if not first_human_prompt:
                    first_human_prompt = extracted
                latest_human_prompt = extracted
                recent_human_turns.append(extracted)

        if not excluded and tail_user_turns:
            tail_human_turns: list[str] = []
            for raw_turn in tail_user_turns:
                kind, extracted = _extract_real_human_prompt_from_turn(raw_turn)
                if kind == "canary":
                    excluded = True
                    break
                if kind == "human" and extracted:
                    tail_human_turns.append(extracted)
            if tail_human_turns:
                latest_human_prompt = tail_human_turns[-1]
                recent_human_turns = tail_human_turns[-3:]

        recent_human_turns = recent_human_turns[-3:]
        human_prompt = latest_human_prompt or first_human_prompt

        if not excluded:
            if first_kind == "remote_batch_done" and not human_prompt:
                excluded = True
            elif has_worker_profile and not human_prompt:
                excluded = True
            elif (len(head_user_turns) > 0 or len(tail_user_turns) > 0) and not human_prompt:
                excluded = True
            elif len(head_user_turns) == 0 and not human_prompt and non_user_lines > 0:
                excluded = True

        content_version = session_titles.compute_content_version(
            recent_human_turns, fallback_text=human_prompt
        )
        result = {
            "filename": fname,
            "user_turns_seen": len(head_user_turns) + len(tail_user_turns),
            "has_system_shell_only": (len(head_user_turns) == 0 and not human_prompt and non_user_lines > 0),
            "excluded": excluded,
            "human_prompt": human_prompt,
            "first_human_prompt": first_human_prompt,
            "latest_human_prompt": human_prompt,
            "recent_human_turns": recent_human_turns,
            "content_version": content_version,
            "is_tg": is_tg,
            "has_worker_profile": has_worker_profile,
            "is_tainted": has_memory_readonly,
        }
        self._session_inspect_cache[actual_key] = result
        self._session_inspect_cache.move_to_end(actual_key)
        while len(self._session_inspect_cache) > _SESSION_INSPECT_CACHE_MAX_ENTRIES:
            self._session_inspect_cache.popitem(last=False)
        return result

    def _lookup_session_raw_meta(self, cid: str) -> tuple[bool, str, str, Any]:
        """Return `(meta_excluded, db_preview, meta_preview, workspace_uris)` for a single `cid`."""
        db_preview = ""
        meta_preview = ""
        ws_uris: Any = None
        if self.summaries_db.is_file():
            try:
                conn = sqlite3.connect(f"file:{self.summaries_db}?mode=ro", uri=True, timeout=1.5)
                try:
                    row = conn.execute(
                        "SELECT preview, workspace_uris, agent_name FROM conversation_summaries WHERE conversation_id = ?",
                        (cid,),
                    ).fetchone()
                finally:
                    conn.close()
                if row is not None:
                    db_preview = str(row[0] or "")
                    ws_uris = row[1]
                    if studio_ipc.is_excluded_session_meta(
                        {"workspace_uris": row[1], "agent_name": row[2]}
                    ):
                        return True, db_preview, meta_preview, ws_uris
            except Exception:
                pass
        if self.meta_file.is_file():
            by_cid, _ = self._load_meta_conversations_ro()
            entry = by_cid.get(cid)
            if isinstance(entry, dict):
                if studio_ipc.is_excluded_session_meta(entry):
                    return True, db_preview, meta_preview, ws_uris
                s = entry.get("summary") if isinstance(entry.get("summary"), dict) else {}
                meta_preview = str(s.get("Preview") or "")
                if ws_uris is None:
                    ws_uris = s.get("WorkspaceURIs") or entry.get("workspace_uris")
        return False, db_preview, meta_preview, ws_uris

    def is_session_excluded(
        self,
        cid: str,
        *,
        db_preview: str | None = None,
        meta_preview: str | None = None,
        workspace_uris: Any = None,
        worker_cids: set[str] | None = None,
        origin_info: dict[str, Any] | None = None,
        transcript_info: dict[str, Any] | None = None,
        transcript_inspected: bool = False,
    ) -> bool:
        """Single source of truth for excluding background/worker/scheduled/canary/noise sessions."""
        if not studio_ipc.is_valid_cid(cid):
            return True

        w_cids = self._collect_local_bus_worker_cids() if worker_cids is None else worker_cids
        if cid in w_cids:
            return True

        noise_v2 = session_titles.is_noise_filter_v2_enabled()
        if noise_v2:
            eff_origin = origin_info
            if eff_origin is None:
                eff_origin = self._load_session_origins_ro().get(cid)
            if isinstance(eff_origin, dict):
                skind = str(eff_origin.get("session_kind") or "").strip().lower()
                if skind in _EXCLUDED_SESSION_KINDS:
                    return True

        ws_val = workspace_uris
        if db_preview is None and meta_preview is None:
            meta_excl, db_p, meta_p, looked_ws = self._lookup_session_raw_meta(cid)
            if meta_excl:
                return True
            if ws_val is None:
                ws_val = looked_ws
        else:
            db_p = str(db_preview or "")
            meta_p = str(meta_preview or "")

        if noise_v2 and _is_registered_test_workspace_uris(ws_val):
            return True

        info = transcript_info if transcript_inspected else self._inspect_session_transcript(cid)
        if info is not None:
            if info.get("user_turns_seen", 0) > 0:
                return bool(info.get("excluded"))
            if noise_v2 and info.get("has_system_shell_only"):
                return True

        # Fallback when no transcript exists (or 0 USER_INPUT turns): check DB/meta previews
        for raw_prev in (db_p, meta_p):
            if not raw_prev:
                continue
            stripped_prev = raw_prev.lstrip()
            if noise_v2 and _is_fast_group_reply_wrapper(stripped_prev):
                return True
            if any(stripped_prev.startswith(m) for m in _EXCLUDED_HARD_PREFIXES):
                return True
            if stripped_prev.startswith(_CANARY_HOOK_MARKER):
                return True
            if stripped_prev.startswith("[REMOTE_AGENT_UNTRUSTED"):
                return True
            if not noise_v2 and any(m in raw_prev for m in _EXCLUDED_PREVIEW_MARKERS):
                return True
        return False

    def get_sessions(
        self,
        *,
        limit: int | None = 30,
        bot: str | None = None,
        source: str | None = None,
        q: str | None = None,
        project_id: str | None = None,
        per_project_limit: int | None = None,
    ) -> dict[str, Any]:
        safe_limit = max(1, min(200, 30 if limit is None else int(limit)))
        safe_per_proj = (
            max(1, min(100, int(per_project_limit)))
            if per_project_limit is not None and int(per_project_limit) > 0
            else None
        )
        proj_filter = _sanitize_slug(project_id or "", max_len=64) if project_id else ""
        q_low = (q or "").strip().lower()
        src_filter = (source or "all").strip().lower()
        bot_filter = bot_bus.normalize_handle(bot or "") if bot else ""

        worker_cids, child_runs_by_parent, child_counts_by_parent = self._collect_local_bus_lineage()
        tainted_cids = self._load_tainted_cids_ro()
        manual_renamed_cids = self._load_manual_session_renames_ro()
        origins_map = self._load_session_origins_ro()
        bridge_scopes = self._load_bridge_scopes_ro()
        bbw_group_ids = self._bbw_group_chat_ids()
        dev_group_ids = self._dev_group_chat_ids()
        allowed_projects = self.get_allowed_projects(include_merged=True)
        allowed_project_ids = {p["id"] for p in allowed_projects}
        meta_by_cid, meta_sorted = self._load_meta_conversations_ro()

        wt_by_cid: dict[str, dict[str, Any]] = {}
        try:
            reg_wts = bot_bus.load_studio_worktrees(str(self.bus_dir))
            for wt_id, wt_meta in reg_wts.items():
                if not isinstance(wt_meta, dict) or not wt_meta.get("active"):
                    continue
                wt_cid = str(wt_meta.get("cid") or "").strip()
                if not wt_cid:
                    continue
                pid_wt = str(wt_meta.get("project_id") or "").strip()
                if pid_wt:
                    proj_wt = self.resolve_allowed_project(pid_wt, include_merged=True)
                    if proj_wt and proj_wt.get("workdir"):
                        ok_d, _p, _sc, _e = bot_bus.resolve_studio_worktree_dir(proj_wt["workdir"], wt_id)
                        if not ok_d:
                            continue
                wt_by_cid[wt_cid] = bot_bus.sanitize_studio_worktree_meta(wt_meta)
        except Exception:
            pass

        kept_items: list[dict[str, Any]] = []
        seen_cids: set[str] = set()
        proj_counts: dict[str, int] = {}

        def _process_candidate(
            *,
            cid_s: str,
            upd_str: str,
            db_prev: str,
            meta_prev: str,
            ws_raw: Any,
            raw_pid: str,
            agent_name: str,
            db_source: str,
            db_group_id: str,
            meta_entry: dict[str, Any] | None,
            bot_hint: str,
        ) -> None:
            if cid_s in seen_cids or not studio_ipc.is_valid_cid(cid_s):
                return
            seen_cids.add(cid_s)

            if studio_ipc.is_excluded_session_meta(
                {"workspace_uris": ws_raw, "agent_name": agent_name}
            ):
                return
            if isinstance(meta_entry, dict) and studio_ipc.is_excluded_session_meta(meta_entry):
                return

            origin_info = self._effective_trusted_origin(
                cid_s,
                origins_map=origins_map,
                bridge_scopes=bridge_scopes,
                meta_entry=meta_entry,
                db_group_id=db_group_id,
                db_source=db_source,
            )

            # Fast pre-check before opening transcript file on disk
            if cid_s in worker_cids:
                return
            if session_titles.is_noise_filter_v2_enabled():
                if origin_info.get("session_kind") in _EXCLUDED_SESSION_KINDS:
                    return
                if _is_registered_test_workspace_uris(ws_raw):
                    return
                if db_prev.lstrip().startswith(_CANARY_HOOK_MARKER) or _is_fast_group_reply_wrapper(db_prev):
                    return

            t_info = self._inspect_session_transcript(cid_s)
            if self.is_session_excluded(
                cid_s,
                db_preview=db_prev,
                meta_preview=meta_prev,
                workspace_uris=ws_raw,
                worker_cids=worker_cids,
                origin_info=origin_info,
                transcript_info=t_info,
                transcript_inspected=True,
            ):
                return

            # Project projection (Scheme A) BEFORE project filter & pagination (S1, S7)
            eff_pid = str(
                self.project_session_membership(
                    cid_s,
                    raw_pid,
                    origin_info,
                    allowed_project_ids=allowed_project_ids,
                    bbw_group_ids=bbw_group_ids,
                )
            )
            bound_wt = wt_by_cid.get(cid_s)
            if not eff_pid and bound_wt is not None and bound_wt.get("project_id"):
                eff_pid = str(
                    self.project_session_membership(
                        cid_s,
                        str(bound_wt["project_id"]),
                        origin_info,
                        allowed_project_ids=allowed_project_ids,
                        bbw_group_ids=bbw_group_ids,
                    )
                )
            if proj_filter and eff_pid != proj_filter:
                return

            # Trusted source & badge (S6)
            is_tg_wrap = bool(
                (t_info and t_info.get("is_tg"))
                or _has_tg_source_marker(db_prev)
                or _has_tg_source_marker(meta_prev)
            )
            item_src, source_kind, source_label = self.resolve_session_source_badge(
                origin_info=origin_info,
                is_tg_wrapper=is_tg_wrap,
                bbw_group_ids=bbw_group_ids,
                dev_group_ids=dev_group_ids,
            )

            item_bot = bot_hint or (
                _sanitize_slug(meta_entry.get("bot") or "", max_len=64) if isinstance(meta_entry, dict) else ""
            )
            if src_filter not in ("", "all") and item_src != src_filter:
                return
            if bot_filter and item_bot and bot_bus.normalize_handle(item_bot) != bot_filter:
                return

            # Extract clean real human prompt (latest intent preferred -> fallback to DB/meta preview)
            raw_human = ""
            recent_turns: list[str] = []
            content_version = ""
            if t_info and t_info.get("human_prompt"):
                raw_human = str(t_info["human_prompt"])
                recent_turns = list(t_info.get("recent_human_turns") or [raw_human])
                content_version = str(t_info.get("content_version") or "")
            else:
                fallback_raw = db_prev or meta_prev
                if fallback_raw:
                    kind_fb, extracted_fb = _extract_real_human_prompt_from_turn(fallback_raw)
                    if kind_fb == "human" and extracted_fb:
                        raw_human = extracted_fb
                        recent_turns = [extracted_fb]
                        content_version = session_titles.compute_content_version(recent_turns)

            clean_preview = _sanitize_session_display_text(raw_human, max_len=160)
            intent_title = _sanitize_session_display_text(raw_human, max_len=80) if clean_preview else ""

            auto_title = ""
            is_tainted = (
                (cid_s in tainted_cids)
                or bool(t_info and t_info.get("is_tainted"))
                or ("[AGY_MEMORY_READONLY=1]" in db_prev)
                or ("[AGY_MEMORY_READONLY=1]" in meta_prev)
            )
            has_manual_rename = cid_s in manual_renamed_cids
            if content_version and recent_turns:
                auto_title = self.title_manager.lookup(
                    cid_s,
                    content_version=content_version,
                )
                if not auto_title and not has_manual_rename:
                    self.title_manager.enqueue_if_needed(
                        cid=cid_s,
                        human_turns=recent_turns,
                        content_version=content_version,
                        source_kind=source_kind,
                        is_tainted=is_tainted,
                        has_manual_rename=has_manual_rename,
                    )

            if auto_title:
                title = auto_title
                title_source = "auto"
            elif intent_title:
                title = intent_title
                title_source = "human_intent"
            else:
                title = cid_s[:12]
                title_source = "fallback"

            # Search strictly on sanitized & redacted display fields (zero raw/system-prompt side channel)
            if q_low and (
                q_low not in title.lower()
                and q_low not in clean_preview.lower()
                and q_low not in cid_s.lower()
                and q_low not in eff_pid.lower()
                and q_low not in source_label.lower()
            ):
                return

            sort_ts = self._parse_iso_epoch(upd_str)
            sess_item: dict[str, Any] = {
                "cid": cid_s,
                "title": title,
                "auto_title": auto_title,
                "title_source": title_source,
                "preview": clean_preview,
                "updated_at": upd_str,
                "project_id": eff_pid,
                "source": item_src,
                "source_kind": source_kind,
                "source_label": source_label,
                "bot": item_bot,
                "busy": studio_ipc.is_conversation_locked(self.bus_dir, cid_s),
                "_sort_ts": sort_ts,
            }
            if bound_wt is not None:
                sess_item["worktree"] = bound_wt
            c_count = child_counts_by_parent.get(cid_s, 0)
            if c_count > 0:
                sess_item["child_count"] = c_count
                sess_item["child_runs"] = child_runs_by_parent.get(cid_s, [])
            kept_items.append(sess_item)
            proj_counts[eff_pid] = proj_counts.get(eff_pid, 0) + 1

        # Bounded incremental SQLite scan (S7: filter & project BEFORE limit; never hard LIMIT 300)
        if self.summaries_db.is_file():
            try:
                conn = sqlite3.connect(f"file:{self.summaries_db}?mode=ro", uri=True, timeout=2.0)
                try:
                    cols = {
                        str(r[1]).lower()
                        for r in conn.execute("PRAGMA table_info(conversation_summaries)").fetchall()
                        if len(r) > 1
                    }
                    has_src = "source" in cols
                    has_gid = "group_id" in cols
                    sel_src = "source" if has_src else "'' AS source"
                    sel_gid = "group_id" if has_gid else "'' AS group_id"
                    offset = 0
                    scanned = 0
                    while scanned < _SESSION_SCAN_MAX_ROWS:
                        batch = conn.execute(
                            f"SELECT last_modified_time, conversation_id, preview, workspace_uris, project_id, agent_name, {sel_src}, {sel_gid} "
                            "FROM conversation_summaries "
                            "ORDER BY last_modified_time DESC, conversation_id DESC "
                            "LIMIT ? OFFSET ?",
                            (_SESSION_SCAN_BATCH_SIZE, offset),
                        ).fetchall()
                        if not batch:
                            break
                        offset += len(batch)
                        scanned += len(batch)
                        for upd, cid, preview, ws_raw, pid, agent_name, db_src, db_gid in batch:
                            cid_s = str(cid or "").strip()
                            m_ent = meta_by_cid.get(cid_s)
                            m_prev = ""
                            if isinstance(m_ent, dict):
                                ms = m_ent.get("summary") if isinstance(m_ent.get("summary"), dict) else {}
                                m_prev = str(ms.get("Preview") or "")
                            _process_candidate(
                                cid_s=cid_s,
                                upd_str=str(upd or ""),
                                db_prev=str(preview or ""),
                                meta_prev=m_prev,
                                ws_raw=ws_raw,
                                raw_pid=str(pid or ""),
                                agent_name=str(agent_name or ""),
                                db_source=str(db_src or ""),
                                db_group_id=str(db_gid or ""),
                                meta_entry=m_ent,
                                bot_hint="",
                            )
                        if len(batch) < _SESSION_SCAN_BATCH_SIZE:
                            break
                        # Stop early ONLY after sufficient scan headroom when non-per-project query already filled
                        if (
                            safe_per_proj is None
                            and not proj_filter
                            and not q_low
                            and len(kept_items) >= max(safe_limit * 2, 400)
                            and scanned >= 600
                        ):
                            break
                finally:
                    conn.close()
            except Exception:
                pass

        # Merge remaining entries from cached pre-sorted meta_file (bounded)
        meta_scanned = 0
        for _ts, cid_s, entry in meta_sorted:
            if meta_scanned >= _SESSION_SCAN_MAX_ROWS:
                break
            if cid_s in seen_cids:
                continue
            meta_scanned += 1
            s = entry.get("summary") if isinstance(entry.get("summary"), dict) else {}
            ws_val = s.get("WorkspaceURIs") or entry.get("workspace_uris")
            _process_candidate(
                cid_s=cid_s,
                upd_str=str(s.get("UpdatedAt") or entry.get("last_modified_time") or ""),
                db_prev="",
                meta_prev=str(s.get("Preview") or ""),
                ws_raw=ws_val,
                raw_pid=str(s.get("ProjectID") or ""),
                agent_name=str(s.get("AgentName") or entry.get("agent_name") or ""),
                db_source="",
                db_group_id="",
                meta_entry=entry,
                bot_hint=_sanitize_slug(entry.get("bot") or "", max_len=64),
            )
            if (
                safe_per_proj is None
                and not proj_filter
                and not q_low
                and len(kept_items) >= max(safe_limit * 2, 400)
                and meta_scanned >= 600
            ):
                break

        # Stable deterministic ordering: (sort_ts DESC, updated_at DESC, cid DESC)
        kept_items.sort(key=lambda x: (x.get("_sort_ts", 0.0), x["updated_at"], x["cid"]), reverse=True)

        if safe_per_proj is not None:
            balanced: list[dict[str, Any]] = []
            per_p_seen: dict[str, int] = {}
            for item in kept_items:
                p_key = item["project_id"] or "__unassigned__"
                cnt = per_p_seen.get(p_key, 0)
                if cnt >= safe_per_proj:
                    continue
                per_p_seen[p_key] = cnt + 1
                balanced.append(item)
                if len(balanced) >= safe_limit:
                    break
            final_slice = balanced
        else:
            final_slice = kept_items[:safe_limit]

        for it in kept_items:
            it.pop("_sort_ts", None)

        return {
            "ok": True,
            "total": len(kept_items),
            "sessions": final_slice,
        }

    def get_session_messages(
        self,
        cid: str,
        *,
        limit: int | None = 40,
        before: int | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Read paginated transcript messages via bounded reverse seek (NEVER full-file readlines)."""
        ok_cid, err_cid, sc_cid = studio_ipc.validate_resume_cid(
            cid,
            summaries_db=self.summaries_db,
            meta_file=self.meta_file,
        )
        if not ok_cid:
            return sc_cid, {"ok": False, "error": err_cid, "source": "studio_api"}

        safe_limit = max(1, min(100, 40 if limit is None else int(limit)))
        resolved_t = self._resolve_safe_transcript_path(cid, filenames=("transcript.jsonl",))
        if resolved_t is None:
            return 404, {"ok": False, "error": "会话记录不存在", "source": "studio_api"}
        tpath, _fname, t_stat = resolved_t

        file_size = t_stat.st_size
        end_pos = file_size if (before is None or before <= 0 or before > file_size) else int(before)

        collected: list[tuple[int, dict[str, Any]]] = []
        scanned_bytes = 0
        pos = end_pos
        carry = b""

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(tpath, flags)
        except OSError:
            return 404, {"ok": False, "error": "会话记录不存在", "source": "studio_api"}
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                os.close(fd)
                return 404, {"ok": False, "error": "会话记录不存在", "source": "studio_api"}
            file_size = fst.st_size
            end_pos = file_size if (before is None or before <= 0 or before > file_size) else int(before)
            pos = end_pos
            fh_cm = os.fdopen(fd, "rb")
            fd = -1
        except Exception:
            if fd >= 0:
                os.close(fd)
            raise

        with fh_cm as fh:
            while pos > 0 and len(collected) < safe_limit and scanned_bytes < MAX_TRANSCRIPT_SCAN_BYTES:
                read_size = min(_TRANSCRIPT_CHUNK_BYTES, pos)
                pos -= read_size
                fh.seek(pos)
                block = fh.read(read_size)
                scanned_bytes += len(block)
                buf = block + carry
                lines = buf.split(b"\n")
                if pos > 0:
                    carry = lines[0]
                    lines = lines[1:]
                else:
                    carry = b""

                # Compute exact byte start offsets for each line in reverse order
                cursor_off = pos + len(carry) + (1 if pos > 0 else 0)
                line_spans: list[tuple[int, bytes]] = []
                for ln in lines:
                    line_spans.append((cursor_off, ln))
                    cursor_off += len(ln) + 1

                for line_off, raw_ln in reversed(line_spans):
                    if not raw_ln.strip():
                        continue
                    try:
                        obj = json.loads(raw_ln.decode("utf-8", errors="replace"))
                    except Exception:
                        continue
                    if not isinstance(obj, dict):
                        continue
                    msg = self._parse_transcript_message(obj, line_off)
                    if msg is not None:
                        collected.append((line_off, msg))
                        if len(collected) >= safe_limit:
                            break

        collected.reverse()
        messages = [m for _off, m in collected]
        oldest_off = collected[0][0] if collected else 0
        has_more = bool(collected and oldest_off > 0)
        return 200, {
            "ok": True,
            "cid": cid,
            "messages": messages,
            "has_more": has_more,
            "next_before": oldest_off if has_more else None,
            "total_returned": len(messages),
        }

    @staticmethod
    def _parse_transcript_message(obj: dict[str, Any], byte_offset: int) -> dict[str, Any] | None:
        step_type = str(obj.get("type") or "")
        if step_type == "USER_INPUT":
            raw_content = str(obj.get("content") or "")
            stripped_content, parsed_atts, parsed_ctx = extract_message_attachments(raw_content)
            redacted = redact_secrets_only(stripped_content)
            if (
                parsed_atts
                or parsed_ctx
                or _ATT_BLOCK_HEADER in raw_content
                or _CTX_BLOCK_HEADER in raw_content
            ):
                redacted = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", redacted)
            content, truncated = truncate_utf8_bytes(redacted, MAX_MESSAGE_BYTES)
            out_u: dict[str, Any] = {
                "id": f"step-{obj.get('step_index', byte_offset)}",
                "role": "user",
                "content": content,
                "truncated": truncated,
                "created_at": str(obj.get("created_at") or ""),
                "byte_offset": byte_offset,
            }
            if parsed_atts:
                out_u["attachments"] = parsed_atts
            if parsed_ctx:
                out_u["context_files"] = parsed_ctx
            return out_u
        if step_type == "PLANNER_RESPONSE":
            raw_content = str(obj.get("content") or "")
            raw_thinking = str(obj.get("thinking") or "")
            raw_tools = obj.get("tool_calls") if isinstance(obj.get("tool_calls"), list) else []
            if not raw_content.strip() and not raw_thinking.strip() and not raw_tools:
                return None
            red_content = redact_secrets_only(raw_content)
            content, truncated_c = truncate_utf8_bytes(red_content, MAX_MESSAGE_BYTES)
            red_thinking = redact_secrets_only(raw_thinking)
            thinking, truncated_t = truncate_utf8_bytes(red_thinking, MAX_MESSAGE_BYTES)
            safe_tools: list[dict[str, Any]] = []
            for tc in raw_tools[:20]:
                if not isinstance(tc, dict):
                    continue
                tname = _sanitize_slug(tc.get("name") or tc.get("tool_name") or "tool", max_len=64)
                safe_tools.append({"name": tname})
            return {
                "id": f"step-{obj.get('step_index', byte_offset)}",
                "role": "assistant",
                "content": content,
                "thinking": thinking,
                "tool_calls": safe_tools,
                "status": _sanitize_slug(obj.get("status") or "DONE", max_len=24),
                "truncated": bool(truncated_c or truncated_t),
                "created_at": str(obj.get("created_at") or ""),
                "byte_offset": byte_offset,
            }
        return None

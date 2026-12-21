#!/usr/bin/env python3
"""Shared bounded async Chinese session title summarizer, cache & text cleaner.

Standalone-capable pure module residing in `bridge/` so both `agy-tg-bridge`
(deployed flat into `~/agy-tg-bridge/`) and `studio/` share a single source of
truth with zero `ImportError` risk and zero cross-process cache corruption.

Design invariants:
- Auto titles live strictly SEPARATE from `studio_workbench_state.json`
  (`sessionRenames`). Manual renames ALWAYS win in display and never enqueue LLM.
- Lookups (`lookup`) and session rendering are strictly non-blocking; they NEVER
  wait on a model HTTP call.
- Cross-process cache safety: `O_NOFOLLOW`, `0o700`/`0o600`, exclusive `flock`,
  disk reload-and-merge before atomic `O_EXCL` temp + `fsync` + `os.replace`, so
  concurrent Bridge and Studio writers never overwrite each other's new titles.
- Privacy & security gate: tool-free, zero memory writes, minimal redacted input
  only, never sends unauthorized private DM, tainted, or redacted content.
"""

from __future__ import annotations

from collections import OrderedDict
import concurrent.futures
import datetime
import fcntl
import hashlib
import json
import logging
import os
from pathlib import Path
import queue
import re
import secrets
import stat
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

try:
    import stream_redaction
except ImportError:
    from bridge import stream_redaction

log = logging.getLogger("agy-studio.session_titles")

SANITIZE_VERSION = "w2-v1"

DEFAULT_CACHE_MAX_ENTRIES = 2000
DEFAULT_DEBOUNCE_SEC = 2.0
DEFAULT_MAX_CONCURRENCY = 2
DEFAULT_CALL_TIMEOUT_SEC = 10.0
DEFAULT_MAX_RETRIES = 2
DEFAULT_RETRY_BACKOFF_SEC = 30.0
DEFAULT_MAX_DAILY_CALLS = 200
DEFAULT_MAX_DAILY_TOKENS = 100_000
DEFAULT_MAX_INPUT_CHARS = 500
DEFAULT_MAX_TITLE_CHARS = 18
DEFAULT_MIN_TITLE_CHARS = 4
DEFAULT_MAX_QUEUE_SIZE = 256

_MAX_CACHE_FILE_BYTES = 2 * 1024 * 1024
_BUS_JOB_FILE_MAX_BYTES = 256 * 1024
_TRANSCRIPT_MAX_FILE_BYTES = 2 * 1024 * 1024
_TRANSCRIPT_TAIL_BYTES = 512 * 1024
_TRANSCRIPT_MAX_LINE_BYTES = 256 * 1024
_TRANSCRIPT_MAX_LINES = 400
_TRANSCRIPT_TAIL_MAX_LINES = 500
_TRANSCRIPT_MAX_USER_TURNS = 16
_TRANSCRIPT_CHUNK_BYTES = 64 * 1024

_VALID_CID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{7,127}$")

# Only explicitly verified non-private sources may be sent when private DM summarization is disabled.
_TRUSTED_PUBLIC_SOURCE_KINDS: frozenset[str] = frozenset({
    "tg_bbw_group",
    "tg_dev_group",
    "web",
})

EXCLUDED_SESSION_KINDS: frozenset[str] = frozenset({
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

CANARY_HOOK_MARKER = "This is an automated local PreToolUse hook regression test"
_EXCLUDED_HARD_PREFIXES: tuple[str, ...] = (
    "[ACB_TEAM_DELEGATION",
    "[ACB_SCHEDULED_TASK",
    "[ACB_SCHEDULED_HANDOFF",
)
_EXCLUDED_NOISE_SUBSTRINGS: tuple[str, ...] = (
    "[ACB_TEAM_DELEGATION",
    "[ACB_SCHEDULED_TASK",
    "[ACB_SCHEDULED_HANDOFF",
    "[REMOTE_AGENT_UNTRUSTED",
    CANARY_HOOK_MARKER,
    "hooks_agy_canary",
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
    r"stop|cancel|abort|sync|reload|models?|mode|effort|project|projects|bots|roster|jobs|schedules?|sessions?)"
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
_LEADING_MENTION_RE = re.compile(r"^(?:@[A-Za-z0-9_]{3,64}\s+)+")
_FENCED_CODE_RE = re.compile(r"```[\s\S]*?```")
_INLINE_CODE_WRAP_RE = re.compile(r"`([^`]{1,80})`")
_SYSTEM_XML_BLOCK_TAGS: tuple[str, ...] = (
    "ADDITIONAL_METADATA",
    "USER_SETTINGS_CHANGE",
    "SYSTEM_MESSAGE",
    "ENVIRONMENT_CONTEXT",
)
_ATT_BLOCK_HEADER = "[已附加文件]"
_CTX_BLOCK_HEADER = "[已引用工作区文件]"
_ATT_HINT_PREFIXES = (
    "以下文件已随本条消息附加",
    "以下工作区文件已被用户引用",
    "注意：",
)

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_HTML_TAG_RE = re.compile(r"<[^>]{0,120}>")
_TG_AND_ID_RE = re.compile(r"(?<![A-Za-z0-9_.-])(?:-100\d{8,13}|-\d{9,13}|\d{8,15})(?![A-Za-z0-9_.-])")
_TG_SUPERGROUP_LITERAL_RE = re.compile(r"(?<![A-Za-z0-9_.-])-100\d{8,13}(?![A-Za-z0-9_.-])")
_MIRROR_INTERNAL_REF_RE = re.compile(
    r"(?:\bteam_mirror:[A-Za-z0-9._:-]+|\bchat_id=-?\d{5,15}\b|\bmessage_thread_id=\d+\b)",
    re.IGNORECASE,
)
_ABS_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[\{\"'=:;,]))"
    r"(?:/(?!/)[A-Za-z0-9._-]+(?:/[^\s,'\"`<>)\]}]+)+|~(?:/[^\s,'\"`<>)\]}]+)+|[A-Za-z]:(?:\\|/)[^\s,'\"`<>)\]}]+)"
)
_SENSITIVE_HOST_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[\{\"'`=:;,+\-]))"
    r"(?:(?i:file):///(?:home|Users|root|etc|var|tmp|opt|srv|proc|run|mnt|media|data|private|secrets)/[^\s,'\"`<>)\]}]+"
    r"|/(?:home|Users|root|etc|var|tmp|opt|srv|proc|run|mnt|media|data|private|secrets)/[^\s,'\"`<>)\]}]+"
    r"|~/[^\s,'\"`<>)\]}]+"
    r"|[A-Za-z]:[\\/][^\s,'\"`<>)\]}]+"
    r"|[^\s(\[\{\"'`=:;,<>)\]}+\-]+\.sock\b)"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]}]+", re.IGNORECASE)
_QUOTE_WRAP_RE = re.compile(r"^[`\"'「『【《（(\s]+|[`\"'」』】》）)\s。.！!？?：:]+$")


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in ("0", "false", "off", "no"):
        return False
    if raw in ("1", "true", "on", "yes"):
        return True
    return default


def is_unify_bbw_project_enabled() -> bool:
    return _env_bool("AGY_STUDIO_UNIFY_BBW_PROJECT", True)


def is_noise_filter_v2_enabled() -> bool:
    return _env_bool("AGY_STUDIO_SESSION_NOISE_FILTER", True)


def is_stable_project_sort_enabled() -> bool:
    return _env_bool("AGY_STUDIO_STABLE_PROJECT_SORT", True)


def is_auto_session_titles_enabled(*, isolated_mode: bool = False, has_custom_summarizer: bool = False) -> bool:
    raw = os.environ.get("AGY_STUDIO_AUTO_SESSION_TITLES", "").strip().lower()
    if raw in ("0", "false", "off", "no"):
        return False
    if raw in ("1", "true", "on", "yes"):
        return True
    if has_custom_summarizer:
        return True
    return not isolated_mode


def is_auto_title_private_allowed() -> bool:
    return _env_bool("AGY_STUDIO_AUTO_TITLE_ALLOW_PRIVATE", False)


def compute_content_version(turns: list[str], *, fallback_text: str = "") -> str:
    """Compute stable deterministic version hash for sanitized human turns."""
    h = hashlib.sha256()
    if turns:
        for t in turns[-4:]:
            h.update(t.encode("utf-8", errors="replace"))
            h.update(b"\x1e")
    elif fallback_text:
        h.update(fallback_text.encode("utf-8", errors="replace"))
    return h.hexdigest()[:16]


def sanitize_title_input_text(turns: list[str], *, max_chars: int = DEFAULT_MAX_INPUT_CHARS) -> tuple[str, bool]:
    """Minimize & redact human intent turns for summarizer input.

    Returns `(clean_text, had_redaction)`.
    """
    cleaned_parts: list[str] = []
    had_redaction = False
    for raw in turns[-4:]:
        s = str(raw or "").strip()
        if not s:
            continue
        red = stream_redaction.redact_secrets_only(s)
        red = _URL_RE.sub("[URL]", red)
        red = _EMAIL_RE.sub("[EMAIL]", red)
        red = _ABS_PATH_RE.sub("[PATH]", red)
        red = _TG_AND_ID_RE.sub("[ID]", red)
        red = _CTRL_RE.sub(" ", red)
        red = re.sub(r"\s+", " ", red).strip()
        if "[REDACTED" in red:
            had_redaction = True
        if red:
            cleaned_parts.append(red)
    joined = "\n".join(cleaned_parts).strip()
    if len(joined) > max_chars:
        joined = joined[:max_chars].rstrip()
    return joined, had_redaction


def sanitize_generated_title(raw: Any, *, max_chars: int = DEFAULT_MAX_TITLE_CHARS) -> str:
    """Normalize and validate an auto-generated Chinese title into safe plain text."""
    if not isinstance(raw, str):
        return ""
    s = raw.strip()
    if not s:
        return ""
    for line in s.splitlines():
        cand = line.strip()
        if cand:
            s = cand
            break
    s = re.sub(r"^(?:标题|主题|摘要)\s*[:：]\s*", "", s)
    s = re.sub(r"^[#*\-•\d.\s]+", "", s).strip()
    s = _HTML_TAG_RE.sub("", s)
    s = _CTRL_RE.sub(" ", s)
    s = re.sub(r"\s+", " ", s).strip()
    for _ in range(3):
        nxt = _QUOTE_WRAP_RE.sub("", s).strip()
        if nxt == s:
            break
        s = nxt
    s = stream_redaction.redact_secrets_only(s)
    s = _URL_RE.sub("[REDACTED]", s)
    s = _EMAIL_RE.sub("[REDACTED]", s)
    s = _ABS_PATH_RE.sub("[REDACTED]", s)
    s = _TG_AND_ID_RE.sub("[REDACTED]", s)
    if not s or "[REDACTED" in s:
        return ""
    if len(s) > max_chars:
        s = s[:max_chars].rstrip()
    if len(s) < DEFAULT_MIN_TITLE_CHARS:
        return ""
    return s


def sanitize_tg_display_text(raw: Any, *, max_len: int = 60) -> str:
    """Redact secrets, TG supergroup IDs, mirror internal refs, and host paths; single-line."""
    txt = stream_redaction.redact_secrets_only(raw)
    if txt:
        txt = _TG_SUPERGROUP_LITERAL_RE.sub("[REDACTED]", txt)
        txt = _MIRROR_INTERNAL_REF_RE.sub("[REDACTED]", txt)
        txt = _SENSITIVE_HOST_PATH_RE.sub("[REDACTED]", txt)
        txt = _CTRL_RE.sub(" ", txt)
        txt = re.sub(r"\s+", " ", txt).strip()
    if max_len > 0 and len(txt) > max_len:
        if max_len > 1:
            txt = txt[: max_len - 1].rstrip() + "…"
        else:
            txt = txt[:max_len]
    return txt


# ---------------------------------------------------------------------------
# Shared noise filtering, human-intent extraction & symlink-safe RO readers
# ---------------------------------------------------------------------------


def _has_tg_source_marker(raw: str) -> bool:
    if not raw:
        return False
    return ("[TG" in raw) or ("[群聊近期上下文" in raw)


def is_fast_group_reply_wrapper(text: str) -> bool:
    s = str(text or "").lstrip()
    if not s.startswith("[ACB_FAST_GROUP_CHAT"):
        return False
    return any(m in s[:800] for m in _FAST_GROUP_PREAMBLE_MARKERS)


def is_registered_test_workspace_uris(ws_raw: Any) -> bool:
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
        if (
            stripped.startswith("[BRIDGE_NOTICE]")
            or stripped.startswith("[TG")
            or stripped.startswith("[ACB_")
            or stripped.startswith("[REMOTE_AGENT_UNTRUSTED")
            or stripped.startswith("当前群消息")
        ):
            break
        has_later_entry = any(_GROUP_HISTORY_ENTRY_LINE_RE.match(lines[j].strip()) for j in range(idx + 1, len(lines)))
        if has_later_entry:
            last_hist_idx = idx
        else:
            break
    rem = "\n".join(lines[last_hist_idx + 1 :]).strip()
    if not rem:
        return "", True
    return rem, False


def _unwrap_user_request_tags(text: str) -> str:
    s = text.strip()
    if s.startswith("<USER_REQUEST>"):
        s = s[len("<USER_REQUEST>") :]
        end_idx = s.rfind("</USER_REQUEST>")
        if end_idx >= 0:
            s = s[:end_idx] + s[end_idx + len("</USER_REQUEST>") :]
        return s.strip()
    return s


def _strip_profile_and_outer_wrappers(raw_text: str) -> str:
    s = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    s, xml_unparseable = _strip_xml_system_blocks(s)
    if xml_unparseable:
        return ""
    for _ in range(12):
        prev = s
        s = _unwrap_user_request_tags(s).lstrip()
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


def extract_real_human_prompt_from_turn(raw_text: str) -> tuple[str, str]:
    """Classify a single USER_INPUT turn or DB preview and extract clean human prompt text."""
    raw = str(raw_text or "").replace("\r\n", "\n").replace("\r", "\n")
    raw_stripped = raw.lstrip()
    if (
        raw_stripped.startswith(CANARY_HOOK_MARKER)
        or "hooks_agy_canary" in raw_stripped[:400]
        or (raw_stripped.startswith("<USER_REQUEST>") and CANARY_HOOK_MARKER in raw_stripped[:400])
    ):
        return "canary", ""

    core = _strip_profile_and_outer_wrappers(raw)
    if not core:
        return "control", ""

    for prefix in _EXCLUDED_HARD_PREFIXES:
        if core.startswith(prefix):
            return "hard_excluded", ""

    if is_fast_group_reply_wrapper(core):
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
        s = _unwrap_user_request_tags(s).lstrip()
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
        if is_fast_group_reply_wrapper(s):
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
    if re.match(
        r"^<(?:ADDITIONAL_METADATA|USER_SETTINGS_CHANGE|SYSTEM_MESSAGE|ENVIRONMENT_CONTEXT|USER_REQUEST)\b",
        s,
        re.IGNORECASE,
    ):
        return "control", ""

    stripped_att = _strip_attachment_and_context_blocks(s)
    cleaned = stripped_att.strip()
    if not cleaned:
        return "control", ""
    if "\n" not in cleaned and _CONTROL_SLASH_CMD_RE.match(cleaned):
        return "control", ""
    return "human", cleaned


_LOW_INFO_REPLY_TOKENS: frozenset[str] = frozenset({
    "继续", "修", "修吧", "好的", "好", "好吧", "好呀", "好啊", "好哒", "好了",
    "嗯", "嗯嗯", "行", "行吧", "收到", "可以", "对", "对的", "是的", "是",
    "没问题", "知道了", "明白", "明白了", "了解", "谢谢", "感谢",
    "开始", "执行", "改", "做", "走", "发", "推", "试", "试试", "看看",
    "ok", "okay", "yes", "yep", "yeah", "yup", "no", "nope", "sure",
    "fine", "good", "done", "go", "run", "fix", "continue", "next", "thx", "thanks",
})
_LOW_INFO_PUNCT_RE = re.compile(r"[\s`\"'「『【《（()）《》】』」。，、！？!?,.:;：；~～…·\-—_]+")
_TAINT_TURN_MARKERS: tuple[str, ...] = (
    "[AGY_MEMORY_READONLY=1]",
    "[REMOTE_AGENT_UNTRUSTED",
)


def _turn_has_taint_marker(raw_turn: str) -> bool:
    return any(marker in raw_turn for marker in _TAINT_TURN_MARKERS)


def is_low_info_reply(text: str, *, min_len: int = DEFAULT_MIN_TITLE_CHARS) -> bool:
    """Return True if a cleaned human message is too brief or generic to serve as a session title."""
    cleaned = clean_human_intent_title(text, max_len=80)
    if not cleaned:
        return True
    compact = _LOW_INFO_PUNCT_RE.sub("", cleaned).lower()
    if not compact:
        return True
    if compact in _LOW_INFO_REPLY_TOKENS:
        return True
    return len(compact) < max(1, int(min_len))


def pick_fallback_intent_title(
    raw_human: str,
    *,
    recent_human_turns: list[str] | None = None,
    first_human_prompt: str = "",
    max_len: int = 36,
) -> str:
    """Pick the best non-generic fallback display title from human turns.

    Priority:
    1. Substantive `raw_human`.
    2. Newest-to-oldest substantive turn from `recent_human_turns`.
    3. Substantive `first_human_prompt`.
    4. Cleaned `raw_human` (or `first_human_prompt`) as last resort.
    """
    primary = clean_human_intent_title(raw_human, max_len=max_len) if raw_human else ""
    if primary and not is_low_info_reply(raw_human):
        return primary

    if recent_human_turns:
        for turn in reversed(recent_human_turns):
            cand = clean_human_intent_title(turn, max_len=max_len)
            if cand and not is_low_info_reply(turn):
                return cand

    first_clean = clean_human_intent_title(first_human_prompt, max_len=max_len) if first_human_prompt else ""
    if first_clean and not is_low_info_reply(first_human_prompt):
        return first_clean

    return primary or first_clean


def build_summary_human_turns(
    recent_human_turns: list[str] | None,
    *,
    first_human_prompt: str = "",
    max_recent: int = 3,
) -> list[str]:
    """Assemble LLM summarizer turns with `first_human_prompt` anchored first when distinct."""
    recent = [str(t).strip() for t in (recent_human_turns or []) if str(t or "").strip()]
    if max_recent > 0 and len(recent) > max_recent:
        recent = recent[-max_recent:]
    anchor = str(first_human_prompt or "").strip()
    if anchor and anchor not in recent:
        return [anchor, *recent]
    return recent if recent else ([anchor] if anchor else [])


def clean_human_intent_title(raw_human: str, *, max_len: int = 36) -> str:
    """Turn extracted human prompt into a concise, safe, code-noise-free display title."""
    s = str(raw_human or "").replace("\r\n", "\n").replace("\r", "\n").strip()
    if not s:
        return ""
    s = _FENCED_CODE_RE.sub(" ", s)
    s = _INLINE_CODE_WRAP_RE.sub(r"\1", s)
    s = _LEADING_MENTION_RE.sub("", s).strip()
    # Pick first meaningful non-empty line without system header markers
    picked = ""
    for line in s.splitlines():
        cand = _LEADING_MENTION_RE.sub("", line.strip()).strip()
        if not cand:
            continue
        if cand.startswith(("[ACB_", "[群聊近期上下文", "[REMOTE_AGENT_UNTRUSTED", "[AGY_MEMORY_READONLY")):
            continue
        picked = cand
        break
    if not picked:
        return ""
    # Strip trailing unclosed fenced code opener if present
    if "```" in picked:
        picked = picked.split("```", 1)[0].strip()
    if not picked:
        return ""
    return sanitize_tg_display_text(picked, max_len=max_len)


def is_noise_preview(raw_preview: str) -> bool:
    """Return True if a raw DB/meta preview represents an internal/system/canary/delegation turn."""
    raw = str(raw_preview or "")
    if not raw.strip():
        return False
    stripped = raw.lstrip()
    if is_fast_group_reply_wrapper(stripped):
        return True
    if any(marker in raw for marker in _EXCLUDED_NOISE_SUBSTRINGS):
        return True
    if _WORKER_ROLE_PROFILE_RE.search(raw[:600]):
        kind, extracted = extract_real_human_prompt_from_turn(raw)
        if kind != "human" or not extracted:
            return True
    if any(
        stripped.startswith(p)
        for p in ("[ACB_BOT_PROFILE", "[ACB_COORDINATOR_ROLE", "[群聊近期上下文", "[ACB_TEAM_DELEGATION", "[ACB_SCHEDULED_TASK")
    ):
        kind, extracted = extract_real_human_prompt_from_turn(raw)
        if kind in ("canary", "hard_excluded", "remote_untrusted", "remote_batch_done", "fast_group_reply"):
            return True
        if kind != "human" or not extracted:
            return True
    return False


def _is_regular_no_symlink(path: Path, *, max_bytes: int = _MAX_CACHE_FILE_BYTES) -> os.stat_result | None:
    try:
        if path.parent.is_symlink():
            return None
        st = os.lstat(str(path))
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size < 0 or st.st_size > max_bytes:
            return None
        return st
    except OSError:
        return None


def load_manual_session_renames_ro(workbench_state_file: Path | str | None = None) -> dict[str, str]:
    """Read-only, symlink-safe loader for `sessionRenames` from `studio_workbench_state.json`."""
    if workbench_state_file is None:
        env_val = os.environ.get("AGY_STUDIO_WORKBENCH_STATE_FILE", "").strip()
        wb_path = (
            Path(env_val).expanduser()
            if env_val
            else (Path.home() / ".config" / "agy-tg-bridge" / "studio_workbench_state.json")
        )
    else:
        wb_path = Path(workbench_state_file).expanduser()

    st = _is_regular_no_symlink(wb_path, max_bytes=_MAX_CACHE_FILE_BYTES)
    if st is None:
        return {}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(wb_path), flags)
    except OSError:
        return {}
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > _MAX_CACHE_FILE_BYTES:
            return {}
        with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
            fd = -1
            doc = json.load(fh)
    except Exception:
        return {}
    finally:
        if fd >= 0:
            os.close(fd)
    state_obj = doc.get("state") if (isinstance(doc, dict) and isinstance(doc.get("state"), dict)) else doc
    renames_raw = state_obj.get("sessionRenames") if isinstance(state_obj, dict) else None
    out: dict[str, str] = {}
    if isinstance(renames_raw, dict):
        for k, v in renames_raw.items():
            if isinstance(k, str) and isinstance(v, str):
                ck = k.strip()
                cv = sanitize_tg_display_text(v, max_len=60)
                if ck and cv:
                    out[ck] = cv
    return out


def collect_bus_worker_cids_ro(bus_dir: Path | str | None) -> set[str]:
    """Read-only, symlink-safe scan of `bus_dir/jobs/*.json` returning registered `worker_cid`s."""
    worker_cids: set[str] = set()
    if not bus_dir:
        return worker_cids
    jobs_dir = Path(bus_dir) / "jobs"
    try:
        if jobs_dir.parent.is_symlink():
            return worker_cids
        st_dir = os.lstat(str(jobs_dir))
        if stat.S_ISLNK(st_dir.st_mode) or not stat.S_ISDIR(st_dir.st_mode):
            return worker_cids
    except OSError:
        return worker_cids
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
                    if wcid_raw and _VALID_CID_RE.fullmatch(wcid_raw):
                        worker_cids.add(wcid_raw)
                except (OSError, ValueError, TypeError):
                    continue
    except OSError:
        pass
    return worker_cids


def _resolve_safe_transcript_path_ro(brain_root: Path | str, cid: str) -> Path | None:
    if not brain_root or not cid or not _VALID_CID_RE.fullmatch(cid):
        return None
    root = Path(brain_root)
    try:
        if not root.is_dir() or root.is_symlink():
            return None
        root_real = os.path.realpath(str(root))
        for fname in ("transcript_full.jsonl", "transcript.jsonl"):
            cand = root / cid / ".system_generated" / "logs" / fname
            parts_to_check = (
                root / cid,
                root / cid / ".system_generated",
                root / cid / ".system_generated" / "logs",
                cand,
            )
            if any(p.is_symlink() for p in parts_to_check):
                continue
            try:
                st = os.lstat(str(cand))
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                continue
            cand_real = os.path.realpath(str(cand))
            if not cand_real.startswith(root_real.rstrip(os.sep) + os.sep):
                continue
            return cand
    except OSError:
        return None
    return None


def inspect_session_transcript_ro(brain_root: Path | str, cid: str) -> dict[str, Any] | None:
    """Bounded, symlink/FIFO-safe single-open inspector for `transcript_full.jsonl` / `transcript.jsonl`."""
    tpath = _resolve_safe_transcript_path_ro(brain_root, cid)
    if tpath is None:
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(tpath), flags)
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
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            buf = bytearray()
            oversized_line = False
            eof = False
            chunk = b""
            start = 0
            while (
                not eof
                and bytes_read < _TRANSCRIPT_MAX_FILE_BYTES
                and lines_scanned < _TRANSCRIPT_MAX_LINES
                and len(head_user_turns) < _TRANSCRIPT_MAX_USER_TURNS
            ):
                to_read = min(_TRANSCRIPT_CHUNK_BYTES, _TRANSCRIPT_MAX_FILE_BYTES - bytes_read)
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
                            if len(buf) + len(seg) > _TRANSCRIPT_MAX_LINE_BYTES:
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
                    elif len(buf) + len(seg) <= _TRANSCRIPT_MAX_LINE_BYTES:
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
                                if t_type == "USER_INPUT":
                                    head_user_turns.append(t_content)
                                elif t_type:
                                    non_user_lines += 1
                    else:
                        buf.clear()
                    if lines_scanned >= _TRANSCRIPT_MAX_LINES or len(head_user_turns) >= _TRANSCRIPT_MAX_USER_TURNS:
                        break

            if (
                eof
                and buf
                and not oversized_line
                and lines_scanned < _TRANSCRIPT_MAX_LINES
                and len(head_user_turns) < _TRANSCRIPT_MAX_USER_TURNS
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
                        if t_type == "USER_INPUT":
                            head_user_turns.append(t_content)
                        elif t_type:
                            non_user_lines += 1

            head_stop_offset = bytes_read - max(0, len(chunk) - start)
            if fst.st_size > head_stop_offset and not eof:
                tail_start = max(head_stop_offset, fst.st_size - _TRANSCRIPT_TAIL_BYTES)
                fh.seek(tail_start)
                tail_raw = fh.read(_TRANSCRIPT_TAIL_BYTES)
                if tail_start > head_stop_offset:
                    first_nl = tail_raw.find(b"\n")
                    tail_raw = tail_raw[first_nl + 1 :] if first_nl >= 0 else b""
                if tail_raw:
                    tail_lines = tail_raw.splitlines()
                    if len(tail_lines) > _TRANSCRIPT_TAIL_MAX_LINES:
                        tail_lines = tail_lines[-_TRANSCRIPT_TAIL_MAX_LINES:]
                    for raw_line in tail_lines:
                        if len(raw_line) > _TRANSCRIPT_MAX_LINE_BYTES or not raw_line.strip():
                            continue
                        try:
                            obj = json.loads(raw_line.decode("utf-8", errors="replace"))
                        except Exception:
                            obj = None
                        if isinstance(obj, dict):
                            t_content = str(obj.get("content") or "")
                            if str(obj.get("type") or "") == "USER_INPUT":
                                tail_user_turns.append(t_content)
                    if len(tail_user_turns) > _TRANSCRIPT_MAX_USER_TURNS:
                        tail_user_turns = tail_user_turns[-_TRANSCRIPT_MAX_USER_TURNS:]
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
        kind, extracted = extract_real_human_prompt_from_turn(raw_turn)
        if idx == 0:
            first_kind = kind
        if kind == "canary":
            excluded = True
            break
        if idx == 0 and kind in ("hard_excluded", "remote_untrusted", "fast_group_reply"):
            excluded = True
            break
        if kind == "human" and extracted:
            if _turn_has_taint_marker(raw_turn):
                has_memory_readonly = True
            if not first_human_prompt:
                first_human_prompt = extracted
            latest_human_prompt = extracted
            recent_human_turns.append(extracted)
        elif kind not in ("control", "remote_batch_done") and _turn_has_taint_marker(raw_turn):
            has_memory_readonly = True

    if not excluded and tail_user_turns:
        tail_human_turns: list[str] = []
        for raw_turn in tail_user_turns:
            kind, extracted = extract_real_human_prompt_from_turn(raw_turn)
            if kind == "canary":
                excluded = True
                break
            if kind == "human" and extracted:
                if _turn_has_taint_marker(raw_turn):
                    has_memory_readonly = True
                tail_human_turns.append(extracted)
            elif kind not in ("control", "remote_batch_done") and _turn_has_taint_marker(raw_turn):
                has_memory_readonly = True
        if tail_human_turns:
            latest_human_prompt = tail_human_turns[-1]
            recent_human_turns = tail_human_turns[-3:]

    recent_human_turns = recent_human_turns[-3:]
    human_prompt = latest_human_prompt or first_human_prompt
    summary_human_turns = build_summary_human_turns(
        recent_human_turns, first_human_prompt=first_human_prompt
    )

    if not excluded:
        if first_kind == "remote_batch_done" and not human_prompt:
            excluded = True
        elif has_worker_profile and not human_prompt:
            excluded = True
        elif (len(head_user_turns) > 0 or len(tail_user_turns) > 0) and not human_prompt:
            excluded = True
        elif len(head_user_turns) == 0 and not human_prompt and non_user_lines > 0:
            excluded = True

    return {
        "user_turns_seen": len(head_user_turns) + len(tail_user_turns),
        "has_system_shell_only": (len(head_user_turns) == 0 and not human_prompt and non_user_lines > 0),
        "excluded": excluded,
        "human_prompt": human_prompt,
        "first_human_prompt": first_human_prompt,
        "recent_human_turns": recent_human_turns,
        "content_version": compute_content_version(summary_human_turns, fallback_text=human_prompt),
        "is_tg": is_tg,
        "has_worker_profile": has_worker_profile,
        "is_tainted": has_memory_readonly,
    }


def _default_cache_path() -> Path:
    env_p = os.environ.get("AGY_STUDIO_TITLE_CACHE_FILE", "").strip()
    if env_p:
        return Path(env_p).expanduser()
    return Path.home() / ".config" / "agy-tg-bridge" / "studio_session_titles.json"


def _utc_day_str() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def _default_http_summarizer(prompt_text: str, *, timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC) -> tuple[str, int]:
    """Optional tool-free OpenAI-compatible summarizer when explicitly configured via env."""
    endpoint = os.environ.get("AGY_STUDIO_AUTO_TITLE_ENDPOINT", "").strip()
    model = os.environ.get("AGY_STUDIO_AUTO_TITLE_MODEL", "").strip()
    if not endpoint or not model:
        return "", 0
    try:
        parsed_ep = urllib.parse.urlparse(endpoint)
    except ValueError:
        return "", 0
    scheme = (parsed_ep.scheme or "").lower()
    hostname = (parsed_ep.hostname or "").lower()
    if scheme not in ("http", "https") or not hostname:
        return "", 0
    if scheme == "http" and hostname not in ("127.0.0.1", "localhost", "::1"):
        return "", 0

    api_key = os.environ.get("AGY_STUDIO_AUTO_TITLE_API_KEY", "").strip()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"

    body = {
        "model": model,
        "temperature": 0.2,
        "max_tokens": 48,
        "messages": [
            {
                "role": "system",
                "content": (
                    "你是会话标题生成器。请用10到18个汉字概括下面对话主题，"
                    "仅输出纯文本中文标题，不要引号、标点、编号或解释。"
                ),
            },
            {"role": "user", "content": prompt_text},
        ],
    }
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(body, ensure_ascii=False).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=max(1.0, float(timeout_sec))) as resp:
        raw = resp.read(65536).decode("utf-8", errors="replace")
    parsed = json.loads(raw)
    text = ""
    choices = parsed.get("choices") if isinstance(parsed, dict) else None
    if isinstance(choices, list) and choices:
        msg = (choices[0] or {}).get("message") if isinstance(choices[0], dict) else None
        if isinstance(msg, dict):
            text = str(msg.get("content") or "")
    usage = parsed.get("usage") if isinstance(parsed, dict) else None
    tokens = 0
    if isinstance(usage, dict):
        try:
            tokens = max(0, int(usage.get("total_tokens") or 0))
        except (TypeError, ValueError):
            tokens = 0
    if tokens <= 0:
        tokens = max(1, (len(prompt_text) + len(text)) // 2)
    return text, tokens


def _entry_gen_ts(entry: dict[str, Any]) -> float:
    val = entry.get("generated_at")
    try:
        return float(val or 0.0)
    except (TypeError, ValueError):
        return 0.0


def _merge_cache_entry(disk_entry: dict[str, Any], mem_entry: dict[str, Any]) -> dict[str, Any]:
    """Deterministically merge two cache entries without losing newer or ready records."""
    d_cv = str(disk_entry.get("content_version") or "")
    m_cv = str(mem_entry.get("content_version") or "")
    d_sv = str(disk_entry.get("sanitize_version") or "")
    m_sv = str(mem_entry.get("sanitize_version") or "")
    d_ready = disk_entry.get("status") == "ready" and bool(disk_entry.get("title"))
    m_ready = mem_entry.get("status") == "ready" and bool(mem_entry.get("title"))
    d_ts = _entry_gen_ts(disk_entry)
    m_ts = _entry_gen_ts(mem_entry)

    if d_cv == m_cv and d_sv == m_sv:
        if d_ready and not m_ready:
            return dict(disk_entry)
        if m_ready and not d_ready:
            return dict(mem_entry)
        return dict(mem_entry) if m_ts >= d_ts else dict(disk_entry)

    # Different version: preserve whichever timestamp is strictly newer
    if d_ts > m_ts:
        return dict(disk_entry)
    return dict(mem_entry)


class SessionTitleManager:
    """Thread-safe, cross-process-safe, non-blocking async Chinese title generator + cache."""

    def __init__(
        self,
        *,
        cache_file: Path | None = None,
        isolated_mode: bool = False,
        summarizer: Callable[..., Any] | None = None,
        debounce_sec: float = DEFAULT_DEBOUNCE_SEC,
        max_concurrency: int = DEFAULT_MAX_CONCURRENCY,
        timeout_sec: float = DEFAULT_CALL_TIMEOUT_SEC,
        max_retries: int = DEFAULT_MAX_RETRIES,
        retry_backoff_sec: float = DEFAULT_RETRY_BACKOFF_SEC,
        max_daily_calls: int = DEFAULT_MAX_DAILY_CALLS,
        max_daily_tokens: int = DEFAULT_MAX_DAILY_TOKENS,
        allow_private_dm: bool | None = None,
        persist_cache: bool = True,
    ) -> None:
        self.cache_file = Path(cache_file) if cache_file is not None else _default_cache_path()
        self.isolated_mode = isolated_mode
        self._custom_summarizer = summarizer
        self.debounce_sec = max(0.0, float(debounce_sec))
        self.max_concurrency = max(1, min(8, int(max_concurrency)))
        self.timeout_sec = max(0.05, float(timeout_sec))
        self.max_retries = max(0, int(max_retries))
        self.retry_backoff_sec = max(0.0, float(retry_backoff_sec))
        self.max_daily_calls = max(0, int(max_daily_calls))
        self.max_daily_tokens = max(0, int(max_daily_tokens))
        self._allow_private_dm_override = allow_private_dm
        self.persist_cache = bool(persist_cache) and (not isolated_mode or cache_file is not None)

        self._lock = threading.Lock()
        self._entries: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._latest_version_by_cid: dict[str, tuple[str, str]] = {}
        self._inflight_keys: set[tuple[str, str, str]] = set()
        self._last_enqueued_at: dict[str, float] = {}
        self._budget_date: str = _utc_day_str()
        self._daily_calls: int = 0
        self._daily_tokens: int = 0
        self._cache_loaded = False
        self._loaded_stat: tuple[int, int] | None = None

        self._task_queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=DEFAULT_MAX_QUEUE_SIZE)
        self._workers_started = False
        self._shutdown = threading.Event()
        self._workers: list[threading.Thread] = []
        self._exec_pool: concurrent.futures.ThreadPoolExecutor | None = None

    def is_enabled(self) -> bool:
        return is_auto_session_titles_enabled(
            isolated_mode=self.isolated_mode,
            has_custom_summarizer=(self._custom_summarizer is not None),
        )

    def _allow_private_dm(self) -> bool:
        if self._allow_private_dm_override is not None:
            return bool(self._allow_private_dm_override)
        return is_auto_title_private_allowed()

    def _has_model_backend(self) -> bool:
        if self._custom_summarizer is not None:
            return True
        ep = os.environ.get("AGY_STUDIO_AUTO_TITLE_ENDPOINT", "").strip()
        md = os.environ.get("AGY_STUDIO_AUTO_TITLE_MODEL", "").strip()
        return bool(ep and md)

    def _read_cache_doc_no_symlink(self) -> tuple[dict[str, Any] | None, tuple[int, int] | None]:
        """Read cache JSON using `lstat` + `O_NOFOLLOW`; returns `(doc_or_none, stat_sig)`."""
        st = _is_regular_no_symlink(self.cache_file, max_bytes=_MAX_CACHE_FILE_BYTES)
        if st is None:
            return None, None
        sig = (st.st_mtime_ns, st.st_size)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(self.cache_file), flags)
        except OSError:
            return None, None
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > _MAX_CACHE_FILE_BYTES:
                return None, None
            with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                fd = -1
                doc = json.load(fh)
            return (doc if isinstance(doc, dict) else None), (fst.st_mtime_ns, fst.st_size)
        except Exception:
            return None, sig
        finally:
            if fd >= 0:
                os.close(fd)

    def _load_cache_locked(self) -> None:
        if not self.persist_cache:
            self._cache_loaded = True
            return
        try:
            if self.cache_file.is_symlink() or self.cache_file.parent.is_symlink():
                self._cache_loaded = True
                return
            st = _is_regular_no_symlink(self.cache_file, max_bytes=_MAX_CACHE_FILE_BYTES)
            if st is None:
                self._cache_loaded = True
                return
            sig = (st.st_mtime_ns, st.st_size)
            if self._cache_loaded and self._loaded_stat == sig:
                return
            doc, real_sig = self._read_cache_doc_no_symlink()
            if isinstance(doc, dict):
                raw_entries = doc.get("entries")
                if isinstance(raw_entries, dict):
                    merged: OrderedDict[str, dict[str, Any]] = OrderedDict()
                    for k, v in raw_entries.items():
                        if isinstance(v, dict):
                            merged[str(k)] = dict(v)
                    self._entries = merged
                    while len(self._entries) > DEFAULT_CACHE_MAX_ENTRIES:
                        self._entries.popitem(last=False)
                b_date = str(doc.get("budget_date") or "")
                if b_date == _utc_day_str():
                    self._budget_date = b_date
                    self._daily_calls = max(0, int(doc.get("daily_calls") or 0))
                    self._daily_tokens = max(0, int(doc.get("daily_tokens") or 0))
            if real_sig is not None:
                self._loaded_stat = real_sig
            self._cache_loaded = True
        except Exception:
            self._cache_loaded = True

    def _save_cache_locked(self) -> None:
        if not self.persist_cache:
            return
        try:
            parent = self.cache_file.parent
            if parent.is_symlink() or self.cache_file.is_symlink():
                return
            parent.mkdir(parents=True, exist_ok=True)
            if parent.is_symlink():
                return
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
            lock_p = parent / f".{self.cache_file.name}.lock"
            if lock_p.is_symlink():
                return
            lfd = os.open(
                str(lock_p),
                os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0),
                0o600,
            )
            try:
                lst = os.fstat(lfd)
                if not stat.S_ISREG(lst.st_mode):
                    os.close(lfd)
                    return
                with os.fdopen(lfd, "a+", encoding="utf-8") as lf:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                    try:
                        # Re-check symlinks after acquiring exclusive lock
                        if parent.is_symlink() or self.cache_file.is_symlink():
                            return

                        # Reload & merge existing disk entries to prevent cross-process overwrites
                        disk_doc, _ = self._read_cache_doc_no_symlink()
                        merged_entries: OrderedDict[str, dict[str, Any]] = OrderedDict()
                        today = _utc_day_str()
                        merged_budget_date = self._budget_date
                        merged_daily_calls = self._daily_calls
                        merged_daily_tokens = self._daily_tokens

                        if isinstance(disk_doc, dict):
                            raw_disk = disk_doc.get("entries")
                            if isinstance(raw_disk, dict):
                                for dk, dv in raw_disk.items():
                                    if isinstance(dv, dict):
                                        merged_entries[str(dk)] = dict(dv)
                            d_date = str(disk_doc.get("budget_date") or "")
                            if d_date == today and merged_budget_date == today:
                                merged_daily_calls = max(merged_daily_calls, max(0, int(disk_doc.get("daily_calls") or 0)))
                                merged_daily_tokens = max(merged_daily_tokens, max(0, int(disk_doc.get("daily_tokens") or 0)))
                            elif d_date == today and merged_budget_date != today:
                                merged_budget_date = today
                                merged_daily_calls = max(0, int(disk_doc.get("daily_calls") or 0))
                                merged_daily_tokens = max(0, int(disk_doc.get("daily_tokens") or 0))

                        for mk, mv in self._entries.items():
                            if not isinstance(mv, dict):
                                continue
                            if mk in merged_entries:
                                merged_entries[mk] = _merge_cache_entry(merged_entries[mk], mv)
                                merged_entries.move_to_end(mk)
                            else:
                                merged_entries[mk] = dict(mv)

                        while len(merged_entries) > DEFAULT_CACHE_MAX_ENTRIES:
                            merged_entries.popitem(last=False)

                        self._entries = merged_entries
                        self._budget_date = merged_budget_date
                        self._daily_calls = merged_daily_calls
                        self._daily_tokens = merged_daily_tokens

                        payload = {
                            "version": 1,
                            "budget_date": self._budget_date,
                            "daily_calls": self._daily_calls,
                            "daily_tokens": self._daily_tokens,
                            "entries": dict(self._entries),
                        }

                        tmp = parent / f".{self.cache_file.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
                        t_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
                        tfd = os.open(str(tmp), t_flags, 0o600)
                        try:
                            with os.fdopen(tfd, "w", encoding="utf-8") as wf:
                                json.dump(payload, wf, indent=2, ensure_ascii=False)
                                wf.flush()
                                os.fsync(wf.fileno())
                            os.chmod(tmp, 0o600)
                            if self.cache_file.is_symlink():
                                tmp.unlink(missing_ok=True)
                                return
                            os.replace(tmp, self.cache_file)
                            os.chmod(self.cache_file, 0o600)
                            try:
                                st = os.lstat(str(self.cache_file))
                                self._loaded_stat = (st.st_mtime_ns, st.st_size)
                            except OSError:
                                pass
                        except Exception:
                            tmp.unlink(missing_ok=True)
                            raise
                    finally:
                        fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
            except Exception:
                pass
        except Exception:
            pass

    def _roll_budget_day_locked(self) -> None:
        today = _utc_day_str()
        if self._budget_date != today:
            self._budget_date = today
            self._daily_calls = 0
            self._daily_tokens = 0

    def lookup(
        self,
        cid: str,
        *,
        content_version: str,
        sanitize_version: str = SANITIZE_VERSION,
    ) -> str:
        """Strictly read-only non-blocking lookup of current-version auto Chinese title."""
        if not self.is_enabled():
            return ""
        with self._lock:
            self._load_cache_locked()
            self._latest_version_by_cid[cid] = (content_version, sanitize_version)
            entry = self._entries.get(cid)
            if not isinstance(entry, dict):
                return ""
            if entry.get("status") != "ready":
                return ""
            if entry.get("content_version") != content_version:
                return ""
            if entry.get("sanitize_version") != sanitize_version:
                return ""
            return sanitize_generated_title(entry.get("title") or "")

    def _ensure_workers_started_locked(self) -> None:
        if self._workers_started or self._shutdown.is_set():
            return
        self._workers_started = True
        self._exec_pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self.max_concurrency,
            thread_name_prefix="studio-title-call",
        )
        for idx in range(self.max_concurrency):
            th = threading.Thread(
                target=self._worker_loop,
                name=f"studio-title-worker-{idx}",
                daemon=True,
            )
            th.start()
            self._workers.append(th)

    def enqueue_if_needed(
        self,
        *,
        cid: str,
        human_turns: list[str],
        content_version: str,
        source_kind: str = "unknown",
        is_tainted: bool = False,
        sanitize_version: str = SANITIZE_VERSION,
        has_manual_rename: bool = False,
    ) -> bool:
        """Non-blocking enqueue for background title summarization if cache misses & allowed."""
        if not self.is_enabled() or not self._has_model_backend():
            return False
        if not cid or not content_version or not human_turns:
            return False
        if has_manual_rename:
            return False
        if is_tainted:
            return False
        if not self._allow_private_dm() and source_kind not in _TRUSTED_PUBLIC_SOURCE_KINDS:
            return False

        clean_input, had_redaction = sanitize_title_input_text(human_turns)
        if had_redaction:
            return False
        stripped_placeholders = (
            clean_input.replace("[URL]", "").replace("[PATH]", "").replace("[ID]", "").replace("[EMAIL]", "").strip()
        )
        if not clean_input or len(stripped_placeholders) < 4:
            return False

        now = time.monotonic()
        dedup_key = (cid, content_version, sanitize_version)
        with self._lock:
            self._load_cache_locked()
            self._roll_budget_day_locked()
            self._latest_version_by_cid[cid] = (content_version, sanitize_version)

            if self._daily_calls >= self.max_daily_calls or self._daily_tokens >= self.max_daily_tokens:
                return False

            entry = self._entries.get(cid)
            if (
                isinstance(entry, dict)
                and entry.get("content_version") == content_version
                and entry.get("sanitize_version") == sanitize_version
            ):
                if entry.get("status") == "ready":
                    return False
                attempts = int(entry.get("attempts") or 0)
                if attempts > self.max_retries:
                    return False
                if float(entry.get("next_retry_at") or 0.0) > time.time():
                    return False

            if dedup_key in self._inflight_keys:
                return False

            last_enq = self._last_enqueued_at.get(cid, 0.0)
            if self.debounce_sec > 0 and (now - last_enq) < self.debounce_sec:
                return False

            try:
                self._task_queue.put_nowait(
                    {
                        "cid": cid,
                        "content_version": content_version,
                        "sanitize_version": sanitize_version,
                        "prompt": clean_input,
                        "source_kind": source_kind,
                    }
                )
            except queue.Full:
                return False

            self._inflight_keys.add(dedup_key)
            self._last_enqueued_at[cid] = now
            self._ensure_workers_started_locked()
            return True

    def _call_summarizer(self, prompt_text: str) -> tuple[str, int]:
        fn = self._custom_summarizer or _default_http_summarizer
        pool = self._exec_pool
        if pool is None:
            res = fn(prompt_text, timeout_sec=self.timeout_sec)
        else:
            fut = pool.submit(fn, prompt_text, timeout_sec=self.timeout_sec)
            res = fut.result(timeout=self.timeout_sec)
        if isinstance(res, tuple):
            raw_title, tok = res[0], int(res[1] or 0)
        else:
            raw_title, tok = res, max(1, len(prompt_text) // 2)
        return str(raw_title or ""), max(0, tok)

    def _worker_loop(self) -> None:
        while not self._shutdown.is_set():
            try:
                task = self._task_queue.get(timeout=0.25)
            except queue.Empty:
                continue
            cid = task["cid"]
            cv = task["content_version"]
            sv = task["sanitize_version"]
            dedup_key = (cid, cv, sv)
            try:
                with self._lock:
                    self._roll_budget_day_locked()
                    if self._latest_version_by_cid.get(cid) != (cv, sv):
                        continue
                    if self._daily_calls >= self.max_daily_calls or self._daily_tokens >= self.max_daily_tokens:
                        continue
                    self._daily_calls += 1

                raw_out = ""
                toks = 0
                err_name = ""
                try:
                    raw_out, toks = self._call_summarizer(task["prompt"])
                except Exception as exc:
                    err_name = type(exc).__name__

                clean_title = sanitize_generated_title(raw_out) if not err_name else ""

                with self._lock:
                    self._roll_budget_day_locked()
                    self._daily_tokens += max(0, int(toks or 0))
                    if self._latest_version_by_cid.get(cid) != (cv, sv):
                        continue
                    prev = self._entries.get(cid)
                    prev_attempts = (
                        int(prev.get("attempts") or 0)
                        if (
                            isinstance(prev, dict)
                            and prev.get("content_version") == cv
                            and prev.get("sanitize_version") == sv
                        )
                        else 0
                    )
                    if clean_title:
                        self._entries[cid] = {
                            "title": clean_title,
                            "content_version": cv,
                            "sanitize_version": sv,
                            "generated_at": round(time.time(), 3),
                            "status": "ready",
                            "attempts": prev_attempts + 1,
                            "next_retry_at": 0.0,
                            "last_error": "",
                        }
                    else:
                        next_att = prev_attempts + 1
                        backoff = self.retry_backoff_sec * next_att
                        self._entries[cid] = {
                            "title": "",
                            "content_version": cv,
                            "sanitize_version": sv,
                            "generated_at": round(time.time(), 3),
                            "status": "failed",
                            "attempts": next_att,
                            "next_retry_at": round(time.time() + backoff, 3),
                            "last_error": err_name or "invalid_title_output",
                        }
                    self._entries.move_to_end(cid)
                    self._save_cache_locked()
            finally:
                with self._lock:
                    self._inflight_keys.discard(dedup_key)
                self._task_queue.task_done()

    def flush(self, timeout: float = 5.0) -> bool:
        """Wait for queued background title tasks to finish (primarily for deterministic tests)."""
        deadline = time.monotonic() + max(0.05, float(timeout))
        while time.monotonic() < deadline:
            with self._lock:
                if not self._inflight_keys and self._task_queue.empty():
                    return True
            time.sleep(0.01)
        return False

    def shutdown(self) -> None:
        self._shutdown.set()
        if self._exec_pool is not None:
            self._exec_pool.shutdown(wait=False, cancel_futures=True)

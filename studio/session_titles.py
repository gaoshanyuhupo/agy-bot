#!/usr/bin/env python3
"""Bounded, tool-free async Chinese session title summarizer & versioned cache (S4, S5, S8).

Design invariants:
- Stored strictly SEPARATE from `studio_workbench_state.json` (`sessionRenames`).
  Manual renames in `sessionRenames` ALWAYS win in display; auto titles never
  mutate `sessionRenames`.
- `GET /api/sessions` ONLY performs non-blocking cache reads (`lookup`); it NEVER
  waits on a model call.
- Deduplicates background work by `(cid, content_version, sanitize_version)` with
  debounce, concurrency cap, per-call timeout, daily call/token budget, retry
  cap, and stale-result discard (old task finishing late never overwrites newer
  content version).
- Privacy & security gate: tool-free, zero memory writes, minimal redacted input
  only, never sends unauthorized private DM content or secrets to external models.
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
import sys
import threading
import time
from typing import Any, Callable
import urllib.error
import urllib.parse
import urllib.request

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BRIDGE_SRC_DIR = _REPO_ROOT / "bridge"
if str(_BRIDGE_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_BRIDGE_SRC_DIR))

import stream_redaction  # noqa: E402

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

# Only explicitly verified non-private sources may be sent when private DM summarization is disabled.
_TRUSTED_PUBLIC_SOURCE_KINDS: frozenset[str] = frozenset({
    "tg_bbw_group",
    "tg_dev_group",
    "web",
})

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_HTML_TAG_RE = re.compile(r"<[^>]{0,120}>")
_TG_AND_ID_RE = re.compile(r"(?<![A-Za-z0-9_.-])(?:-100\d{8,13}|-\d{9,13}|\d{8,15})(?![A-Za-z0-9_.-])")
_ABS_PATH_RE = re.compile(
    r"(?:(?<=^)|(?<=[\s(\[\{\"'=:;,]))"
    r"(?:/(?!/)[A-Za-z0-9._-]+(?:/[^\s,'\"`<>)\]}]+)+|~(?:/[^\s,'\"`<>)\]}]+)+|[A-Za-z]:(?:\\|/)[^\s,'\"`<>)\]}]+)"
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
        for t in turns[-3:]:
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
    for raw in turns[-3:]:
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
    # Take first non-empty line only; strip markdown prefixes & surrounding quotes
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
    # Only allow loopback HTTP or valid HTTPS endpoints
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


class SessionTitleManager:
    """Thread-safe, non-blocking async Chinese title generator + cache."""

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
        self.cache_file = cache_file or _default_cache_path()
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

    def _load_cache_locked(self) -> None:
        if not self.persist_cache:
            self._cache_loaded = True
            return
        try:
            if self.cache_file.is_symlink() or self.cache_file.parent.is_symlink():
                self._cache_loaded = True
                return
            if not self.cache_file.exists():
                self._cache_loaded = True
                return
            st = os.lstat(str(self.cache_file))
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                self._cache_loaded = True
                return
            sig = (st.st_mtime_ns, st.st_size)
            if self._cache_loaded and self._loaded_stat == sig:
                return
            if st.st_size > 2 * 1024 * 1024:
                self._cache_loaded = True
                return
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.cache_file), flags)
            try:
                with os.fdopen(fd, "r", encoding="utf-8", errors="replace") as fh:
                    fd = -1
                    doc = json.load(fh)
            finally:
                if fd >= 0:
                    os.close(fd)
            if isinstance(doc, dict):
                raw_entries = doc.get("entries")
                if isinstance(raw_entries, dict):
                    self._entries.clear()
                    for k, v in raw_entries.items():
                        if isinstance(v, dict):
                            self._entries[str(k)] = dict(v)
                    while len(self._entries) > DEFAULT_CACHE_MAX_ENTRIES:
                        self._entries.popitem(last=False)
                b_date = str(doc.get("budget_date") or "")
                if b_date == _utc_day_str():
                    self._budget_date = b_date
                    self._daily_calls = max(0, int(doc.get("daily_calls") or 0))
                    self._daily_tokens = max(0, int(doc.get("daily_tokens") or 0))
            self._loaded_stat = sig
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
            while len(self._entries) > DEFAULT_CACHE_MAX_ENTRIES:
                self._entries.popitem(last=False)
            payload = {
                "version": 1,
                "budget_date": self._budget_date,
                "daily_calls": self._daily_calls,
                "daily_tokens": self._daily_tokens,
                "entries": dict(self._entries),
            }
            lock_p = parent / f".{self.cache_file.name}.lock"
            if lock_p.is_symlink():
                return
            lfd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                with os.fdopen(lfd, "a+", encoding="utf-8") as lf:
                    fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
                    try:
                        tmp = parent / f".{self.cache_file.name}.tmp.{os.getpid()}.{secrets.token_hex(6)}"
                        tfd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                        try:
                            with os.fdopen(tfd, "w", encoding="utf-8") as wf:
                                json.dump(payload, wf, indent=2, ensure_ascii=False)
                                wf.flush()
                                os.fsync(wf.fileno())
                            os.chmod(tmp, 0o600)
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
            safe = sanitize_generated_title(entry.get("title") or "")
            return safe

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
        if not clean_input or len(clean_input.replace("[URL]", "").replace("[PATH]", "").replace("[ID]", "").replace("[EMAIL]", "").strip()) < 4:
            return False
        if had_redaction and "[REDACTED" in clean_input:
            # Never risk sending secret-adjacent content to external models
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
            if isinstance(entry, dict) and entry.get("content_version") == content_version and entry.get("sanitize_version") == sanitize_version:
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
                    # Stale-version guard: NEVER overwrite if session moved to a newer version
                    if self._latest_version_by_cid.get(cid) != (cv, sv):
                        continue
                    prev = self._entries.get(cid)
                    prev_attempts = (
                        int(prev.get("attempts") or 0)
                        if (isinstance(prev, dict) and prev.get("content_version") == cv and prev.get("sanitize_version") == sv)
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

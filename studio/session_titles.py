#!/usr/bin/env python3
"""Compatibility facade re-exporting `bridge/session_titles_core.py` for Studio.

All session-title generation, cache locking/atomic merging, sanitization, and
privacy gates share a single implementation in `bridge/session_titles_core.py`
so standalone `agy-tg-bridge` and `studio/` remain 100% consistent.
"""

from __future__ import annotations

from pathlib import Path
import sys

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BRIDGE_SRC_DIR = _REPO_ROOT / "bridge"
if str(_BRIDGE_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_BRIDGE_SRC_DIR))

from session_titles_core import (  # noqa: E402, F401
    CANARY_HOOK_MARKER,
    DEFAULT_CACHE_MAX_ENTRIES,
    DEFAULT_CALL_TIMEOUT_SEC,
    DEFAULT_DEBOUNCE_SEC,
    DEFAULT_MAX_CONCURRENCY,
    DEFAULT_MAX_DAILY_CALLS,
    DEFAULT_MAX_DAILY_TOKENS,
    DEFAULT_MAX_INPUT_CHARS,
    DEFAULT_MAX_QUEUE_SIZE,
    DEFAULT_MAX_RETRIES,
    DEFAULT_MAX_TITLE_CHARS,
    DEFAULT_MIN_TITLE_CHARS,
    DEFAULT_RETRY_BACKOFF_SEC,
    EXCLUDED_SESSION_KINDS,
    SANITIZE_VERSION,
    SessionTitleManager,
    _default_cache_path,
    _default_http_summarizer,
    _TRUSTED_PUBLIC_SOURCE_KINDS,
    clean_human_intent_title,
    collect_bus_worker_cids_ro,
    compute_content_version,
    extract_real_human_prompt_from_turn,
    inspect_session_transcript_ro,
    is_auto_session_titles_enabled,
    is_auto_title_private_allowed,
    is_fast_group_reply_wrapper,
    is_noise_filter_v2_enabled,
    is_noise_preview,
    is_registered_test_workspace_uris,
    is_stable_project_sort_enabled,
    is_unify_bbw_project_enabled,
    load_manual_session_renames_ro,
    log,
    sanitize_generated_title,
    sanitize_tg_display_text,
    sanitize_title_input_text,
)

__all__ = [
    "CANARY_HOOK_MARKER",
    "DEFAULT_CACHE_MAX_ENTRIES",
    "DEFAULT_CALL_TIMEOUT_SEC",
    "DEFAULT_DEBOUNCE_SEC",
    "DEFAULT_MAX_CONCURRENCY",
    "DEFAULT_MAX_DAILY_CALLS",
    "DEFAULT_MAX_DAILY_TOKENS",
    "DEFAULT_MAX_INPUT_CHARS",
    "DEFAULT_MAX_QUEUE_SIZE",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_MAX_TITLE_CHARS",
    "DEFAULT_MIN_TITLE_CHARS",
    "DEFAULT_RETRY_BACKOFF_SEC",
    "EXCLUDED_SESSION_KINDS",
    "SANITIZE_VERSION",
    "SessionTitleManager",
    "_default_cache_path",
    "_default_http_summarizer",
    "_TRUSTED_PUBLIC_SOURCE_KINDS",
    "clean_human_intent_title",
    "collect_bus_worker_cids_ro",
    "compute_content_version",
    "extract_real_human_prompt_from_turn",
    "inspect_session_transcript_ro",
    "is_auto_session_titles_enabled",
    "is_auto_title_private_allowed",
    "is_fast_group_reply_wrapper",
    "is_noise_filter_v2_enabled",
    "is_noise_preview",
    "is_registered_test_workspace_uris",
    "is_stable_project_sort_enabled",
    "is_unify_bbw_project_enabled",
    "load_manual_session_renames_ro",
    "log",
    "sanitize_generated_title",
    "sanitize_tg_display_text",
    "sanitize_title_input_text",
]

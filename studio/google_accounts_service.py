#!/usr/bin/env python3
"""AGY Studio Milestone 2 — Multi-Google-Account Management Service & REST API.

Wraps `bridge/google_accounts.py` (`GoogleAccountManager` & `GoogleLoginFlowManager`)
with Studio-side async execution, strict four-layer write gates, per-session OAuth
ownership isolation, anti-symlink `0600` JSONL audit logging, Bridge UDS IPC worker
recycling, and SSE `accounts_updated` broadcasts.

Security invariants (C1 / C2 / C5 / C6):
- Every write/login endpoint enforces the full four-layer Studio write gate:
  1. Strict Same-Origin (`Origin` required + `Sec-Fetch-Site` check) -> 403
  2. `Content-Type: application/json` -> 415 and bounded body <= 32 KiB -> 413
  3. Live session auth + `must_change_password=False` -> 401 / 403
  4. Constant-time `X-Studio-CSRF` + live RBAC `role == "admin"` -> 403
- `GET /api/google-accounts/login/{flow_id}` requires authenticated `admin` (`!must_change_password`)
  plus constant-time `owner_session_id == sess["session_hash"]` verification (cross-session -> 403)
  and NEVER exposes `oauth_state`, `auth_url`, or `profile_dir`.
- Public account views and audit logs NEVER expose raw emails, OAuth tokens, `code_verifier`,
  `oauth_state`, OAuth `code`/`auth_url`, `profile_dir`, or host absolute paths.
- Session logout, RBAC revocation, and `app.on_cleanup` automatically cancel and reap active
  `agy acp --login` process groups (0 orphan subprocesses).
"""

from __future__ import annotations

import asyncio
import datetime
import fcntl
import inspect
import json
import logging
import math
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Awaitable, Callable

import aiohttp
from aiohttp import web

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BRIDGE_SRC_DIR = _REPO_ROOT / "bridge"
if str(_BRIDGE_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_BRIDGE_SRC_DIR))

import cost_usage  # noqa: E402
import google_accounts  # noqa: E402
from google_accounts import (  # noqa: E402
    AccountError,
    ELIGIBILITY_LOCATION_ERROR,
    FlowConflictError,
    FlowNotFoundError,
    GoogleAccountManager,
    GoogleLoginFlowManager,
    GoogleProbeError,
    SymlinkSecurityError,
    _assert_no_symlink_chain,
    _ensure_secure_dir,
    sanitize_alias,
    scrub_paths_for_public,
    to_public_dict,
    validate_account_id,
)

from .auth import StudioAuthManager, studio_auth_error
from .chat_service import (
    MAX_PROMPT_BODY_BYTES,
    _extract_media_type,
    _read_bounded_json_body,
)
from .control_plane import _find_forbidden_key_recursive
from .data_sources import StudioDataSources, _read_json_ro, _sanitize_slug
from .event_hub import StudioEventHub

log = logging.getLogger("agy-studio.google_accounts")

_OAUTH_URL_OR_QS_RE = re.compile(
    r"https?://(?:accounts\.google\.com|antigravity\.google)[^\s\"'<>]*",
    re.IGNORECASE,
)
_OAUTH_PARAM_RE = re.compile(
    r"(?i)\b(code|state|code_verifier|code_challenge|access_token|refresh_token|id_token)\s*=\s*[^\s&\"'<>]+"
)
_EMAIL_PLAIN_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

_FORBIDDEN_MUTATION_KEYS = frozenset({
    "role",
    "user_id",
    "profile_dir",
    "host_token_path",
    "root_dir",
    "token_path",
    "access_token",
    "refresh_token",
    "id_token",
    "code_verifier",
    "oauth_state",
    "owner_session_id",
    "cmd",
    "command",
    "shell",
    "script",
    "env",
    "ipc_sock",
})

_ALLOWED_ADD_KEYS = frozenset({"account_id", "alias"})
_ALLOWED_PATCH_KEYS = frozenset({
    "alias",
    "weekly_reset_utc_weekday",
    "weekly_reset_utc_hour",
    "weekly_reset_utc_minute",
})
_ALLOWED_LOGIN_START_KEYS = frozenset({"alias", "timeout_sec"})
_ALLOWED_LOGIN_SUBMIT_KEYS = frozenset({"code_or_url", "code", "callback_url"})

_PUBLIC_FORBIDDEN_KEYS = frozenset({
    "email",
    "access_token",
    "refresh_token",
    "id_token",
    "code_verifier",
    "oauth_state",
    "profile_dir",
    "token_path",
    "host_token_path",
    "owner_session_id",
    "google_user_id",
    "credential_fingerprint",
    "credential_hash",
    "credential_revision",
    "subject_reference",
    "verified_subject",
})


def _utc_iso_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sanitize_audit_error(raw: Any, max_len: int = 240) -> str:
    """Scrub tokens, OAuth callback codes/states, URLs, emails, and host paths before auditing."""
    if not raw:
        return ""
    s = scrub_paths_for_public(str(raw))
    s = _OAUTH_URL_OR_QS_RE.sub("[oauth-url-redacted]", s)
    s = _OAUTH_PARAM_RE.sub(r"\1=[REDACTED]", s)
    s = _EMAIL_PLAIN_RE.sub("[email-redacted]", s)
    s = " ".join(s.split())
    return s[:max_len]


_SOURCE_NAMES = ("identity", "token", "tier", "quota", "catalog")
_SOURCE_OUTCOMES = frozenset({
    "unknown", "success", "transient_error", "auth_required", "permission_denied",
    "eligibility_blocked", "verification_required", "rate_limited",
    "collector_unsupported", "schema_error",
})
_SOURCE_FRESHNESS = frozenset({"never", "fresh", "stale", "invalidated"})
_SAFE_ERROR_CODES = frozenset({
    "eligibility_location_restricted", "auth_required", "invalid_grant", "permission_denied",
    "verification_required", "rate_limited", "schema_error", "collector_unsupported",
    *(name + "_collection_failed" for name in _SOURCE_NAMES),
})
_RECEIPT_STATES = frozenset({"started", "joined", "cached", "cooldown", "blocked"})
_TIER_CLASSES = frozenset({"free", "pro", "ultra", "enterprise", "unknown"})
_ENTITLEMENTS = frozenset({"unknown", "explicitly_allowed", "explicitly_denied"})
_PUBLIC_LABEL_RE = re.compile(r"[\w .,:()/+\[\]%-]+", re.UNICODE)
_PUBLIC_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:-]*")
_PUBLIC_UNSAFE_RE = re.compile(
    r"(?i)(?:https?://|www\.|@|\b(?:access_token|refresh_token|id_token|bearer|code_verifier|oauth_state)\b|"
    r"ya29[.]|1//|gh[pousr]_|(?:^|\s)/(?:home|tmp|var|etc|root|usr|opt|run)(?:/|\b)|[A-Z]:\\)"
)


def _public_label(raw: Any, *, max_len: int = 160, identifier: bool = False) -> str:
    """Bounded metadata only: not arbitrary diagnostics, paths, URLs or credentials."""
    if not isinstance(raw, str) or not raw or len(raw) > max_len:
        return ""
    text = raw.strip()
    pattern = _PUBLIC_ID_RE if identifier else _PUBLIC_LABEL_RE
    if not text or google_accounts.redact_secrets(text) != text or _PUBLIC_UNSAFE_RE.search(text) or not pattern.fullmatch(text):
        return ""
    return text


def _public_iso(raw: Any) -> str:
    if not isinstance(raw, str) or len(raw) > 40 or not re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})", raw,
    ):
        return ""
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt.astimezone(datetime.timezone.utc).isoformat().replace("+00:00", "Z")
    except (ValueError, OverflowError):
        return ""


def _public_number(raw: Any, *, maximum: float | None = None) -> float | None:
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    try:
        value = float(raw)
    except (ValueError, OverflowError):
        return None
    if not math.isfinite(value) or value < 0 or (maximum is not None and value > maximum):
        return None
    return value


def _public_choice(raw: Any, allowed: Any, default: str) -> str:
    return raw if isinstance(raw, str) and raw in allowed else default


def _public_source(raw: Any, name: str = "quota") -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    out: dict[str, Any] = {
        "outcome": _public_choice(doc.get("outcome"), _SOURCE_OUTCOMES, "unknown"),
        "freshness": _public_choice(doc.get("freshness"), _SOURCE_FRESHNESS, "never"),
        "quality": doc.get("quality") if doc.get("quality") in ("partial", "complete") else "unknown",
    }
    for key in ("attempted_at", "succeeded_at", "observed_at", "expires_at", "next_attempt_at"):
        out[key] = _public_iso(doc.get(key))
    out["safe_error_code"] = _public_choice(doc.get("safe_error_code"), _SAFE_ERROR_CODES, "")
    for key in ("source_kind", "source_version"):
        out[key] = _public_label(doc.get(key), max_len=80, identifier=True)
    # A claimed fresh flag is not evidence without a successful, unexpired source.
    if out["freshness"] == "fresh":
        expires = datetime.datetime.fromisoformat(out["expires_at"].replace("Z", "+00:00")) if out["expires_at"] else None
        observed = datetime.datetime.fromisoformat(out["observed_at"].replace("Z", "+00:00")) if out["observed_at"] else None
        now = time.time()
        ttl = 10800 if name == "catalog" else 600
        if (out["outcome"] != "success" or expires is None or expires.timestamp() <= now
                or observed is None or not 0 <= now - observed.timestamp() < ttl):
            out["freshness"] = "stale" if out["succeeded_at"] or out["observed_at"] else "never"
    return out


def _public_sources(raw: Any) -> dict[str, dict[str, Any]]:
    doc = raw if isinstance(raw, dict) else {}
    return {name: _public_source(doc.get(name), name) for name in _SOURCE_NAMES}


def _public_receipt(raw: Any) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    status = doc.get("status")
    if not isinstance(status, str) or status not in _RECEIPT_STATES:
        return {}
    out: dict[str, Any] = {"status": status, "sources": {}}
    out["next_attempt_at"] = _public_iso(doc.get("next_attempt_at"))
    raw_sources = doc.get("sources")
    if isinstance(raw_sources, dict):
        for name in _SOURCE_NAMES:
            rec = raw_sources.get(name)
            if isinstance(rec, dict) and isinstance(rec.get("status"), str) and rec["status"] in _RECEIPT_STATES:
                out["sources"][name] = {
                    "status": rec["status"], "next_attempt_at": _public_iso(rec.get("next_attempt_at")),
                }
    return out


def _merge_identity_receipt(status: dict[str, Any], identity: Any) -> dict[str, Any]:
    """Compose only actual collector receipts, without implying another I/O call."""
    identity_doc = identity if isinstance(identity, dict) else {}
    identity_receipt = _public_receipt(identity_doc.get("refresh_receipt"))
    identity_source = identity_receipt.get("sources", {}).get("identity")
    if not identity_source:
        return status
    receipt = _public_receipt(status.get("receipt"))
    sources = {**receipt.get("sources", {}), "identity": identity_source}
    statuses = [item["status"] for item in sources.values()]
    if receipt:
        statuses.append(receipt["status"])
    aggregate = next(value for value in ("started", "joined", "blocked", "cooldown", "cached") if value in statuses)
    attempts = [item["next_attempt_at"] for item in sources.values() if item["next_attempt_at"]]
    if receipt.get("next_attempt_at"):
        attempts.append(receipt["next_attempt_at"])
    return {**status, "receipt": {"status": aggregate, "sources": sources, "next_attempt_at": min(attempts) if attempts else ""}}


def _public_fraction(raw: Any) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    state = doc.get("state")
    if state not in ("explicit", "schema_default", "missing", "invalid"):
        return {"state": "missing"}
    if state in ("explicit", "schema_default"):
        value = _public_number(doc.get("value"), maximum=1)
        if value is None:
            return {"state": "invalid"}
        return {"state": state, "value": value}
    return {"state": state}


def _public_ids(raw: Any, *, limit: int = 128) -> list[str]:
    if not isinstance(raw, list):
        return []
    return [safe for item in raw[:limit] if (safe := _public_label(item, identifier=True))]


def _public_quota(raw: Any, source: dict[str, Any]) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    out: dict[str, Any] = {
        "has_quota": doc.get("has_quota") is True,
        "fetched_at_iso": _public_iso(doc.get("fetched_at_iso")),
        "freshness": source["freshness"], "outcome": source["outcome"],
        "last_success_at": source["succeeded_at"], "groups": [],
    }
    for key in ("gemini_5h", "gemini_weekly", "claude_gpt_5h", "claude_gpt_weekly"):
        out[f"{key}_pct"] = _public_number(doc.get(f"{key}_pct"), maximum=100)
        out[f"{key}_reset_at"] = _public_iso(doc.get(f"{key}_reset_at")) or None
    groups = doc.get("groups")
    for group in (groups[:64] if isinstance(groups, list) else []):
        if not isinstance(group, dict):
            continue
        name = _public_label(group.get("display_name") or group.get("name"))
        safe_group: dict[str, Any] = {
            "group_id": _public_label(group.get("group_id") or group.get("id"), identifier=True),
            "name": name, "display_name": name,
            "mapping_evidence": _public_label(group.get("mapping_evidence"), max_len=80),
            "model_ids": _public_ids(group.get("model_ids")),
            "buckets": [],
        }
        buckets = group.get("buckets")
        for bucket in (buckets[:64] if isinstance(buckets, list) else []):
            if not isinstance(bucket, dict):
                continue
            fraction = _public_fraction(bucket.get("fraction"))
            # Legacy buckets may be shown as historical, but never invent presence.
            if "fraction" not in bucket and "remaining_fraction" in bucket:
                value = _public_number(bucket["remaining_fraction"], maximum=1)
                fraction = {"state": "explicit", "value": value} if value is not None else {"state": "invalid"}
            value = fraction.get("value")
            bid = _public_label(bucket.get("bucket_id") or bucket.get("id"), identifier=True)
            bname = _public_label(bucket.get("display_name") or bucket.get("name"))
            window = _public_label(bucket.get("window_raw") or bucket.get("window"), max_len=80)
            reset = _public_iso(bucket.get("reset_at") or bucket.get("reset_time")) or None
            safe_bucket: dict[str, Any] = {
                "bucket_id": bid, "id": bid, "display_name": bname, "name": bname,
                "window_raw": window, "window": window,
                "window_class": _public_label(bucket.get("window_class"), max_len=40, identifier=True),
                "fraction": fraction, "remaining_fraction": value,
                "remaining_pct": value * 100 if value is not None else None,
                "reset_at": reset, "reset_time": reset,
                "model_ids": _public_ids(bucket.get("model_ids")),
                "mapping_source": _public_label(bucket.get("mapping_source"), max_len=80, identifier=True),
                "observed_at": _public_iso(bucket.get("observed_at")),
            }
            if type(bucket.get("disabled")) is bool:
                safe_bucket["disabled"] = bucket["disabled"]
            amount = bucket.get("amount")
            if isinstance(amount, dict) and (amount_value := _public_number(amount.get("value"))) is not None:
                safe_bucket["amount"] = {"value": amount_value, "unit": _public_label(amount.get("unit"), max_len=40)}
            safe_group["buckets"].append(safe_bucket)
        out["groups"].append(safe_group)
    return out


def _public_tier(raw: Any, *, plan_tier: str, source: dict[str, Any]) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    state = doc.get("classification_state")
    if state not in ("pending", "failed", "unrecognized", "recognized"):
        state = "failed" if source["outcome"] not in ("unknown", "success") else "pending"
    normalized = doc.get("normalized_class")
    out: dict[str, Any] = {
        "classification_state": state,
        "normalized_class": normalized if isinstance(normalized, str) and normalized in _TIER_CLASSES else plan_tier,
        "raw_id": _public_label(doc.get("raw_id"), identifier=True),
        "raw_name": _public_label(doc.get("raw_name")),
    }
    for key in ("effective_tier", "paid_tier", "license_tier"):
        fact = doc.get(key)
        if isinstance(fact, dict):
            out[key] = {
                "raw_id": _public_label(fact.get("raw_id") or fact.get("id"), identifier=True),
                "raw_name": _public_label(fact.get("raw_name") or fact.get("name")),
                "source_kind": _public_label(fact.get("source_kind"), max_len=80, identifier=True),
                "observed_at": _public_iso(fact.get("observed_at")),
            }
    return out


def _public_catalog(raw: Any, source: dict[str, Any]) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    entitlement = doc.get("entitlement")
    out: dict[str, Any] = {
        "models": [], "entitlement": entitlement if isinstance(entitlement, str) and entitlement in _ENTITLEMENTS else "unknown",
        "observed_at": _public_iso(doc.get("observed_at")) or source["observed_at"],
    }
    models = doc.get("models")
    for model in (models[:256] if isinstance(models, list) else []):
        if not isinstance(model, dict) or not (mid := _public_label(model.get("id"), identifier=True)):
            continue
        ent = model.get("entitlement")
        safe_model: dict[str, Any] = {
            "id": mid, "display_name": _public_label(model.get("display_name")),
            "provenance": _public_label(model.get("provenance"), max_len=80, identifier=True) or "unknown",
            "entitlement": ent if isinstance(ent, str) and ent in _ENTITLEMENTS else "unknown",
            "entitlement_evidence": _public_label(model.get("entitlement_evidence"), max_len=80),
            "alias_of": _public_label(model.get("alias_of"), identifier=True),
            "quota_bucket_refs": _public_ids(model.get("quota_bucket_refs")),
            "observed_at": _public_iso(model.get("observed_at")) or out["observed_at"],
        }
        for key in ("selectable", "disabled"):
            if type(model.get(key)) is bool:
                safe_model[key] = model[key]
        out["models"].append(safe_model)
    return out


def _public_account(raw: Any) -> dict[str, Any]:
    """Strict account schema, even if a collector or registry contains extra keys."""
    doc = raw if isinstance(raw, dict) else {}
    plan = doc.get("plan_tier")
    plan = plan if isinstance(plan, str) and plan in _TIER_CLASSES else "unknown"
    sources = _public_sources(doc.get("sources"))
    out: dict[str, Any] = {
        "schema_version": 2,
        "account_id": _public_label(doc.get("account_id"), max_len=48, identifier=True),
        "alias": _public_label(doc.get("alias")) or _public_label(doc.get("account_id"), identifier=True),
        "plan_tier": plan, "plan_label": google_accounts.PLAN_TIER_LABELS.get(plan, "Unknown"),
        "status": doc.get("status") if doc.get("status") in ("ready", "pending_login", "logged_out") else "unknown",
        "is_active": doc.get("is_active") is True, "is_duplicate": doc.get("is_duplicate") is True,
        "duplicate_of": _public_label(doc.get("duplicate_of"), max_len=48, identifier=True) or None,
        "sources": sources, "quota_summary": _public_quota(doc.get("quota_summary"), sources["quota"]),
        "tier": _public_tier(doc.get("tier"), plan_tier=plan, source=sources["tier"]),
        "catalog": _public_catalog(doc.get("catalog"), sources["catalog"]),
    }
    masked = doc.get("email_masked")
    out["email_masked"] = masked[:160] if isinstance(masked, str) and re.fullmatch(r"[A-Za-z0-9._%+*-]+\*+[A-Za-z0-9._%+*-]*@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", masked) else ""
    for key in ("created_at", "updated_at", "last_checked_at"):
        out[key] = _public_iso(doc.get(key))
    for key in ("auth_method", "paid_tier_id", "current_tier_id"):
        out[key] = _public_label(doc.get(key), max_len=80, identifier=True)
    reset = doc.get("weekly_reset_utc")
    out["weekly_reset_utc"] = None
    if isinstance(reset, dict):
        wd, hr, mn = reset.get("weekday"), reset.get("hour"), reset.get("minute", 0)
        if all(type(v) is int for v in (wd, hr, mn)) and 0 <= wd <= 6 and 0 <= hr <= 23 and 0 <= mn <= 59:
            out["weekly_reset_utc"] = {"weekday": wd, "hour": hr, "minute": mn}
    out["is_host_adopted"] = doc.get("is_host_adopted") is True
    error = doc.get("last_error")
    out["last_error"] = ELIGIBILITY_LOCATION_ERROR if error == ELIGIBILITY_LOCATION_ERROR else ("Account synchronization failed" if error else "")
    return out


def _public_plan_summary(raw: Any) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    out: dict[str, Any] = {
        "active_account_id": _public_label(doc.get("active_account_id"), max_len=48, identifier=True) or None,
        "for_group": doc.get("for_group") is True, "tiers": [],
    }
    for key in ("total_unique_accounts", "total_slots", "duplicate_slot_count"):
        out[key] = int(_public_number(doc.get(key), maximum=1_000_000) or 0)
    tiers = doc.get("tiers")
    for tier in (tiers[:16] if isinstance(tiers, list) else []):
        if not isinstance(tier, dict):
            continue
        plan = _public_choice(tier.get("plan_tier"), _TIER_CLASSES, "unknown")
        safe: dict[str, Any] = {
            "plan_tier": plan, "plan_label": google_accounts.PLAN_TIER_LABELS.get(plan, "Unknown"),
            "account_ids": _public_ids(tier.get("account_ids")), "pools": {},
        }
        for key in ("unique_accounts", "slot_count", "duplicate_slots"):
            safe[key] = int(_public_number(tier.get(key), maximum=1_000_000) or 0)
        pools = tier.get("pools")
        pools = pools if isinstance(pools, dict) else {}
        for name in ("gemini_5h", "gemini_weekly", "claude_gpt_5h", "claude_gpt_weekly"):
            pool = pools.get(name)
            pool = pool if isinstance(pool, dict) else {}
            safe["pools"][name] = {
                "accounts_with_data": int(_public_number(pool.get("accounts_with_data"), maximum=1_000_000) or 0),
                "total_remaining_fraction": _public_number(pool.get("total_remaining_fraction"), maximum=1_000_000) or 0,
                "avg_remaining_pct": _public_number(pool.get("avg_remaining_pct"), maximum=100),
                "max_remaining_pct": _public_number(pool.get("max_remaining_pct"), maximum=100),
                "exhausted_count": int(_public_number(pool.get("exhausted_count"), maximum=1_000_000) or 0),
                "earliest_reset_at": _public_iso(pool.get("earliest_reset_at")) or None,
            }
        out["tiers"].append(safe)
    return out


def _account_can_recommend(account: dict[str, Any]) -> bool:
    blocked = {"auth_required", "permission_denied", "eligibility_blocked", "verification_required"}
    sources = account["sources"]
    return (
        account["status"] == "ready"
        and account["last_error"] != ELIGIBILITY_LOCATION_ERROR
        and sources["quota"]["outcome"] == "success" and sources["quota"]["freshness"] == "fresh"
        and not any(sources[name]["outcome"] in blocked for name in _SOURCE_NAMES)
    )


def _public_recommendation(raw: Any, group: str) -> dict[str, Any]:
    doc = raw if isinstance(raw, dict) else {}
    candidates = doc.get("candidates")
    safe = [_public_account(acct) for acct in candidates[:128] if isinstance(acct, dict)] if isinstance(candidates, list) else []
    # A recommendation never promotes a failed/old observation to current availability.
    safe = [acct for acct in safe if _account_can_recommend(acct)]
    recommended = _public_account(doc["recommended"]) if isinstance(doc.get("recommended"), dict) else None
    if recommended and not _account_can_recommend(recommended):
        recommended = None
    return {
        "model_group": group, "recommended": recommended, "candidates": safe,
        "reason": _public_label(doc.get("reason"), max_len=240) if recommended else "尚无新鲜且采集成功的同语义额度观察",
    }


def _public_quota_tier_status(raw: Any) -> dict[str, Any]:
    """Allowlist keys, strict booleans and fixed messages; never stringify input."""
    doc = raw if isinstance(raw, dict) else {}
    quota_ok = doc.get("quota_ok") is True
    tier_ok = doc.get("tier_ok") is True
    blocked = not quota_ok and (
        doc.get("eligibility_blocked") is True
        or doc.get("quota_error") == ELIGIBILITY_LOCATION_ERROR
    )
    status: dict[str, Any] = {
        "quota_ok": quota_ok, "tier_ok": tier_ok, "eligibility_blocked": blocked,
    }
    for section, succeeded in (("quota", quota_ok), ("tier", tier_ok)):
        if succeeded:
            continue
        fallback = f"Account {section} collection failed"
        error = doc.get(f"{section}_error")
        status[f"{section}_error"] = (
            "Account state changed during collection"
            if error == "Account state changed during collection" else fallback
        )
    if blocked:
        status["quota_error"] = ELIGIBILITY_LOCATION_ERROR
    if isinstance(doc.get("sources"), dict):
        status["sources"] = _public_sources(doc["sources"])
    receipt = _public_receipt(doc.get("receipt"))
    if receipt:
        status["receipt"] = receipt
    return status


def _strip_forbidden_public_keys(obj: Any, *, depth: int = 0) -> Any:
    """Defense-in-depth recursive sanitizer ensuring forbidden secret/path keys never leave the API."""
    if depth > 12:
        return None
    if isinstance(obj, dict):
        if "account_id" in obj and "quota_summary" in obj:
            return _public_account(obj)
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in _PUBLIC_FORBIDDEN_KEYS:
                continue
            out[k] = _strip_forbidden_public_keys(v, depth=depth + 1)
        return out
    if isinstance(obj, list):
        return [_strip_forbidden_public_keys(item, depth=depth + 1) for item in obj]
    if isinstance(obj, str):
        return scrub_paths_for_public(obj)
    return obj


def _actor_label(sess: dict[str, Any] | None) -> str:
    if not sess:
        return "anonymous"
    uname = str(sess.get("username") or "").strip()
    if uname:
        return _sanitize_slug(uname, max_len=64) or "user"
    bot = _sanitize_slug(sess.get("bot") or "studio", max_len=32) or "studio"
    uid = int(sess.get("user_id") or 0)
    return f"{bot}:#{uid}"


class _AccountsAuditLogger:
    """Anti-symlink `0600` append-only JSONL audit logger for Google account operations."""

    def __init__(self, audit_path: Path) -> None:
        self.audit_path = Path(audit_path)

    def record(
        self,
        *,
        action: str,
        ok: bool,
        sess: dict[str, Any] | None = None,
        account_id: str = "",
        flow_id: str = "",
        error: str = "",
    ) -> None:
        rec = {
            "ts": _utc_iso_now(),
            "actor": _actor_label(sess),
            "role": str((sess or {}).get("role") or "anonymous"),
            "action": str(action)[:64],
            "account_id": _sanitize_slug(account_id, max_len=64) if account_id else "",
            "flow_id": _sanitize_slug(flow_id, max_len=64) if flow_id else "",
            "ok": bool(ok),
            "error": _sanitize_audit_error(error) if error else "",
        }
        line = (json.dumps(rec, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
        try:
            _ensure_secure_dir(self.audit_path.parent, enforce_mode=True)
            _assert_no_symlink_chain(self.audit_path)
            if self.audit_path.is_symlink():
                raise SymlinkSecurityError("Refusing to append audit log to symlink")
            flags = os.O_CREAT | os.O_APPEND | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.audit_path), flags, 0o600)
            try:
                os.chmod(self.audit_path, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    os.write(fd, line)
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)
        except Exception as exc:
            log.warning("Google accounts audit write failed: %s", type(exc).__name__)


class StudioGoogleAccountsService:
    """Studio backend service and aiohttp REST handlers for multi-Google-account management."""

    def __init__(
        self,
        auth_mgr: StudioAuthManager,
        data_sources: StudioDataSources,
        event_hub: StudioEventHub | None = None,
        *,
        root_dir: str | Path | None = None,
        host_token_path: str | Path | None = None,
        audit_log_path: str | Path | None = None,
        recycle_callback: Callable[..., Awaitable[dict[str, Any]] | dict[str, Any]] | None = None,
        account_manager: GoogleAccountManager | None = None,
        login_flow_manager: GoogleLoginFlowManager | None = None,
        http_request_fn: Callable[..., dict[str, Any]] | None = None,
        popen_fn: Callable[..., Any] | None = None,
        auto_adopt_host: bool = True,
        auto_probe_on_login: bool = True,
    ) -> None:
        self.auth_mgr = auth_mgr
        self.data_sources = data_sources
        self.event_hub = event_hub
        self._recycle_callback = recycle_callback

        if account_manager is not None:
            self.account_manager = account_manager
        else:
            eff_root = root_dir if root_dir is not None else getattr(data_sources, "google_accounts_dir", None)
            isolated_ds = bool(getattr(data_sources, "_isolated_mode", False))
            eff_auto_adopt = bool(auto_adopt_host) and (
                host_token_path is not None or (not isolated_ds and root_dir is None)
            )
            eff_host_tok = (
                host_token_path
                if host_token_path is not None
                else (
                    (Path(eff_root) / ".no-host-token")
                    if (isolated_ds or root_dir is not None)
                    else None
                )
            )
            self.account_manager = GoogleAccountManager(
                root_dir=eff_root,
                host_token_path=eff_host_tok,
                quota_cache_file=data_sources.quota_cache_file,
                cost_config_file=data_sources.cost_config_file,
                http_request_fn=http_request_fn,
                popen_fn=popen_fn,
                auto_adopt_host=eff_auto_adopt,
            )

        if login_flow_manager is not None:
            self.login_flows = login_flow_manager
        else:
            self.login_flows = GoogleLoginFlowManager(
                self.account_manager,
                popen_fn=popen_fn,
                auto_probe_on_login=auto_probe_on_login,
            )

        default_audit = Path(
            os.environ.get(
                "AGY_STUDIO_GOOGLE_ACCOUNTS_AUDIT_LOG",
                str(self.auth_mgr.config_dir / "google_accounts_audit.jsonl"),
            )
        )
        self.audit = _AccountsAuditLogger(Path(audit_log_path) if audit_log_path is not None else default_audit)
        # Map session_hash -> identity tuple for identity-level RBAC revocation cleanup
        self._session_identities: dict[str, dict[str, Any]] = {}
        self.auth_mgr.add_revoke_listener(self._on_auth_revoked)

    # ------------------------------------------------------------------ Lifecycle & Revocation
    def on_session_logout(self, session_hash: str) -> int:
        """Cancel and reap all active OAuth flows belonging to a logged-out session."""
        if not isinstance(session_hash, str) or not session_hash:
            return 0
        self._session_identities.pop(session_hash, None)
        return self.login_flows.cancel_flows_for_session(session_hash)

    def on_server_cleanup(self) -> int:
        """Terminate and reap all tracked OAuth subprocesses on server shutdown."""
        self._session_identities.clear()
        return self.login_flows.cleanup_all_flows()

    async def close_all(self) -> int:
        """Async cleanup hook invoked from `app.on_cleanup`."""
        return await asyncio.to_thread(self.on_server_cleanup)

    async def _on_auth_revoked(
        self,
        session_hash: str | None,
        bot: str | None,
        user_id: int | None,
        *,
        username_key: str | None = None,
        exclude_session_hash: str | None = None,
    ) -> None:
        if session_hash:
            await asyncio.to_thread(self.on_session_logout, session_hash)
            return

        targets: list[str] = []
        for sh, ident in list(self._session_identities.items()):
            if exclude_session_hash and sh == exclude_session_hash:
                continue
            matched = False
            if username_key and ident.get("username_key") == username_key:
                matched = True
            elif bot is not None and user_id is not None and ident.get("bot") == bot and ident.get("user_id") == user_id:
                matched = True
            if matched:
                targets.append(sh)
        for sh in targets:
            await asyncio.to_thread(self.on_session_logout, sh)

    # ------------------------------------------------------------------ Audit & SSE Helpers
    def _publish_accounts_updated(
        self,
        *,
        action: str,
        account_id: str = "",
        active_account_id: str | None = None,
    ) -> None:
        if self.event_hub is None:
            return
        payload: dict[str, Any] = {
            "action": str(action)[:48],
            "source": "studio",
            "ts": round(time.time(), 3),
        }
        if account_id:
            payload["account_id"] = _sanitize_slug(account_id, max_len=64)
        if active_account_id is not None:
            payload["active_account_id"] = _sanitize_slug(active_account_id, max_len=64) if active_account_id else None
        self.event_hub.publish("accounts_updated", payload)

    def _load_account_weekly_resets(self) -> dict[str, dict[str, int]]:
        cfg = _read_json_ro(self.data_sources.cost_config_file, {})
        if not isinstance(cfg, dict):
            return {}
        raw_map = cfg.get("account_weekly_resets")
        if not isinstance(raw_map, dict):
            return {}
        out: dict[str, dict[str, int]] = {}
        for aid, rec in raw_map.items():
            if not isinstance(rec, dict):
                continue
            if "weekly_reset_utc_weekday" not in rec or "weekly_reset_utc_hour" not in rec:
                continue
            try:
                wd = int(rec["weekly_reset_utc_weekday"]) % 7
                hr = int(rec["weekly_reset_utc_hour"]) % 24
                mn = int(rec.get("weekly_reset_utc_minute", 0)) % 60
                out[str(aid)] = {"weekday": wd, "hour": hr, "minute": mn}
            except (TypeError, ValueError):
                continue
        return out

    # ------------------------------------------------------------------ Public Snapshot (C1/C6)
    def list_snapshot(self, *, can_edit: bool = False) -> dict[str, Any]:
        """Pure read of cached facts; no collector, refresh or cache write is permitted."""
        accounts = self.account_manager.list_accounts(for_group=False)
        resets_map = self._load_account_weekly_resets()
        enriched: list[dict[str, Any]] = []
        for acct in accounts:
            item = _public_account(acct)
            aid = str(item.get("account_id") or "")
            if aid in resets_map:
                item["weekly_reset_utc"] = resets_map[aid]
            else:
                item["weekly_reset_utc"] = None
            enriched.append(item)

        by_plan = _public_plan_summary(self.account_manager.summarize_plan_quotas(for_group=False))
        rec_cg = _public_recommendation(self.account_manager.recommend_account("claude_gpt", for_group=False), "claude_gpt")
        rec_gem = _public_recommendation(self.account_manager.recommend_account("gemini", for_group=False), "gemini")

        snap = {
            "ok": True,
            "active_account_id": by_plan.get("active_account_id"),
            "accounts": enriched,
            "by_plan": by_plan,
            "recommendation": {
                "claude_gpt": rec_cg,
                "gemini": rec_gem,
            },
            "quota_probe_disabled": False,
            "quota_probe_notice": (
                "身份、令牌、有效档位、额度与模型目录独立记录；列表只读取已有快照。"
                "刷新请求按来源复用缓存、合并或冷却；有效档位不等于账单订阅，目录列出不等于可调用授权。"
            ),
            "can_edit": bool(can_edit),
            "updated_at": _utc_iso_now(),
        }
        return _strip_forbidden_public_keys(snap)

    # ------------------------------------------------------------------ Bridge UDS IPC Recycle (C5)
    def _iter_bridge_ipc_endpoints(self) -> list[tuple[str, Path, str]]:
        ipc_dir = (self.data_sources.bus_dir / "ipc").resolve()
        if not ipc_dir.is_dir():
            return []
        found: list[tuple[str, Path, str]] = []
        try:
            sock_files = sorted(ipc_dir.glob("*.sock"))
        except OSError:
            return []
        for sock_raw in sock_files:
            handle = sock_raw.stem.strip().lower()
            if not handle or "/" in handle or ".." in handle:
                continue
            sock_p = sock_raw.resolve()
            tok_p = (ipc_dir / f"{handle}.token").resolve()
            try:
                sock_p.relative_to(ipc_dir)
                tok_p.relative_to(ipc_dir)
            except ValueError:
                continue
            if not sock_p.exists() or not tok_p.is_file():
                continue
            try:
                tok = tok_p.read_text(encoding="utf-8").strip()
            except OSError:
                continue
            if tok:
                found.append((handle, sock_p, tok))
        return found

    async def _recycle_bridges_after_switch(
        self,
        *,
        account_id: str,
        sess: dict[str, Any],
        reason: str = "studio_activate",
    ) -> list[dict[str, Any]]:
        if self._recycle_callback is not None:
            try:
                res = self._recycle_callback(account_id=account_id, sess=sess, reason=reason)
                if inspect.isawaitable(res):
                    res = await res
                if isinstance(res, list):
                    return res
                if isinstance(res, dict):
                    return [res]
                return [{"handle": "callback", "ok": True}]
            except Exception as exc:
                log.warning("Google accounts recycle_callback failed: %s", type(exc).__name__)
                return [{"handle": "callback", "ok": False, "error": _sanitize_audit_error(exc)}]

        endpoints = self._iter_bridge_ipc_endpoints()
        results: list[dict[str, Any]] = []
        payload = {
            "user_id": int(sess["user_id"]),
            "actor_username": str(sess.get("username") or "")[:64],
            "account_id": account_id,
            "reason": reason,
        }
        for handle, sock_p, tok in endpoints:
            connector = aiohttp.UnixConnector(path=str(sock_p))
            try:
                async with aiohttp.ClientSession(connector=connector) as cli:
                    async with cli.post(
                        "http://localhost/ipc/accounts/recycle",
                        headers={
                            "X-Bridge-IPC-Token": tok,
                            "Content-Type": "application/json",
                        },
                        json=payload,
                        timeout=aiohttp.ClientTimeout(total=5.0),
                    ) as resp:
                        raw_txt = await resp.text()
                        try:
                            data = json.loads(raw_txt) if raw_txt else {}
                        except Exception:
                            data = {}
                        ok_ipc = resp.status == 200 and bool(isinstance(data, dict) and data.get("ok"))
                        entry: dict[str, Any] = {
                            "handle": _sanitize_slug(handle, max_len=64),
                            "ok": ok_ipc,
                            "status": resp.status,
                        }
                        if isinstance(data, dict) and "recycled" in data:
                            entry["recycled"] = bool(data.get("recycled"))
                        if not ok_ipc:
                            entry["error"] = _sanitize_audit_error(
                                (data.get("error") if isinstance(data, dict) else "") or f"HTTP {resp.status}"
                            )
                        results.append(entry)
            except Exception as exc:
                log.info("Bridge IPC recycle skipped for %s (offline): %s", handle, type(exc).__name__)
                results.append({
                    "handle": _sanitize_slug(handle, max_len=64),
                    "ok": False,
                    "status": "offline",
                    "error": "Bridge IPC offline",
                })
        return results

    # ------------------------------------------------------------------ Four-Layer Write Gate (C1)
    async def _enforce_write_gate(
        self,
        request: web.Request,
        *,
        action: str,
        account_id: str = "",
        flow_id: str = "",
    ) -> tuple[bool, dict[str, Any] | None, web.Response | None]:
        # Gate 1a: Origin required & strictly same-origin
        ok_orig, err_orig = self.auth_mgr.check_same_origin(request, require_origin=True)
        if not ok_orig:
            self.audit.record(
                action=action,
                ok=False,
                account_id=account_id,
                flow_id=flow_id,
                error="denied_origin",
            )
            return False, None, studio_auth_error(err_orig, status=403)

        # Gate 1b: Sec-Fetch-Site validation
        sfs = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if sfs and sfs not in ("same-origin", "none"):
            self.audit.record(
                action=action,
                ok=False,
                account_id=account_id,
                flow_id=flow_id,
                error="denied_sec_fetch_site",
            )
            return False, None, studio_auth_error("Sec-Fetch-Site 跨站写请求已拦截", status=403)

        # Gate 2: Non-simple Content-Type: application/json
        if _extract_media_type(request) != "application/json":
            self.audit.record(
                action=action,
                ok=False,
                account_id=account_id,
                flow_id=flow_id,
                error="denied_content_type",
            )
            return False, None, studio_auth_error(
                "写接口仅接受 Content-Type: application/json",
                status=415,
            )

        # Gate 3: Authenticated session + !must_change_password
        ok_auth, sess, err_auth, status_code = await self.auth_mgr.authenticate_request(request)
        if not ok_auth or not sess:
            self.audit.record(
                action=action,
                ok=False,
                account_id=account_id,
                flow_id=flow_id,
                error=f"denied_auth:{status_code}",
            )
            return False, None, studio_auth_error(err_auth, status=status_code)

        # Gate 4a: Constant-time X-Studio-CSRF check
        ok_csrf, err_csrf = self.auth_mgr.check_csrf(request, sess)
        if not ok_csrf:
            self.audit.record(
                action=action,
                ok=False,
                sess=sess,
                account_id=account_id,
                flow_id=flow_id,
                error="denied_csrf",
            )
            return False, None, studio_auth_error(err_csrf, status=403)

        # Gate 4b: Live RBAC role == admin
        if sess.get("role") != "admin":
            self.audit.record(
                action=action,
                ok=False,
                sess=sess,
                account_id=account_id,
                flow_id=flow_id,
                error="denied_rbac",
            )
            return False, None, studio_auth_error(
                "只读权限（readonly）禁止执行写操作",
                status=403,
            )

        return True, sess, None

    async def _parse_write_body(
        self,
        request: web.Request,
        *,
        sess: dict[str, Any],
        action: str,
        allowed_keys: frozenset[str],
        allow_empty: bool,
        account_id: str = "",
        flow_id: str = "",
    ) -> tuple[bool, dict[str, Any] | None, web.Response | None]:
        ok_body, body, body_sc, body_outcome, body_err = await _read_bounded_json_body(
            request,
            max_bytes=MAX_PROMPT_BODY_BYTES,
            allow_empty=allow_empty,
        )
        if not ok_body or body is None:
            self.audit.record(
                action=action,
                ok=False,
                sess=sess,
                account_id=account_id,
                flow_id=flow_id,
                error=body_outcome,
            )
            return False, None, web.json_response(
                {"ok": False, "source": "studio_api", "error": body_err},
                status=body_sc,
            )

        bad_forb = _find_forbidden_key_recursive(body, _FORBIDDEN_MUTATION_KEYS)
        if bad_forb is not None:
            self.audit.record(
                action=action,
                ok=False,
                sess=sess,
                account_id=account_id,
                flow_id=flow_id,
                error=f"denied_forbidden_field:{bad_forb}",
            )
            return False, None, web.json_response(
                {"ok": False, "source": "studio_api", "error": f"禁止传入受限字段: {bad_forb}"},
                status=400,
            )

        unknown = set(body.keys()) - allowed_keys
        if unknown:
            self.audit.record(
                action=action,
                ok=False,
                sess=sess,
                account_id=account_id,
                flow_id=flow_id,
                error="denied_unknown_field",
            )
            return False, None, web.json_response(
                {"ok": False, "source": "studio_api", "error": f"存在未允许的字段: {sorted(unknown)[0]}"},
                status=400,
            )

        return True, body, None

    # ------------------------------------------------------------------ REST Handlers

    # GET /api/google-accounts
    async def handle_list_accounts(self, request: web.Request) -> web.Response:
        ok, sess, err, status_code = await self.auth_mgr.authenticate_request(request)
        if not ok or not sess:
            return studio_auth_error(err, status=status_code)
        can_edit = sess.get("role") == "admin"
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=can_edit)
        return web.json_response(snap)

    # POST /api/google-accounts
    async def handle_add_account(self, request: web.Request) -> web.Response:
        ok_gate, sess, err_resp = await self._enforce_write_gate(request, action="add")
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        ok_body, body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="add",
            allowed_keys=_ALLOWED_ADD_KEYS,
            allow_empty=False,
        )
        if not ok_body or body is None:
            assert body_resp is not None
            return body_resp

        raw_aid = body.get("account_id")
        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="add", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "account_id 格式非法，仅允许 ^[a-z0-9][a-z0-9_-]{0,47}$"},
                status=400,
            )

        raw_alias = body.get("alias")
        if raw_alias is not None and not isinstance(raw_alias, str):
            self.audit.record(action="add", ok=False, sess=sess, account_id=aid, error="invalid_alias_type")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "alias 必须为字符串"},
                status=400,
            )

        try:
            acct = await asyncio.to_thread(self.account_manager.add_account, aid, raw_alias)
        except SymlinkSecurityError as exc:
            self.audit.record(action="add", ok=False, sess=sess, account_id=aid, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": scrub_paths_for_public(str(exc))},
                status=403,
            )
        except AccountError as exc:
            msg = scrub_paths_for_public(str(exc))
            sc = 409 if "already exists" in msg.lower() else 400
            self.audit.record(action="add", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=sc)

        self.audit.record(action="add", ok=True, sess=sess, account_id=aid)
        self._publish_accounts_updated(action="add", account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "account": acct,
                "snapshot": snap,
            }),
            status=201,
        )

    # PATCH /api/google-accounts/{account_id}
    async def handle_update_account(self, request: web.Request) -> web.Response:
        raw_aid = request.match_info.get("account_id") or ""
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="update", account_id=raw_aid
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="update", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "非法的 account_id 格式"},
                status=400,
            )

        ok_body, body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="update",
            allowed_keys=_ALLOWED_PATCH_KEYS,
            allow_empty=False,
            account_id=aid,
        )
        if not ok_body or body is None:
            assert body_resp is not None
            return body_resp

        if not body:
            self.audit.record(action="update", ok=False, sess=sess, account_id=aid, error="empty_patch")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "至少提供一个可更新字段"},
                status=400,
            )

        new_alias: str | None = None
        if "alias" in body:
            raw_alias = body.get("alias")
            if not isinstance(raw_alias, str) or not raw_alias.strip():
                self.audit.record(action="update", ok=False, sess=sess, account_id=aid, error="invalid_alias")
                return web.json_response(
                    {"ok": False, "source": "studio_api", "error": "alias 必须为非空字符串"},
                    status=400,
                )
            new_alias = sanitize_alias(raw_alias, aid)

        has_reset_patch = any(
            k in body for k in ("weekly_reset_utc_weekday", "weekly_reset_utc_hour", "weekly_reset_utc_minute")
        )
        wd_val: int | None = None
        hr_val: int | None = None
        mn_val: int | None = None
        if has_reset_patch:
            def _parse_int_range(key: str, lo: int, hi: int) -> tuple[bool, int | None]:
                if key not in body or body[key] is None:
                    return True, None
                v = body[key]
                if isinstance(v, bool) or not isinstance(v, int):
                    return False, None
                if v < lo or v > hi:
                    return False, None
                return True, v

            ok_wd, wd_val = _parse_int_range("weekly_reset_utc_weekday", 0, 6)
            ok_hr, hr_val = _parse_int_range("weekly_reset_utc_hour", 0, 23)
            ok_mn, mn_val = _parse_int_range("weekly_reset_utc_minute", 0, 59)
            if not (ok_wd and ok_hr and ok_mn):
                self.audit.record(action="update", ok=False, sess=sess, account_id=aid, error="invalid_weekly_reset")
                return web.json_response(
                    {
                        "ok": False,
                        "source": "studio_api",
                        "error": "每周重置锚点参数非法（weekday: 0..6, hour: 0..23, minute: 0..59）",
                    },
                    status=400,
                )

        def _apply_update() -> dict[str, Any]:
            with self.account_manager._exclusive_lock():
                reg = self.account_manager._load_registry_locked()
                accounts = reg.get("accounts") or {}
                if aid not in accounts:
                    raise KeyError(f"Account '{aid}' not found")
                rec = accounts[aid]
                if new_alias is not None:
                    rec["alias"] = new_alias
                    rec["updated_at"] = _utc_iso_now()
                    self.account_manager._save_registry_locked(reg)
                dup_map = self.account_manager._compute_duplicates(reg)
                pub = to_public_dict(
                    rec,
                    active_account_id=reg.get("active_account_id"),
                    is_duplicate=(aid in dup_map),
                    duplicate_of=dup_map.get(aid),
                )

            if has_reset_patch:
                cur_wd, cur_hr, cur_mn = cost_usage.load_weekly_reset_utc(
                    str(self.data_sources.cost_config_file),
                    account_id=aid,
                )
                eff_wd = cur_wd if wd_val is None else wd_val
                eff_hr = cur_hr if hr_val is None else hr_val
                eff_mn = cur_mn if mn_val is None else mn_val
                cost_usage.save_weekly_reset_utc(
                    str(self.data_sources.cost_config_file),
                    eff_wd,
                    eff_hr,
                    eff_mn,
                    account_id=aid,
                )
                pub["weekly_reset_utc"] = {"weekday": eff_wd, "hour": eff_hr, "minute": eff_mn}
            else:
                resets = self._load_account_weekly_resets()
                pub["weekly_reset_utc"] = resets.get(aid)
            return pub

        try:
            pub_acct = await asyncio.to_thread(_apply_update)
        except KeyError:
            self.audit.record(action="update", ok=False, sess=sess, account_id=aid, error="not_found")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": f"账号 '{aid}' 不存在"},
                status=404,
            )
        except Exception as exc:
            msg = scrub_paths_for_public(str(exc))
            self.audit.record(action="update", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=400)

        self.audit.record(action="update", ok=True, sess=sess, account_id=aid)
        self._publish_accounts_updated(action="update", account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "account": pub_acct,
                "snapshot": snap,
            })
        )

    # DELETE /api/google-accounts/{account_id}
    async def handle_delete_account(self, request: web.Request) -> web.Response:
        raw_aid = request.match_info.get("account_id") or ""
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="delete", account_id=raw_aid
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="delete", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "非法的 account_id 格式"},
                status=400,
            )

        ok_body, _body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="delete",
            allowed_keys=frozenset(),
            allow_empty=True,
            account_id=aid,
        )
        if not ok_body:
            assert body_resp is not None
            return body_resp

        await asyncio.to_thread(self.login_flows.cancel_flows_for_account, aid)
        try:
            res = await asyncio.to_thread(self.account_manager.delete_account, aid)
        except SymlinkSecurityError as exc:
            msg = scrub_paths_for_public(str(exc))
            self.audit.record(action="delete", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=403)
        except AccountError as exc:
            msg = scrub_paths_for_public(str(exc))
            sc = 404 if "not found" in msg.lower() else 400
            self.audit.record(action="delete", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=sc)

        self.audit.record(action="delete", ok=True, sess=sess, account_id=aid)
        self._publish_accounts_updated(action="delete", account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "account_id": aid,
                "was_active": bool(res.get("was_active", False)),
                "snapshot": snap,
            })
        )

    # POST /api/google-accounts/{account_id}/login/start
    async def handle_start_login(self, request: web.Request) -> web.Response:
        raw_aid = request.match_info.get("account_id") or ""
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="login_start", account_id=raw_aid
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="login_start", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "非法的 account_id 格式"},
                status=400,
            )

        ok_body, body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="login_start",
            allowed_keys=_ALLOWED_LOGIN_START_KEYS,
            allow_empty=True,
            account_id=aid,
        )
        if not ok_body or body is None:
            assert body_resp is not None
            return body_resp

        raw_alias = body.get("alias")
        if raw_alias is not None and not isinstance(raw_alias, str):
            self.audit.record(action="login_start", ok=False, sess=sess, account_id=aid, error="invalid_alias")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "alias 必须为字符串"},
                status=400,
            )

        timeout_sec = google_accounts.DEFAULT_LOGIN_TIMEOUT_SEC
        if "timeout_sec" in body and body["timeout_sec"] is not None:
            raw_t = body["timeout_sec"]
            if isinstance(raw_t, bool) or not isinstance(raw_t, (int, float)) or raw_t <= 0:
                self.audit.record(action="login_start", ok=False, sess=sess, account_id=aid, error="invalid_timeout")
                return web.json_response(
                    {"ok": False, "source": "studio_api", "error": "timeout_sec 必须为正数"},
                    status=400,
                )
            timeout_sec = min(float(raw_t), google_accounts.MAX_LOGIN_TIMEOUT_SEC)

        session_hash = str(sess["session_hash"])
        self._session_identities[session_hash] = {
            "bot": str(sess.get("bot") or ""),
            "user_id": int(sess.get("user_id") or 0),
            "username_key": str(sess.get("username") or "").strip().lower(),
        }

        try:
            flow = await asyncio.to_thread(
                self.login_flows.start_login,
                aid,
                alias=raw_alias,
                owner_session_id=session_hash,
                timeout_sec=timeout_sec,
            )
        except SymlinkSecurityError as exc:
            msg = scrub_paths_for_public(str(exc))
            self.audit.record(action="login_start", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=403)
        except Exception as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="login_start", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": msg or "启动无头 OAuth 登录失败"},
                status=500,
            )

        fid = str(flow.get("flow_id") or "")
        self.audit.record(action="login_start", ok=True, sess=sess, account_id=aid, flow_id=fid)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "flow": flow,
            }),
            status=201,
        )

    # GET /api/google-accounts/login/{flow_id}
    async def handle_get_login_status(self, request: web.Request) -> web.Response:
        ok, sess, err, status_code = await self.auth_mgr.authenticate_request(request)
        if not ok or not sess:
            return studio_auth_error(err, status=status_code)
        if sess.get("role") != "admin":
            return studio_auth_error("只读权限（readonly）禁止查看 OAuth 登录流状态", status=403)

        flow_id = str(request.match_info.get("flow_id") or "").strip()
        try:
            flow = await asyncio.to_thread(
                self.login_flows.get_flow,
                flow_id,
                str(sess["session_hash"]),
            )
        except PermissionError:
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "跨会话访问 OAuth 登录流已被拒绝"},
                status=403,
            )
        except FlowNotFoundError:
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "未找到对应的 OAuth 登录流"},
                status=404,
            )

        # Defense-in-depth: GET status NEVER contains oauth_state, auth_url, or profile_dir
        safe_flow = dict(flow)
        safe_flow.pop("oauth_state", None)
        safe_flow.pop("auth_url", None)
        safe_flow.pop("profile_dir", None)
        return web.json_response(_strip_forbidden_public_keys({"ok": True, "flow": safe_flow}))

    # POST /api/google-accounts/login/{flow_id}/submit
    async def handle_submit_login(self, request: web.Request) -> web.Response:
        flow_id = str(request.match_info.get("flow_id") or "").strip()
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="login_submit", flow_id=flow_id
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        ok_body, body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="login_submit",
            allowed_keys=_ALLOWED_LOGIN_SUBMIT_KEYS,
            allow_empty=False,
            flow_id=flow_id,
        )
        if not ok_body or body is None:
            assert body_resp is not None
            return body_resp

        raw_code = body.get("code_or_url")
        if raw_code is None:
            raw_code = body.get("callback_url")
        if raw_code is None:
            raw_code = body.get("code")
        if not isinstance(raw_code, str) or not raw_code.strip():
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error="missing_code_or_url")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "请提供 OAuth 授权码或官方回调链接"},
                status=400,
            )

        try:
            flow = await asyncio.to_thread(
                self.login_flows.submit_code,
                flow_id,
                raw_code,
                str(sess["session_hash"]),
            )
        except PermissionError:
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error="cross_session_denied")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "跨会话提交 OAuth 授权码已被拒绝"},
                status=403,
            )
        except FlowNotFoundError:
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error="flow_not_found")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "未找到对应的 OAuth 登录流"},
                status=404,
            )
        except FlowConflictError as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error=msg)
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": msg or "OAuth 登录流已结束或已提交"},
                status=409,
            )
        except ValueError as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error=msg)
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": msg or "授权码或回调链接校验失败"},
                status=400,
            )
        except SymlinkSecurityError as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=403)
        except Exception as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="login_submit", ok=False, sess=sess, flow_id=flow_id, error=msg)
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": msg or "OAuth 登录完成失败"},
                status=500,
            )

        aid = str(flow.get("account_id") or "")
        self.audit.record(action="login_submit", ok=True, sess=sess, account_id=aid, flow_id=flow_id)
        self._publish_accounts_updated(action="login_completed", account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "flow": flow,
                "snapshot": snap,
            })
        )

    # POST /api/google-accounts/login/{flow_id}/cancel
    async def handle_cancel_login(self, request: web.Request) -> web.Response:
        flow_id = str(request.match_info.get("flow_id") or "").strip()
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="login_cancel", flow_id=flow_id
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        ok_body, _body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="login_cancel",
            allowed_keys=frozenset(),
            allow_empty=True,
            flow_id=flow_id,
        )
        if not ok_body:
            assert body_resp is not None
            return body_resp

        try:
            flow = await asyncio.to_thread(
                self.login_flows.cancel_flow,
                flow_id,
                str(sess["session_hash"]),
            )
        except PermissionError:
            self.audit.record(action="login_cancel", ok=False, sess=sess, flow_id=flow_id, error="cross_session_denied")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "跨会话取消 OAuth 登录流已被拒绝"},
                status=403,
            )
        except FlowNotFoundError:
            self.audit.record(action="login_cancel", ok=False, sess=sess, flow_id=flow_id, error="flow_not_found")
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "未找到对应的 OAuth 登录流"},
                status=404,
            )

        aid = str(flow.get("account_id") or "")
        self.audit.record(action="login_cancel", ok=True, sess=sess, account_id=aid, flow_id=flow_id)
        return web.json_response(_strip_forbidden_public_keys({"ok": True, "flow": flow}))

    # POST /api/google-accounts/{account_id}/logout
    async def handle_logout_account(self, request: web.Request) -> web.Response:
        raw_aid = request.match_info.get("account_id") or ""
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="logout", account_id=raw_aid
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="logout", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "非法的 account_id 格式"},
                status=400,
            )

        ok_body, _body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="logout",
            allowed_keys=frozenset(),
            allow_empty=True,
            account_id=aid,
        )
        if not ok_body:
            assert body_resp is not None
            return body_resp

        await asyncio.to_thread(self.login_flows.cancel_flows_for_account, aid)
        try:
            res = await asyncio.to_thread(self.account_manager.logout_account, aid)
        except SymlinkSecurityError as exc:
            msg = scrub_paths_for_public(str(exc))
            self.audit.record(action="logout", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=403)
        except AccountError as exc:
            msg = scrub_paths_for_public(str(exc))
            sc = 404 if "not found" in msg.lower() else 400
            self.audit.record(action="logout", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=sc)

        self.audit.record(action="logout", ok=True, sess=sess, account_id=aid)
        self._publish_accounts_updated(action="logout", account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "account": res.get("account"),
                "was_active": bool(res.get("was_active", False)),
                "snapshot": snap,
            })
        )

    # POST /api/google-accounts/{account_id}/activate
    async def handle_activate_account(self, request: web.Request) -> web.Response:
        raw_aid = request.match_info.get("account_id") or ""
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="activate", account_id=raw_aid
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="activate", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "非法的 account_id 格式"},
                status=400,
            )

        ok_body, _body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="activate",
            allowed_keys=frozenset(),
            allow_empty=True,
            account_id=aid,
        )
        if not ok_body:
            assert body_resp is not None
            return body_resp

        try:
            sw = await asyncio.to_thread(self.account_manager.switch_account, aid)
        except SymlinkSecurityError as exc:
            msg = scrub_paths_for_public(str(exc))
            self.audit.record(action="activate", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=403)
        except AccountError as exc:
            msg = scrub_paths_for_public(str(exc))
            sc = 404 if "not found" in msg.lower() else 400
            self.audit.record(action="activate", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=sc)

        recycle_results = await self._recycle_bridges_after_switch(
            account_id=aid,
            sess=sess,
            reason="studio_activate",
        )

        self.audit.record(action="activate", ok=True, sess=sess, account_id=aid)
        self._publish_accounts_updated(action="activate", account_id=aid, active_account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "previous_account_id": sw.get("previous_account_id"),
                "active_account_id": aid,
                "switched": bool(sw.get("switched", False)),
                "account": sw.get("account"),
                "recycle_results": recycle_results,
                "snapshot": snap,
            })
        )

    # POST /api/google-accounts/{account_id}/refresh-quota
    async def handle_refresh_account(self, request: web.Request) -> web.Response:
        raw_aid = request.match_info.get("account_id") or ""
        ok_gate, sess, err_resp = await self._enforce_write_gate(
            request, action="refresh", account_id=raw_aid
        )
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        try:
            aid = validate_account_id(raw_aid)
        except ValueError as exc:
            self.audit.record(action="refresh", ok=False, sess=sess, error=str(exc))
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": "非法的 account_id 格式"},
                status=400,
            )

        ok_body, _body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="refresh",
            allowed_keys=frozenset(),
            allow_empty=True,
            account_id=aid,
        )
        if not ok_body:
            assert body_resp is not None
            return body_resp

        try:
            identity_result = await asyncio.to_thread(self.account_manager.refresh_account, aid)
        except SymlinkSecurityError as exc:
            msg = scrub_paths_for_public(str(exc))
            self.audit.record(action="refresh", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=403)
        except AccountError as exc:
            msg = scrub_paths_for_public(str(exc))
            sc = 404 if "no target" in msg.lower() or "not found" in msg.lower() else 400
            self.audit.record(action="refresh", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response({"ok": False, "source": "studio_api", "error": msg}, status=sc)
        except GoogleProbeError as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="refresh", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response(
                {"ok": False, "source": "upstream", "error": msg or "Google 身份同步失败"},
                status=502,
            )
        except Exception as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="refresh", ok=False, sess=sess, account_id=aid, error=msg)
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": msg or "同步账号身份失败"},
                status=500,
            )

        # Native quota & tier collection for this account;
        # identity success and quota/tier partial failure are distinct outcomes.
        try:
            qt_res = await asyncio.to_thread(self.account_manager.refresh_account_quota_and_tier, aid)
        except Exception:
            qt_res = None
        quota_tier = _merge_identity_receipt(_public_quota_tier_status(qt_res), identity_result)
        self.audit.record(
            action="refresh", ok=quota_tier["quota_ok"] and quota_tier["tier_ok"],
            sess=sess, account_id=aid,
            error=quota_tier.get("quota_error") or quota_tier.get("tier_error") or "",
        )
        self._publish_accounts_updated(action="refresh", account_id=aid)
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        current_account = next((item for item in snap["accounts"] if item["account_id"] == aid), None)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                **({"account": current_account} if current_account else {}),
                "quota_tier": quota_tier,
                "snapshot": snap,
            })
        )

    # POST /api/google-accounts/refresh-all
    async def handle_refresh_all(self, request: web.Request) -> web.Response:
        ok_gate, sess, err_resp = await self._enforce_write_gate(request, action="refresh_all")
        if not ok_gate or not sess:
            assert err_resp is not None
            return err_resp

        ok_body, _body, body_resp = await self._parse_write_body(
            request,
            sess=sess,
            action="refresh_all",
            allowed_keys=frozenset(),
            allow_empty=True,
        )
        if not ok_body:
            assert body_resp is not None
            return body_resp

        try:
            res = await asyncio.to_thread(self.account_manager.refresh_all_accounts)
        except Exception as exc:
            msg = _sanitize_audit_error(exc)
            self.audit.record(action="refresh_all", ok=False, sess=sess, error=msg)
            return web.json_response(
                {"ok": False, "source": "studio_api", "error": msg or "批量同步账号身份失败"},
                status=500,
            )

        identity_errors = res.get("errors")
        errs = dict(identity_errors) if isinstance(identity_errors, dict) else {}
        identity_results = {item["account_id"]: item for item in (res.get("refreshed") or [])
                            if isinstance(item, dict) and isinstance(item.get("account_id"), str)}
        # Native facts for every logged-in account; per-account failures never
        # abort the snapshot response.
        quota_tier: dict[str, dict[str, Any]] = {}
        try:
            qt_res = await asyncio.to_thread(self.account_manager.refresh_all_quotas_and_tiers)
            for raw_aid, raw_status in (qt_res.get("results") or {}).items():
                try:
                    aid = validate_account_id(raw_aid)
                except (TypeError, ValueError):
                    errs.setdefault("quota_tier", "配额/订阅采集失败")
                    continue
                status = _merge_identity_receipt(_public_quota_tier_status(raw_status), identity_results.get(aid))
                quota_tier[aid] = status
                if not (status["quota_ok"] and status["tier_ok"]):
                    errs.setdefault(aid, status.get("quota_error") or status["tier_error"])
        except Exception:
            errs.setdefault("quota_tier", "配额/订阅采集失败")

        self.audit.record(
            action="refresh_all",
            ok=(len(errs) == 0),
            sess=sess,
            error=("; ".join(f"{k}:{v}" for k, v in errs.items()) if errs else ""),
        )
        self._publish_accounts_updated(action="refresh_all")
        snap = await asyncio.to_thread(self.list_snapshot, can_edit=True)
        return web.json_response(
            _strip_forbidden_public_keys({
                "ok": True,
                "all_succeeded": len(errs) == 0,
                "quota_tier": quota_tier,
                "refreshed": res.get("refreshed") or [],
                "errors": errs,
                "snapshot": snap,
            })
        )


GoogleAccountsService = StudioGoogleAccountsService

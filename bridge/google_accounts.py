#!/usr/bin/env python3
"""Multi-Google-Account OAuth login, isolated profile storage, identity sync, and multi-plan compatibility.

Shared core module for both Telegram Bridge (M1) and AGY Studio (M2).

Security invariants:
- Strict `account_id` whitelist (`^[a-z0-9][a-z0-9_-]{0,47}$`) rejecting traversal & prototype-pollution names.
- Isolated per-account storage under `<accounts_root>/profiles/<sha256(account_id)>/antigravity-acp/antigravity-oauth-token`.
- Directories enforced to `0700`, files enforced to `0600`, anti-symlink (`is_symlink` + `O_NOFOLLOW`) fail-closed.
- Atomic writes via same-directory `O_CREAT|O_EXCL` (`0600`) temp file + `fsync` + `os.replace`.
- Zero plaintext tokens/OAuth secrets in `registry.json`, public dicts, GET responses, or logs.
- Headless OAuth login via `agy acp --gemini-dir <dir> --app-data-dir antigravity-acp --login` with
  `start_new_session=True`, `AGY_CLI_DISABLE_AUTO_UPDATE=1`, `SSH_CONNECTION="127.0.0.1 0 127.0.0.1 0"`,
  stripped GUI/keyring env vars, constant-time `owner_session_id` + `oauth_state` validation,
  TTL expiry + anti-replay, and `os.killpg` teardown.
- Direct HTTPS requests strictly restricted to `https://www.googleapis.com/oauth2/v2/userinfo` only
  (host + exact path fail-closed), `HTTPRedirectHandler` blocking all 3xx redirects fail-closed,
  `timeout <= 10.0s`, and bounded `<= 512 KiB` reads. Unofficial internal quota probing is permanently disabled.
- Credential-fingerprint (`sha256(b"google-account\\x00" + userinfo_id)`) deduplication across account slots.
"""

from __future__ import annotations

from contextlib import contextmanager
import datetime
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import subprocess
import tempfile
import sys
import threading
import time
from typing import Any, Callable, Iterator
import urllib.error
import urllib.parse
import urllib.request
import uuid

# ---------------------------------------------------------------------------
# Constants & Strict Allowlists
# ---------------------------------------------------------------------------

ACCOUNT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,47}$")
FORBIDDEN_ACCOUNT_IDS = frozenset({".", "..", "__proto__", "constructor", "prototype"})

OAUTH_CODE_RE = re.compile(r"^[A-Za-z0-9/_.~+=-]{8,512}$")
GOOGLE_AUTH_URL_RE = re.compile(re.escape("https://accounts.google.com/o/oauth2/auth?") + r"[^\s\"'<>]+")

GOOGLE_USERINFO_URL = "https://www.googleapis.com/oauth2/v2/userinfo"
ALLOWED_GOOGLE_USERINFO_PATH = "/oauth2/v2/userinfo"

ALLOWED_GOOGLE_PROBE_HOSTS = frozenset({
    "www.googleapis.com",
})

ALLOWED_OAUTH_CALLBACK_HOST = "antigravity.google"
ALLOWED_OAUTH_CALLBACK_PATH = "/oauth-callback"

MAX_PROBE_TIMEOUT_SEC = 10.0
MAX_PROBE_RESPONSE_BYTES = 512 * 1024  # 512 KiB hard bound
DEFAULT_LOGIN_TIMEOUT_SEC = 300.0
MAX_LOGIN_TIMEOUT_SEC = 300.0
DEFAULT_URL_WAIT_TIMEOUT_SEC = 15.0
DEFAULT_SUBMIT_WAIT_TIMEOUT_SEC = 30.0
DEFAULT_REFRESH_SUBPROC_TIMEOUT_SEC = 15.0

PLAN_TIER_LABELS = {
    "ultra": "Google AI Ultra",
    "pro": "Google AI Pro",
    "enterprise": "Enterprise",
    "free": "Free",
    "unknown": "Unknown",
}

PLAN_TIER_PRIORITY = {
    "ultra": 4,
    "pro": 3,
    "enterprise": 2,
    "free": 1,
    "unknown": 0,
}

_FORBIDDEN_REGISTRY_SECRET_KEYS = frozenset({
    "access_token",
    "refresh_token",
    "id_token",
    "code_verifier",
    "oauth_state",
    "token",
    "client_secret",
    "password",
    "secret",
})

_STRIPPED_SUBPROCESS_ENV_KEYS = (
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "BROWSER",
    "OPENAI_BASE_URL",
    "OPENAI_API_KEY",
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
)

# Secret redaction regexes
_REDACT_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{4,}")
_REDACT_YA29_RE = re.compile(r"\bya29\.[A-Za-z0-9._~+/-]{4,}")
_REDACT_REFRESH_1_RE = re.compile(r"(?<![A-Za-z0-9_])1//[A-Za-z0-9._~+/-]{4,}")
_REDACT_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")
_REDACT_KV_SECRET_RE = re.compile(
    r"""(?i)(["']?(?:access_token|refresh_token|id_token|code_verifier|oauth_state|client_secret|authorization)["']?\s*[:=]\s*)(["'][^"'\r\n]*["']|[^\s,;}\]]+)"""
)
_EMAIL_IN_TEXT_RE = re.compile(r"(?<![A-Za-z0-9._%*+-])[A-Za-z0-9._%*+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_AT_DOMAIN_RE = re.compile(r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_ABS_HOME_PATH_RE = re.compile(r"(?:/home/[A-Za-z0-9._-]+(?:/[^\s\"'<>]*)?|/Users/[A-Za-z0-9._-]+(?:/[^\s\"'<>]*)?|~/[^\s\"'<>]*)")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

ELIGIBILITY_LOCATION_ERROR = "Account is not eligible for Antigravity in its current location"


class AccountError(ValueError):
    """Base error for Google account storage/validation failures."""


class AccountEligibilityError(AccountError):
    """Official location eligibility failure; arbitrary upstream text never escapes."""

    def __init__(self, message: str = ELIGIBILITY_LOCATION_ERROR) -> None:
        super().__init__(ELIGIBILITY_LOCATION_ERROR)


def _is_location_eligibility_error(stderr: Any) -> bool:
    """Require eligibility failure and explicit regional unavailability."""
    if not isinstance(stderr, str) or len(stderr) > MAX_PROBE_RESPONSE_BYTES:
        return False
    message = " ".join(stderr.lower().split())
    return bool(
        re.search(r"\b(?:eligibility check failed|not eligible for antigravity)\b", message)
        and re.search(
            r"\bnot\s+(?:currently\s+)?(?:available|supported)\s+in\s+your\s+"
            r"(?:location|region|country)\b", message,
        )
    )


class SymlinkSecurityError(AccountError):
    """Raised fail-closed whenever a symlink is encountered on a managed or host credential path."""


class FlowNotFoundError(KeyError):
    """Raised when an OAuth login flow ID does not exist."""


class FlowConflictError(RuntimeError):
    """Raised when attempting to replay or act on an already submitted/finished/expired flow."""


class GoogleProbeError(RuntimeError):
    """Raised when a direct Google HTTPS probe fails or is blocked fail-closed."""

    def __init__(self, message: str, *, status_code: int | None = None,
                 error_code: str = "", retry_after_sec: float | None = None) -> None:
        super().__init__(redact_secrets(str(message)))
        self.status_code = status_code
        self.error_code = error_code
        self.retry_after_sec = retry_after_sec


# ---------------------------------------------------------------------------
# Sanitization, Validation, & Fingerprinting Helpers
# ---------------------------------------------------------------------------

def redact_secrets(text: Any) -> str:
    """Scrub OAuth tokens, Bearer headers, JWTs, refresh tokens, and sensitive KV values."""
    if text is None:
        return ""
    s = str(text)
    s = _REDACT_BEARER_RE.sub("Bearer [REDACTED]", s)
    s = _REDACT_YA29_RE.sub("[REDACTED_TOKEN]", s)
    s = _REDACT_REFRESH_1_RE.sub("[REDACTED_REFRESH]", s)
    s = _REDACT_JWT_RE.sub("[REDACTED_JWT]", s)
    s = _REDACT_KV_SECRET_RE.sub(r"\1[REDACTED]", s)
    return s


def scrub_paths_for_public(text: Any) -> str:
    """Remove local home-directory paths and secrets from user-facing messages."""
    s = redact_secrets(text)
    s = _ABS_HOME_PATH_RE.sub("[path-redacted]", s)
    return s


def scrub_error_for_public(text: Any, *, redact_for_group: bool = False) -> str:
    """Scrub tokens and local paths from error text; also strip emails and domain suffixes for group chats."""
    s = scrub_paths_for_public(text)
    if redact_for_group:
        s = _EMAIL_IN_TEXT_RE.sub("[redacted]", s)
        s = _AT_DOMAIN_RE.sub("", s)
    return s.strip()


def validate_account_id(raw: Any) -> str:
    """Strictly validate `account_id` against `^[a-z0-9][a-z0-9_-]{0,47}$` and forbidden names."""
    if not isinstance(raw, str):
        raise ValueError("account_id must be a string")
    if "\x00" in raw or "/" in raw or "\\" in raw:
        raise ValueError("account_id contains forbidden path characters")
    if raw in FORBIDDEN_ACCOUNT_IDS:
        raise ValueError(f"account_id '{raw}' is reserved/forbidden")
    if not ACCOUNT_ID_RE.fullmatch(raw):
        raise ValueError("account_id must match ^[a-z0-9][a-z0-9_-]{0,47}$")
    return raw


def sanitize_alias(raw: Any, fallback: str) -> str:
    """Clean a display alias into a safe single-line string (<= 64 chars)."""
    s = re.sub(r"[\x00-\x1f\x7f\r\n]+", " ", str(raw or "")).strip()
    if not s:
        return fallback
    return s[:64]


def compute_credential_fingerprint(userinfo_id: str) -> str:
    """Compute canonical T3-compatible SHA-256 fingerprint for a Google account ID."""
    uid = str(userinfo_id or "").strip()
    if not uid:
        raise ValueError("userinfo_id must be non-empty")
    return hashlib.sha256(b"google-account\x00" + uid.encode("utf-8")).hexdigest()


def mask_email(email: Any) -> str:
    """Mask an email for admin DM / Studio display (e.g. `a***e@example.com`)."""
    raw = str(email or "").strip()
    if not raw or "@" not in raw:
        return ""
    local, domain = raw.rsplit("@", 1)
    local = local.strip()
    domain = domain.strip()
    if not local or not domain:
        return ""
    if len(local) <= 1:
        masked_local = "***"
    elif len(local) == 2:
        masked_local = f"{local[0]}***"
    else:
        masked_local = f"{local[0]}***{local[-1]}"
    return f"{masked_local}@{domain}"


def _scrub_group_label(text: Any, fallback: str = "") -> str:
    """Ensure no email address or email-domain suffix survives in a group-chat label."""
    s = str(text or "").strip()
    s = _EMAIL_IN_TEXT_RE.sub("[redacted]", s)
    s = _AT_DOMAIN_RE.sub("", s)
    s = _ABS_HOME_PATH_RE.sub("", s).strip()
    return s or fallback


def classify_plan_tier(paid_tier: Any = None, current_tier: Any = None) -> tuple[str, str]:
    """Classify explicit tier tokens; substrings (e.g. provisioned) are not Pro."""
    aliases = {
        "ultra": {"ultra", "ultra-tier", "g1-ultra-tier", "google ai ultra"},
        "pro": {"pro", "pro-tier", "g1-pro-tier", "google ai pro"},
        "enterprise": {"enterprise", "enterprise-tier", "enterprise-provisioned", "business",
                       "business-tier", "standard-tier", "workspace", "gcp"},
        "free": {"free", "free-tier", "google ai free"},
    }
    for value in (paid_tier, current_tier):
        vals = [value] if isinstance(value, str) else [value.get(k) for k in
                ("id", "name", "tierId", "displayName", "slug")] if isinstance(value, dict) else []
        tokens = {v.strip().lower() for v in vals if isinstance(v, str)}
        for tier in ("enterprise", "ultra", "pro", "free"):
            if tokens & aliases[tier]:
                return tier, PLAN_TIER_LABELS[tier]
    return "unknown", PLAN_TIER_LABELS["unknown"]


def google_userinfo_user_agent() -> str:
    """Return an honest standard User-Agent for official Google OAuth userinfo requests."""
    return f"agy-cli-bot/1.0 (Python/{sys.version_info.major}.{sys.version_info.minor}; OAuth-Userinfo)"


def _parse_iso_utc(ts_str: Any) -> datetime.datetime | None:
    if not ts_str or not isinstance(ts_str, str):
        return None
    s = ts_str.strip()
    if not s:
        return None
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except Exception:
        return None


def _iso_utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


SOURCE_NAMES = ("identity", "token", "tier", "quota", "catalog")
SOURCE_TTLS = {"identity": 600, "token": 600, "tier": 600, "quota": 600, "catalog": 10800}
SOURCE_OUTCOMES = frozenset({"unknown", "success", "transient_error", "auth_required", "permission_denied",
    "eligibility_blocked", "verification_required", "rate_limited", "collector_unsupported", "schema_error"})
BLOCKED_OUTCOMES = frozenset({"auth_required", "permission_denied", "eligibility_blocked", "verification_required"})


SAFE_ERROR_CODES = frozenset({"eligibility_location_restricted", "auth_required", "invalid_grant",
    "permission_denied", "verification_required", "rate_limited", "schema_error", "collector_unsupported",
    *(name + "_collection_failed" for name in SOURCE_NAMES)})


def _failure_outcome(exc: Exception, source: str) -> tuple[str, str]:
    """Structured status only; never guess a refusal from arbitrary upstream prose."""
    if isinstance(exc, AccountEligibilityError):
        return "eligibility_blocked", "eligibility_location_restricted"
    code = getattr(exc, "error_code", "")
    if code in ("verification_required", "invalid_grant", "schema_error", "collector_unsupported"):
        return ("auth_required" if code == "invalid_grant" else code), code
    status = getattr(exc, "status_code", None)
    if status == 401:
        return "auth_required", "auth_required"
    if status == 403:
        return "permission_denied", "permission_denied"
    if status == 429:
        return "rate_limited", "rate_limited"
    return "transient_error", source + "_collection_failed"


def _failure_delay(state: dict[str, Any], *, retry_after_sec: Any = None) -> float:
    step = min(4, max(0, int(state.get("failure_count", 1)) - 1))
    base = (120, 240, 480, 960, 1800)[step]
    delay = base * (1 + secrets.randbelow(101) / 1000)
    try:
        retry = float(retry_after_sec)
        if math.isfinite(retry) and retry > 0:
            delay = max(delay, min(retry, 86400))
    except (ValueError, TypeError, OverflowError):
        pass
    return delay


def _safe_fact_label(value: Any, limit: int = 160) -> str:
    """Metadata only, not an escape hatch for upstream stderr/URLs/credentials."""
    if not isinstance(value, str):
        return ""
    value = value.strip()
    if (not value or len(value) > limit or redact_secrets(value) != value or
            any(c in value for c in ("@", "://", "\\", "<", ">", "\n", "\r")) or
            value.startswith(("/", "~", "Bearer "))):
        return ""
    return value if re.fullmatch(r"[\w .:/()+,\-]+", value, re.UNICODE) else ""


def _safe_fact_time(value: Any) -> str:
    dt = _parse_iso_utc(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def _iso_at(epoch: float) -> str:
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _source_view(rec: dict[str, Any], source: str, *, now: float | None = None) -> dict[str, Any]:
    """Pure projection: legacy observations remain stale, never blessed by GET."""
    now = time.time() if now is None else now
    sources = rec.get("sources") if isinstance(rec.get("sources"), dict) else {}
    raw = sources.get(source) or {}
    raw = raw if isinstance(raw, dict) else {}
    out = {k: _safe_fact_time(raw.get(k)) for k in
           ("attempted_at", "succeeded_at", "observed_at", "expires_at", "next_attempt_at")}
    out.update(outcome=raw.get("outcome") if raw.get("outcome") in SOURCE_OUTCOMES else "unknown",
               quality=raw.get("quality") if raw.get("quality") in ("unknown", "partial", "complete") else "unknown",
               safe_error_code=raw.get("safe_error_code") if raw.get("safe_error_code") in SAFE_ERROR_CODES else "",
               source_kind=_safe_fact_label(raw.get("source_kind"), 64),
               source_version=_safe_fact_label(raw.get("source_version"), 64))
    observed = bool(out["observed_at"])
    if source == "quota" and not observed and isinstance(rec.get("quota"), dict):
        out["observed_at"] = _safe_fact_time(rec["quota"].get("fetched_at_iso"))
        observed = bool(rec["quota"].get("groups"))
    expires = _parse_iso_utc(out["expires_at"])
    observed_dt = _parse_iso_utc(out["observed_at"])
    out["freshness"] = ("invalidated" if raw.get("freshness") == "invalidated" else
        "fresh" if out["outcome"] == "success" and expires and expires.timestamp() > now
          and observed_dt and 0 <= now - observed_dt.timestamp() < SOURCE_TTLS[source] else
        "stale" if observed or out["succeeded_at"] else "never")
    return out


def _heal_token_source_locked(rec: dict[str, Any], *, now: float,
                              require_existing_state: bool = False) -> bool:
    """Self-heal non-blocked token source state once a valid non-expiring token is confirmed."""
    sources = rec.get("sources")
    token_state = sources.get("token") if isinstance(sources, dict) else None
    if require_existing_state and not isinstance(token_state, dict):
        return False
    prev_outcome = token_state.get("outcome", "unknown") if isinstance(token_state, dict) else "unknown"
    if prev_outcome in BLOCKED_OUTCOMES:
        return False
    if prev_outcome == "success" and _source_view(rec, "token", now=now)["freshness"] == "fresh":
        return False
    _set_source_outcome(rec, "token", "success", now=now)
    rec["updated_at"] = _iso_at(now)
    return True


def _set_source_outcome(rec: dict[str, Any], source: str, outcome: str, *, now: float,
                        error_code: str = "", observed_at: str = "", retry_after_sec: Any = None) -> None:
    if not isinstance(rec.get("sources"), dict):
        rec["sources"] = {}
    sources = rec["sources"]
    prev = sources.get(source) if isinstance(sources.get(source), dict) else {}
    stamp = _iso_at(now)
    state = dict(prev)
    state.update(attempted_at=stamp, outcome=outcome, safe_error_code=error_code,
                 source_kind={"identity":"google_userinfo", "token":"native_acp", "tier":"native_acp",
                              "quota":"native_usage", "catalog":"native_models"}[source],
                 source_version="normalized_v1")
    if outcome == "success":
        observed = _parse_iso_utc(observed_at or stamp)
        observed_epoch = observed.timestamp() if observed else now
        state.update(succeeded_at=stamp, observed_at=observed_at or stamp,
                     expires_at=_iso_at(min(now, observed_epoch) + SOURCE_TTLS[source]), next_attempt_at="",
                     freshness="fresh", quality="partial" if source in ("quota", "catalog") else "complete")
        state.pop("failure_count", None)
    else:
        state.update(freshness="stale" if prev.get("observed_at") or prev.get("succeeded_at") or
                     (source == "quota" and rec.get("quota")) else "never", quality=prev.get("quality", "unknown"))
        failures = prev.get("failure_count", 0)
        state["failure_count"] = min(100, (failures if type(failures) is int and failures >= 0 else 0) + 1)
        state["next_attempt_at"] = (_iso_at(now + _failure_delay(state, retry_after_sec=retry_after_sec))
                                    if outcome not in BLOCKED_OUTCOMES else "")
        # Retain source-owned strict diagnostics until matching success/re-authorization.
        if prev.get("outcome") in BLOCKED_OUTCOMES and outcome not in BLOCKED_OUTCOMES:
            state.update(outcome=prev["outcome"], safe_error_code=prev.get("safe_error_code", error_code))
    sources[source] = state


def _fraction_presence(bucket: dict[str, Any]) -> dict[str, Any]:
    key = next((k for k in ("remaining_fraction", "remainingFraction") if k in bucket), None)
    if isinstance(bucket.get("fraction"), dict):
        fact = bucket["fraction"]
        if fact.get("state") in ("missing", "invalid"):
            return {"state": fact["state"]}
        if fact.get("state") == "explicit":
            return _fraction_presence({"remaining_fraction": fact.get("value")})
    if key is None:
        return {"state": "missing"}  # normalized CLI JSON has no established proto3 default contract
    raw = bucket[key]
    try:
        val = float(raw) if not isinstance(raw, (bool, type(None), dict, list)) else float("nan")
    except (ValueError, TypeError, OverflowError):
        val = float("nan")
    return {"state": "explicit", "value": val} if math.isfinite(val) and 0 <= val <= 1 else {"state": "invalid"}


def _extract_quota_summary(quota: dict[str, Any] | None) -> dict[str, Any]:
    """Preserve arbitrary observations; four legacy projections are evidence-labelled only."""
    quota = quota if isinstance(quota, dict) else {}
    out: dict[str, Any] = {"has_quota": False, "fetched_at_iso": _safe_fact_time(quota.get("fetched_at_iso")), "groups": []}
    for family in ("gemini", "claude_gpt"):
        for win in ("5h", "weekly"):
            out[f"{family}_{win}_pct"] = None
            out[f"{family}_{win}_reset_at"] = None
    groups = quota.get("groups")
    for grp in (groups[:128] if isinstance(groups, list) else []):
        if not isinstance(grp, dict):
            continue
        gid = _safe_fact_label(grp.get("id") or grp.get("group_id") or grp.get("groupId"))
        name = _safe_fact_label(grp.get("name") or grp.get("displayName") or grp.get("display_name"))
        model_ids = [_safe_fact_label(m) for m in (grp.get("model_ids") or grp.get("modelIds") or [])[:128]
                     if isinstance(m, str)] if isinstance(grp.get("model_ids") or grp.get("modelIds") or [], list) else []
        model_ids = [m for m in model_ids if m]
        mapping = "explicit_model_ids" if model_ids else "heuristic" if re.search(r"gemini|claude|gpt", name, re.I) else "unknown"
        label = " ".join(model_ids) if model_ids else name
        family = "gemini" if re.search(r"gemini", label, re.I) else "claude_gpt" if re.search(r"claude|gpt", label, re.I) else None
        safe_group = {"id": gid, "group_id": gid, "name": name, "display_name": name,
                      "mapping_evidence": mapping, "model_ids": model_ids, "buckets": []}
        buckets = grp.get("buckets")
        for bucket in (buckets[:128] if isinstance(buckets, list) else []):
            if not isinstance(bucket, dict):
                continue
            fraction = _fraction_presence(bucket)
            value = fraction.get("value")
            pct = round(value * 100, 3) if value is not None else None
            win = _safe_fact_label(bucket.get("window") or bucket.get("refreshWindowLabel"))
            win_class = win.lower() if win.lower() in ("5h", "weekly", "daily") else "unknown"
            reset = _safe_fact_time(bucket.get("reset_time") or bucket.get("resetTime") or bucket.get("reset_at")) or None
            bid = _safe_fact_label(bucket.get("id") or bucket.get("bucketId") or bucket.get("bucket_id"))
            bname = _safe_fact_label(bucket.get("name") or bucket.get("displayName") or bucket.get("display_name"))
            item = {"id": bid, "bucket_id": bid, "name": bname, "display_name": bname,
                    "window": win, "window_raw": win, "window_class": win_class,
                    "fraction": fraction, "remaining_fraction": value, "remaining_pct": pct,
                    "reset_time": reset, "reset_at": reset, "mapping_source": mapping,
                    "model_ids": model_ids, "observed_at": out["fetched_at_iso"]}
            if isinstance(bucket.get("disabled"), bool):
                item["disabled"] = bucket["disabled"]
            safe_group["buckets"].append(item)
            out["has_quota"] = True
            if family and win_class in ("5h", "weekly") and pct is not None and not bucket.get("disabled"):
                key = f"{family}_{win_class}"
                if out[key + "_pct"] is None or pct < out[key + "_pct"]:
                    out[key + "_pct"], out[key + "_reset_at"] = pct, reset
        out["groups"].append(safe_group)
    return out


def _safe_catalog(raw: Any) -> dict[str, Any]:
    """Native listing is catalogue/selectability evidence, never proof of entitlement."""
    raw = raw if isinstance(raw, dict) else {}
    out: dict[str, Any] = {"models": [], "entitlement": "unknown",
                           "observed_at": _safe_fact_time(raw.get("observed_at"))}
    rows = raw.get("models")
    for row in (rows[:256] if isinstance(rows, list) else []):
        if not isinstance(row, dict) or not (mid := _safe_fact_label(row.get("id"))):
            continue
        item = {"id": mid, "display_name": _safe_fact_label(row.get("display_name")),
                "provenance": row.get("provenance") if row.get("provenance") in
                    ("native", "static", "alias", "native_cli", "native_models", "unknown") else "unknown",
                "alias_of": _safe_fact_label(row.get("alias_of")), "entitlement": "unknown",
                "entitlement_evidence": "", "quota_bucket_refs": [],
                "observed_at": _safe_fact_time(row.get("observed_at")) or out["observed_at"]}
        for flag in ("selectable", "disabled"):
            if type(row.get(flag)) is bool:
                item[flag] = row[flag]
        refs = row.get("quota_bucket_refs")
        if isinstance(refs, list):
            item["quota_bucket_refs"] = [v for ref in refs[:128] if (v := _safe_fact_label(ref))]
        out["models"].append(item)
    return out


def _current_quota(rec: dict[str, Any]) -> bool:
    source = _source_view(rec, "quota")
    return (rec.get("status") == "ready" and source["outcome"] == "success" and source["freshness"] == "fresh"
            and rec.get("last_error") != ELIGIBILITY_LOCATION_ERROR
            and not any(_source_view(rec, name)["outcome"] in BLOCKED_OUTCOMES for name in SOURCE_NAMES))


def sanitize_account_for_group(acct: dict[str, Any]) -> dict[str, Any]:
    """Return a strictly redacted account view for Telegram group chats.

    Omits raw email, masked email, any email-domain suffix, `profile_dir`, and all local paths.
    Retains only `account_id`, scrubbed `alias`, `plan_tier`, `plan_label`, `is_active`,
    duplicate metadata, `status`, and quota percentages/reset times.
    """
    account_id = str(acct.get("account_id") or "")
    alias = _scrub_group_label(acct.get("alias") or account_id, fallback=account_id)
    plan_tier = str(acct.get("plan_tier") or "unknown")
    plan_label = str(acct.get("plan_label") or PLAN_TIER_LABELS.get(plan_tier, "Unknown"))
    quota_summary = acct.get("quota_summary")
    if not isinstance(quota_summary, dict):
        quota_summary = _extract_quota_summary(acct.get("quota"))
    return {
        "account_id": account_id,
        "alias": alias,
        "plan_tier": plan_tier,
        "plan_label": plan_label,
        "is_active": bool(acct.get("is_active", False)),
        "is_duplicate": bool(acct.get("is_duplicate", False)),
        "duplicate_of": acct.get("duplicate_of") or None,
        "status": str(acct.get("status") or "unknown"),
        "quota_summary": quota_summary,
    }


def to_public_dict(
    acct: dict[str, Any],
    *,
    active_account_id: str | None = None,
    is_duplicate: bool = False,
    duplicate_of: str | None = None,
    for_group: bool = False,
) -> dict[str, Any]:
    """Serialize an account record into a public-safe dictionary (never exposing tokens or paths)."""
    account_id = str(acct.get("account_id") or "")
    plan_tier = str(acct.get("plan_tier") or "unknown")
    plan_label = str(acct.get("plan_label") or PLAN_TIER_LABELS.get(plan_tier, "Unknown"))
    is_active = bool(acct.get("is_active", False)) if active_account_id is None else (account_id == active_account_id)
    quota_summary = _extract_quota_summary(acct.get("quota"))
    sources = {source: _source_view(acct, source) for source in SOURCE_NAMES}
    quota_summary["fetched_at_iso"] = sources["quota"]["observed_at"] or quota_summary["fetched_at_iso"]
    quota_summary.update(freshness=sources["quota"]["freshness"], outcome=sources["quota"]["outcome"],
                         last_success_at=sources["quota"]["succeeded_at"],
                         safe_error_code=sources["quota"]["safe_error_code"])
    raw_tier = acct.get("tier") if isinstance(acct.get("tier"), dict) else {}
    tier_state = ("failed" if sources["tier"]["outcome"] not in ("success", "unknown") else
                  "recognized" if raw_tier.get("normalized_class") in ("pro", "ultra", "enterprise", "free") else
                  "unrecognized" if raw_tier.get("raw_id") or raw_tier.get("raw_name") else "pending")
    base: dict[str, Any] = {
        "account_id": account_id,
        "alias": sanitize_alias(acct.get("alias"), account_id),
        "plan_tier": plan_tier,
        "plan_label": plan_label,
        "is_active": is_active,
        "is_duplicate": bool(is_duplicate or acct.get("is_duplicate", False)),
        "duplicate_of": duplicate_of if duplicate_of is not None else (acct.get("duplicate_of") or None),
        "status": str(acct.get("status") or "pending_login"),
        "quota_summary": quota_summary,
        "schema_version": 2,
        "sources": sources,
        "tier": {"classification_state": tier_state, "normalized_class": plan_tier,
                 "raw_id": _safe_fact_label(raw_tier.get("raw_id")),
                 "raw_name": _safe_fact_label(raw_tier.get("raw_name")),
                 "source": "native_acp_effective_tier"},
        "catalog": _safe_catalog(acct.get("catalog")),
    }
    if for_group:
        return sanitize_account_for_group(base)

    base.update({
        "email_masked": mask_email(acct.get("email") or ""),
        "auth_method": str(acct.get("auth_method") or "oauth-personal"),
        "is_host_adopted": bool(acct.get("is_host_adopted", False)),
        "paid_tier_id": str(acct.get("paid_tier_id") or ""),
        "current_tier_id": str(acct.get("current_tier_id") or ""),
        "last_checked_at": str(acct.get("last_checked_at") or ""),
        "last_error": scrub_paths_for_public(acct.get("last_error") or ""),
        "created_at": str(acct.get("created_at") or ""),
        "updated_at": str(acct.get("updated_at") or ""),
    })
    return base


# ---------------------------------------------------------------------------
# Filesystem Security Primitives (Anti-Symlink + 0700/0600 + Atomic Writes)
# ---------------------------------------------------------------------------

def _assert_no_symlink_chain(path: Path, stop_at: Path | None = None) -> None:
    """Fail-closed if `path` or any managed parent up to `stop_at` is a symlink."""
    cur = path
    stop_norm = os.path.abspath(str(stop_at)) if stop_at is not None else None
    visited = 0
    while visited < 64:
        visited += 1
        if cur.is_symlink():
            raise SymlinkSecurityError("Refusing to traverse or touch symlinked credential path")
        if stop_norm is not None and os.path.abspath(str(cur)) == stop_norm:
            break
        parent = cur.parent
        if parent == cur:
            break
        if stop_norm is None:
            # Check immediate path + its direct parent only when no root boundary is specified
            if parent.is_symlink():
                raise SymlinkSecurityError("Refusing to traverse symlinked parent directory")
            break
        cur = parent


def _ensure_secure_dir(dir_path: Path, *, boundary: Path | None = None, enforce_mode: bool = True) -> None:
    """Create directory chain securely (0700) without traversing symlinks."""
    if boundary is not None:
        if boundary.is_symlink():
            raise SymlinkSecurityError("Managed root directory must not be a symlink")
        if not boundary.exists():
            boundary.mkdir(parents=True, exist_ok=True)
        if enforce_mode:
            os.chmod(boundary, 0o700)
        rel = os.path.relpath(os.path.abspath(str(dir_path)), os.path.abspath(str(boundary)))
        if rel == ".." or rel.startswith(".." + os.sep):
            raise AccountError("Managed path escapes root directory")
        cur = boundary
        if rel != ".":
            for part in Path(rel).parts:
                cur = cur / part
                if cur.is_symlink():
                    raise SymlinkSecurityError("Refusing to traverse symlinked directory")
                if not cur.exists():
                    cur.mkdir(mode=0o700)
                if enforce_mode:
                    os.chmod(cur, 0o700)
    else:
        _assert_no_symlink_chain(dir_path)
        if not dir_path.exists():
            dir_path.mkdir(parents=True, exist_ok=True)
        if enforce_mode:
            os.chmod(dir_path, 0o700)


def _read_bytes_nofollow(path: Path, *, boundary: Path | None = None, max_bytes: int = 2 * 1024 * 1024) -> bytes:
    """Read file bytes strictly with `O_NOFOLLOW` and anti-symlink parent validation."""
    _assert_no_symlink_chain(path, stop_at=boundary)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        if getattr(exc, "errno", None) == 40:  # ELOOP on symlink
            raise SymlinkSecurityError("Refusing to read symlinked file") from exc
        raise
    try:
        st = os.fstat(fd)
        if not os.path.isfile(str(path)) or (st.st_mode & 0o170000) != 0o100000:
            raise AccountError("Credential path must be a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise AccountError("Credential file exceeds maximum allowed size")
        return data
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _write_bytes_atomic_0600(
    target_path: Path,
    payload: bytes,
    *,
    boundary: Path | None = None,
    enforce_parent_0700: bool = True,
) -> None:
    """Atomically write bytes with `O_CREAT|O_EXCL|O_NOFOLLOW` `0600` temp file + `fsync` + `os.replace`."""
    _ensure_secure_dir(target_path.parent, boundary=boundary, enforce_mode=enforce_parent_0700)
    _assert_no_symlink_chain(target_path, stop_at=boundary)
    if target_path.is_symlink():
        raise SymlinkSecurityError("Refusing to overwrite symlinked file")

    tmp_path = target_path.parent / f".{target_path.name}.tmp.{os.getpid()}.{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(tmp_path), flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fd = -1
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, 0o600)
        if target_path.is_symlink():
            raise SymlinkSecurityError("Target became a symlink before atomic replace")
        os.replace(tmp_path, target_path)
        os.chmod(target_path, 0o600)
    except Exception:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _assert_no_secret_keys_recursive(obj: Any, *, depth: int = 0, path: tuple = ()) -> None:
    if depth > 16:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).strip().lower()
            source_metadata = (kl == "token" and len(path) == 3 and path[0] == "accounts"
                and path[2] == "sources" and isinstance(v, dict) and set(v) <= {
                    "attempted_at", "succeeded_at", "observed_at", "expires_at", "next_attempt_at",
                    "outcome", "freshness", "quality", "safe_error_code", "source_kind", "source_version",
                    "failure_count"})
            if kl in _FORBIDDEN_REGISTRY_SECRET_KEYS and not source_metadata:
                raise AccountError(f"Refusing to persist forbidden secret key in registry: {kl}")
            _assert_no_secret_keys_recursive(v, depth=depth + 1, path=path + (k,))
    elif isinstance(obj, list):
        for item in obj:
            _assert_no_secret_keys_recursive(item, depth=depth + 1, path=path + ("[]",))


def parse_oauth_token_bytes(raw: bytes) -> dict[str, Any]:
    """Parse and validate an `antigravity-oauth-token` JSON blob."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise AccountError("Invalid OAuth token JSON") from exc
    if not isinstance(doc, dict):
        raise AccountError("OAuth token file must be a JSON object")
    tok = doc.get("token")
    if not isinstance(tok, dict):
        raise AccountError("OAuth token file missing 'token' object")
    access_token = tok.get("access_token")
    if not isinstance(access_token, str) or not access_token.strip():
        raise AccountError("OAuth token file missing non-empty access_token")
    return doc


def _normalized_identity_email(raw: Any) -> str:
    """Normalize a full identity email; missing, malformed, or masked values are unknown."""
    if not isinstance(raw, str):
        return ""
    email = raw.strip().lower()
    if not re.fullmatch(r"[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}", email):
        return ""
    return email


def _account_lifecycle_snapshot(account_record: Any) -> tuple[str, str, str, str | None] | None:
    """Snapshot an available identity, excluding routine activity/token timestamps.

    Missing/logged-out records have no usable snapshot. Random generations reject
    same-second recreation and same-identity logout/relogin; legacy records start
    at None until their next lifecycle mutation. Routine token renewal preserves
    the generation. Callers capture and compare under the registry lock.
    """
    if not isinstance(account_record, dict) or not account_record or account_record.get("status") == "logged_out":
        return None
    return (
        str(account_record.get("created_at") or ""),
        _normalized_identity_email(account_record.get("email")),
        str(account_record.get("credential_fingerprint") or ""),
        account_record.get("lifecycle_generation"),
    )


def _matches_registered_identity(token_doc: dict[str, Any], account_record: Any) -> bool:
    """Match token identity to the registered email, never slot labels or token fingerprints."""
    if not isinstance(account_record, dict):
        return False
    expected = _normalized_identity_email(account_record.get("email"))
    return bool(expected and expected == _normalized_identity_email(token_doc.get("id_token_email")))


def is_token_expiring(token_doc: dict[str, Any], *, skew_sec: float = 60.0) -> bool:
    """Return True if the CLI token has an `expiry` timestamp within `skew_sec` of now."""
    tok = token_doc.get("token") if isinstance(token_doc, dict) else None
    if not isinstance(tok, dict):
        return True
    expiry = tok.get("expiry")
    if not expiry:
        return False
    exp_dt = _parse_iso_utc(expiry)
    if exp_dt is None:
        return False
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    return exp_dt.timestamp() <= (now_utc.timestamp() + skew_sec)


# ---------------------------------------------------------------------------
# Subprocess Helpers (Headless ACP Env & Process-Group Teardown)
# ---------------------------------------------------------------------------

def build_isolated_acp_env(
    base_env: dict[str, str] | None = None, *, home: Path,
) -> dict[str, str]:
    """No inherited credential/config/daemon selectors; all state is below HOME.

    Keep only OS/network transport settings, not ambient provider or bot secrets.
    Explicit ACP flags alone do not isolate auxiliary CLI state.
    """
    source = os.environ if base_env is None else base_env
    allowed = {"PATH", "LANG", "TZ", "SSL_CERT_FILE", "SSL_CERT_DIR",
               "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
               "http_proxy", "https_proxy", "all_proxy", "no_proxy"}
    env = {k: v for k, v in source.items() if k in allowed or k.startswith("LC_")}
    env["HOME"] = str(home)
    for key, subdir in (("XDG_CONFIG_HOME", "config"), ("XDG_DATA_HOME", "data"),
                        ("XDG_CACHE_HOME", "cache"), ("XDG_RUNTIME_DIR", "runtime")):
        target = home / (".xdg-" + subdir)
        _ensure_secure_dir(target, boundary=home)
        env[key] = str(target)
    env["TMPDIR"] = str(home / ".tmp")
    _ensure_secure_dir(Path(env["TMPDIR"]), boundary=home)
    env["SSH_CONNECTION"] = "127.0.0.1 0 127.0.0.1 0"
    env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
    env["AGY_INTERNAL_OBSERVER"] = "1"
    return env


@contextmanager
def _probe_parent_fd(path: Path, boundary: Path):
    """Resolve owned private credential directories without following symlinks."""
    path, boundary = Path(os.path.abspath(path)), Path(os.path.abspath(boundary))
    if not path.is_relative_to(boundary):
        raise AccountError("Credential path escapes isolated root")
    _assert_no_symlink_chain(path, stop_at=Path(path.anchor))
    fd = os.open(path.anchor, os.O_RDONLY | os.O_DIRECTORY)
    try:
        cur = Path(path.anchor)
        for part in path.parts[1:-1]:
            cur = cur / part
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
            info = os.fstat(fd)
            if cur == boundary or cur.is_relative_to(boundary):
                if stat.S_IMODE(info.st_mode) != 0o700 or info.st_uid != os.getuid():
                    raise AccountError("Isolated credential directory must be owned and 0700")
        yield fd
    finally:
        os.close(fd)


def _token_stat_version(info: Any) -> tuple[Any, ...]:
    # Reads legitimately update atime on relatime filesystems.
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _read_probe_token_at(fd: int, name: str) -> tuple[bytes, tuple[Any, ...]]:
    token_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(token_fd)
        if (not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != 0o600
                or info.st_uid != os.getuid() or info.st_nlink != 1):
            raise AccountError("Isolated credential must be a private 0600 regular file")
        with os.fdopen(token_fd, "rb", closefd=False) as fh:
            raw = fh.read(2 * 1024 * 1024 + 1)
        if len(raw) > 2 * 1024 * 1024 or _token_stat_version(info) != _token_stat_version(os.fstat(token_fd)):
            raise AccountError("Credential changed during secure read")
        return raw, (*_token_stat_version(info), hashlib.sha256(raw).digest())
    finally:
        os.close(token_fd)


def _read_probe_token(path: Path, boundary: Path) -> tuple[bytes, tuple[Any, ...]]:
    """Bounded private token snapshot, including inode and content version."""
    with _probe_parent_fd(path, boundary) as fd:
        return _read_probe_token_at(fd, path.name)


def _commit_probe_token(path: Path, boundary: Path, raw: bytes, version: tuple[Any, ...]) -> bool:
    """CAS under registry lock, with creation/replacement pinned to a safe dir FD.

    Even a directory rename/symlink swap cannot redirect this write outside the
    opened credential directory. All legitimate account writers share the lock.
    """
    with _probe_parent_fd(path, boundary) as fd:
        if _read_probe_token_at(fd, path.name)[1] != version:
            return False
        name = ".probe-" + secrets.token_hex(16)
        temp_fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                          0o600, dir_fd=fd)
        try:
            with os.fdopen(temp_fd, "wb") as fh:
                fh.write(raw)
                fh.flush()
                os.fsync(fh.fileno())
            # Re-resolve the live pathname to reject a changed parent chain.
            with _probe_parent_fd(path, boundary) as current_fd:
                old, current = os.fstat(fd), os.fstat(current_fd)
                if (old.st_dev, old.st_ino) != (current.st_dev, current.st_ino):
                    raise AccountError("Credential directory changed during probe")
                if _read_probe_token_at(fd, path.name)[1] != version:
                    return False
                os.replace(name, path.name, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
            return True
        finally:
            try:
                os.unlink(name, dir_fd=fd)
            except FileNotFoundError:
                pass


def _acp_read_response(proc: Any, want: int, deadline: float) -> dict[str, Any]:
    """Bound blocking pipe reads, including a silent/partial-line ACP server."""
    result: list[dict[str, Any]] = []

    def read() -> None:
        try:
            if proc.stdout is None:
                return
            total = 0
            while True:
                line = proc.stdout.readline(MAX_PROBE_RESPONSE_BYTES + 1)
                if not line:
                    return
                total += len(line)
                if total > MAX_PROBE_RESPONSE_BYTES:
                    return
                try:
                    doc = json.loads(line)
                except (ValueError, TypeError):
                    continue
                if isinstance(doc, dict) and doc.get("id") == want:
                    result.append(doc)
                    return
        except (OSError, ValueError):
            return

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    reader.join(timeout=max(0.01, deadline - time.monotonic()))
    if result and isinstance(result[0].get("error"), dict):
        error = result[0]["error"]
        details = error.get("data") if isinstance(error.get("data"), dict) else {}
        status = details.get("http_status")
        code = details.get("code")
        raise GoogleProbeError("Native ACP collection failed", status_code=status,
                               error_code=code if code in SAFE_ERROR_CODES else "")
    if not result or not isinstance(result[0].get("result"), dict):
        raise AccountError("ACP handshake failed or timed out")
    return result[0]


def _close_proc_pipes(proc: Any) -> None:
    for stream_name in ("stdin", "stdout", "stderr"):
        stream = getattr(proc, stream_name, None)
        if stream is not None:
            try:
                stream.close()
            except Exception:
                pass


def terminate_process_group(proc: Any, *, grace_sec: float = 1.0) -> None:
    """Cleanly terminate a subprocess's entire process group (`SIGTERM` -> `SIGKILL`) and reap it."""
    if proc is None:
        return
    # Every caller launches a new session. Reap the group even when its leader
    # has already exited: a daemon/grandchild may still own files or pipe FDs.
    pid = getattr(proc, "pid", None)
    pgid = pid if isinstance(pid, int) and pid > 0 and pid != os.getpgrp() else None
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.terminate()
            except Exception:
                pass
    else:
        try:
            proc.terminate()
        except Exception:
            pass
    try:
        proc.wait(timeout=max(0.05, float(grace_sec)))
    except Exception:
        pass
    if pgid is not None:
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        except OSError:
            try:
                proc.kill()
            except Exception:
                pass
    else:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        proc.wait(timeout=2.0)
    except Exception:
        pass
    _close_proc_pipes(proc)


# ---------------------------------------------------------------------------
# Direct Google HTTPS Client (No Redirects, Hard Host Whitelist, <=10s, <=512KiB)
# ---------------------------------------------------------------------------

def assert_allowed_google_url(url: str) -> str:
    """Strictly verify URL is HTTPS targeting `www.googleapis.com` with exact path `/oauth2/v2/userinfo`."""
    if not isinstance(url, str) or not url.strip():
        raise GoogleProbeError("Empty probe URL rejected")
    if url != url.strip() or any(ord(c) <= 0x20 or ord(c) == 0x7f for c in url):
        raise GoogleProbeError("Control or whitespace characters in probe URL rejected")
    if "?" in url or "#" in url:
        raise GoogleProbeError("Query parameters and fragments are forbidden on Google userinfo URLs")
    if "%" in url or "\\" in url:
        raise GoogleProbeError("Encoded or backslash path characters are forbidden on Google userinfo URLs")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise GoogleProbeError("Only HTTPS Google probe URLs are allowed")
    if parsed.username or parsed.password or "@" in parsed.netloc:
        raise GoogleProbeError("Embedded credentials in URL are forbidden")
    if parsed.port is not None or ":" in parsed.netloc:
        raise GoogleProbeError("Custom ports are forbidden on Google probe URLs")
    host = (parsed.hostname or "").lower()
    if not host or host.endswith(".") or parsed.netloc.lower() != host:
        raise GoogleProbeError(f"Host not in hardcoded Google allowlist: {host}")
    if host not in ALLOWED_GOOGLE_PROBE_HOSTS:
        raise GoogleProbeError(f"Host not in hardcoded Google allowlist: {host}")
    if parsed.path != ALLOWED_GOOGLE_USERINFO_PATH or ".." in parsed.path:
        raise GoogleProbeError(f"Path not in hardcoded Google userinfo allowlist: {parsed.path}")
    if parsed.query or parsed.fragment:
        raise GoogleProbeError("Query parameters and fragments are forbidden on Google userinfo URLs")
    return url


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler rejecting all HTTP 3xx responses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        if fp is not None:
            try:
                fp.close()
            except Exception:
                pass
        raise GoogleProbeError(
            f"HTTP {code} redirect blocked (fail-closed)",
            status_code=int(code) if isinstance(code, int) else 302,
        )


def google_https_json_request(
    method: str,
    url: str,
    *,
    access_token: str,
    json_body: dict[str, Any] | None = None,
    timeout_sec: float = MAX_PROBE_TIMEOUT_SEC,
    max_bytes: int = MAX_PROBE_RESPONSE_BYTES,
    opener: urllib.request.OpenerDirector | None = None,
) -> dict[str, Any]:
    """Perform a direct, no-redirect, bounded-size HTTPS JSON request to an official Google endpoint."""
    safe_url = assert_allowed_google_url(url)
    eff_timeout = min(max(0.1, float(timeout_sec)), MAX_PROBE_TIMEOUT_SEC)
    eff_max_bytes = min(max(1024, int(max_bytes)), MAX_PROBE_RESPONSE_BYTES)

    headers = {
        "Authorization": f"Bearer {access_token}",
        "Accept": "application/json",
        "User-Agent": google_userinfo_user_agent(),
    }
    data_bytes: bytes | None = None
    if json_body is not None:
        data_bytes = json.dumps(json_body, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(safe_url, data=data_bytes, headers=headers, method=method.upper())
    eff_opener = opener if opener is not None else urllib.request.build_opener(_NoRedirectHandler())
    try:
        with eff_opener.open(req, timeout=eff_timeout) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            if 300 <= status < 400:
                raise GoogleProbeError(f"HTTP {status} redirect blocked (fail-closed)", status_code=status)
            raw = resp.read(eff_max_bytes + 1)
            if len(raw) > eff_max_bytes:
                raise GoogleProbeError(
                    f"Google API response exceeded {eff_max_bytes} byte limit",
                    status_code=status,
                )
    except GoogleProbeError:
        raise
    except urllib.error.HTTPError as exc:
        code = int(getattr(exc, "code", 0) or 0)
        fp_err = getattr(exc, "fp", None)
        try:
            if 300 <= code < 400:
                raise GoogleProbeError(f"HTTP {code} redirect blocked (fail-closed)", status_code=code) from exc
            try:
                body_err = exc.read(512)
                if body_err:
                    redact_secrets(body_err.decode("utf-8", errors="replace"))
            except Exception:
                pass
            retry_after = (exc.headers.get("Retry-After") if exc.headers else None)
            try:
                retry_after = float(retry_after)
            except (ValueError, TypeError):
                retry_dt = _parse_iso_utc(retry_after)
                retry_after = max(0, retry_dt.timestamp() - time.time()) if retry_dt else None
            raise GoogleProbeError(f"HTTP {code}", status_code=code, retry_after_sec=retry_after) from exc
        finally:
            try:
                exc.close()
            except Exception:
                pass
            if fp_err is not None and not getattr(fp_err, "closed", False):
                try:
                    fp_err.close()
                except Exception:
                    pass
    except Exception as exc:
        raise GoogleProbeError("Google identity transport failed") from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise GoogleProbeError("Invalid JSON response from Google API") from exc
    if not isinstance(parsed, dict):
        raise GoogleProbeError("Unexpected non-object JSON response from Google API")
    return parsed


# ---------------------------------------------------------------------------
# Core Account Manager (`GoogleAccountManager`)
# ---------------------------------------------------------------------------

class GoogleAccountManager:
    """Manages isolated Google OAuth profiles, host token switching, identity sync, and plan compatibility."""

    def __init__(
        self,
        *,
        root_dir: str | Path | None = None,
        host_token_path: str | Path | None = None,
        quota_cache_file: str | Path | None = None,
        cost_config_file: str | Path | None = None,
        agy_bin: str | None = None,
        http_request_fn: Callable[..., dict[str, Any]] | None = None,
        popen_fn: Callable[..., Any] | None = None,
        auto_adopt_host: bool = True,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        home = Path.home()
        env_root = os.environ.get("AGY_GOOGLE_ACCOUNTS_DIR", "").strip()
        env_host = os.environ.get("AGY_HOST_OAUTH_TOKEN_FILE", "").strip()
        self.root_dir = Path(root_dir) if root_dir is not None else Path(
            env_root or (home / ".gemini" / "antigravity-cli" / "accounts")
        )
        self.profiles_dir = self.root_dir / "profiles"
        self.registry_path = self.root_dir / "registry.json"
        self.lock_path = self.root_dir / ".lock"
        self.host_token_path = Path(host_token_path) if host_token_path is not None else Path(
            env_host or (home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token")
        )
        self.quota_cache_file = Path(quota_cache_file) if quota_cache_file is not None else None
        self.cost_config_file = Path(cost_config_file) if cost_config_file is not None else None
        self.agy_bin = agy_bin or os.environ.get("AGY_TG_AGY_BIN") or str(home / ".local" / "bin" / "agy")
        self._http_request_fn = http_request_fn or google_https_json_request
        self._popen_fn = popen_fn or subprocess.Popen
        self._thread_lock = threading.RLock()
        self._auto_adopt_host = bool(auto_adopt_host)
        self._clock_fn = clock_fn or time.time

        if self._auto_adopt_host:
            self._ensure_initialized_with_host_adoption()

    def _now(self) -> float:
        return getattr(self, "_clock_fn", time.time)()

    # -- Path Helpers -------------------------------------------------------

    def profile_dir_for(self, account_id: str) -> Path:
        aid = validate_account_id(account_id)
        digest = hashlib.sha256(aid.encode("utf-8")).hexdigest()
        pdir = self.profiles_dir / digest
        rel = os.path.relpath(os.path.abspath(str(pdir)), os.path.abspath(str(self.profiles_dir)))
        if rel == ".." or rel.startswith(".." + os.sep):
            raise AccountError("Profile directory escaped managed profiles root")
        return pdir

    def token_path_for(self, account_id: str) -> Path:
        return self.profile_dir_for(account_id) / "antigravity-acp" / "antigravity-oauth-token"

    # -- Cross-Process Locking & Registry I/O -------------------------------

    @contextmanager
    def _exclusive_lock(self) -> Iterator[None]:
        with self._thread_lock:
            _ensure_secure_dir(self.root_dir, boundary=self.root_dir, enforce_mode=True)
            _ensure_secure_dir(self.profiles_dir, boundary=self.root_dir, enforce_mode=True)
            _assert_no_symlink_chain(self.lock_path, stop_at=self.root_dir)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(self.lock_path), flags, 0o600)
            try:
                os.chmod(self.lock_path, 0o600)
                fcntl.flock(fd, fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass

    @contextmanager
    def _try_collection_lock(self, name: str) -> Iterator[bool]:
        """One nonblocking safe file lease; no registry lock held over collection."""
        directory = self.root_dir / "collector-locks"
        _ensure_secure_dir(directory, boundary=self.root_dir)
        path = directory / name
        _assert_no_symlink_chain(path, stop_at=self.root_dir)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        acquired = False
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.getuid():
                raise SymlinkSecurityError("Unsafe collector lease")
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except BlockingIOError:
                pass
            yield acquired
        finally:
            if acquired:
                fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    @contextmanager
    def _collector_slot(self) -> Iterator[bool]:
        # Three cross-process slots, no waiting queue or unbounded worker pool.
        for idx in range(3):
            with self._try_collection_lock("global-" + str(idx)) as acquired:
                if acquired:
                    yield True
                    return
        yield False

    @contextmanager
    def _source_lease(self, aid: str, snapshot: tuple, source: str) -> Iterator[str]:
        key = hashlib.sha256(json.dumps([aid, snapshot, source]).encode()).hexdigest()
        with self._try_collection_lock(key) as acquired:
            if not acquired:
                yield "joined"
                return
            with self._exclusive_lock():
                rec = (self._load_registry_locked().get("accounts") or {}).get(aid)
                if _account_lifecycle_snapshot(rec) != snapshot:
                    status = "blocked"
                else:
                    view = _source_view(rec, source, now=self._now())
                    next_at = _parse_iso_utc(view["next_attempt_at"])
                    account_blocked = any(_source_view(rec, name, now=self._now())["outcome"]
                        == "verification_required" for name in SOURCE_NAMES)
                    if source in ("quota", "tier", "catalog"):
                        account_blocked = account_blocked or any(_source_view(rec, name, now=self._now())["outcome"]
                            in BLOCKED_OUTCOMES for name in SOURCE_NAMES)
                    status = ("blocked" if account_blocked or view["outcome"] in BLOCKED_OUTCOMES else
                              "cached" if source != "token" and view["freshness"] == "fresh" else
                              "cooldown" if next_at and next_at.timestamp() > self._now() else "started")
            if status != "started":
                yield status
                return
            with self._collector_slot() as available:
                yield "started" if available else "cooldown"

    @contextmanager
    def collection_lease(self, owner: dict[str, str], source: str) -> Iterator[bool]:
        """Existing native model collector joins the same cross-process bounded budget."""
        if source != "catalog":
            raise AccountError("Unsupported external collector source")
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            current = self._active_owner_locked(reg)
            snapshot = _account_lifecycle_snapshot((reg.get("accounts") or {}).get(owner.get("account_id")))
        if not current or owner != current or snapshot is None:
            yield False
            return
        with self._source_lease(owner["account_id"], snapshot, source) as status:
            # Recheck active owner after queueing, not only at publication.
            yield status == "started" and self.active_cache_owner() == owner

    def _default_registry(self) -> dict[str, Any]:
        return {
            "version": 1,
            "active_account_id": None,
            "updated_at": _iso_utc_now(),
            "accounts": {},
        }

    def _load_registry_locked(self) -> dict[str, Any]:
        if not self.registry_path.exists() and not self.registry_path.is_symlink():
            return self._default_registry()
        raw = _read_bytes_nofollow(self.registry_path, boundary=self.root_dir)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise AccountError("Corrupt accounts registry.json") from exc
        if not isinstance(doc, dict) or not isinstance(doc.get("accounts"), dict):
            raise AccountError("Malformed accounts registry.json")
        return self._migrate_registry_locked(doc)

    def _migrate_registry_locked(self, reg: dict[str, Any]) -> dict[str, Any]:
        """Normalize legacy on-disk records so ownership fences stay enforceable.

        Records written before the owner-bound cache batch lack lifecycle_generation
        (and the registry lacks activation_epoch); without a generation the owner
        lookup returns None, degrading every consumer to quota_owner_unknown.
        Backfill non-empty random generations for ready accounts and default the
        epoch, then persist once so all managers agree on the same fence values.
        """
        changed = False
        for rec in reg.get("accounts", {}).values():
            if not isinstance(rec, dict):
                continue
            if rec.get("status") == "ready" and (
                    not isinstance(rec.get("lifecycle_generation"), str)
                    or not rec["lifecycle_generation"]):
                rec["lifecycle_generation"] = uuid.uuid4().hex
                changed = True
        epoch = reg.get("activation_epoch", 0)
        if type(epoch) is not int or epoch < 0:
            reg["activation_epoch"] = 0
            changed = True
        if changed:
            self._save_registry_locked(reg)
        return reg

    def _save_registry_locked(self, reg: dict[str, Any]) -> None:
        reg["version"] = 1
        reg["updated_at"] = _iso_utc_now()
        _assert_no_secret_keys_recursive(reg)
        payload = (json.dumps(reg, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        _write_bytes_atomic_0600(
            self.registry_path,
            payload,
            boundary=self.root_dir,
            enforce_parent_0700=True,
        )

    def _ensure_initialized_with_host_adoption(self) -> None:
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            if reg.get("accounts"):
                return
            # First-time adoption if host_token_path exists, is NOT a symlink, and is valid token JSON
            if self.host_token_path.is_symlink() or not self.host_token_path.exists():
                return
            try:
                raw_host = _read_bytes_nofollow(self.host_token_path)
                tok_doc = parse_oauth_token_bytes(raw_host)
            except Exception:
                return
            primary_id = "primary"
            tpath = self.token_path_for(primary_id)
            _write_bytes_atomic_0600(tpath, raw_host, boundary=self.root_dir, enforce_parent_0700=True)
            now_iso = _iso_utc_now()
            reg["accounts"][primary_id] = {
                "account_id": primary_id,
                "alias": "Primary",
                "is_host_adopted": True,
                "auth_method": str(tok_doc.get("auth_method") or "oauth-personal"),
                "email": str(tok_doc.get("id_token_email") or "").strip(),
                "google_user_id": "",
                "credential_fingerprint": "",
                "plan_tier": "unknown",
                "plan_label": PLAN_TIER_LABELS["unknown"],
                "paid_tier_id": "",
                "current_tier_id": "",
                "quota": None,
                "status": "ready",
                "last_error": "",
                "last_checked_at": "",
                "created_at": now_iso,
                "lifecycle_generation": uuid.uuid4().hex,
                "updated_at": now_iso,
            }
            reg["active_account_id"] = primary_id
            self._save_registry_locked(reg)

    # -- Duplicate Detection & Public Listing -------------------------------

    def _compute_duplicates(self, reg: dict[str, Any]) -> dict[str, str]:
        """Return `{duplicate_account_id: canonical_account_id}` for slots sharing a fingerprint."""
        active_id = reg.get("active_account_id")
        accounts = reg.get("accounts") or {}
        # Prefer active account as canonical, then sorted order for determinism
        ordered_ids = sorted(accounts.keys(), key=lambda aid: (0 if aid == active_id else 1, aid))
        seen_fp: dict[str, str] = {}
        dup_map: dict[str, str] = {}
        for aid in ordered_ids:
            rec = accounts[aid]
            fp = str(rec.get("credential_fingerprint") or "").strip()
            if not fp:
                continue
            if fp in seen_fp:
                dup_map[aid] = seen_fp[fp]
            else:
                seen_fp[fp] = aid
        return dup_map

    def list_accounts(self, *, for_group: bool = False) -> list[dict[str, Any]]:
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            active_id = reg.get("active_account_id")
            dup_map = self._compute_duplicates(reg)
            accounts = reg.get("accounts") or {}
            ordered_ids = sorted(accounts.keys(), key=lambda aid: (0 if aid == active_id else 1, aid))
            return [
                to_public_dict(
                    accounts[aid],
                    active_account_id=active_id,
                    is_duplicate=(aid in dup_map),
                    duplicate_of=dup_map.get(aid),
                    for_group=for_group,
                )
                for aid in ordered_ids
            ]

    def get_account(self, account_id: str, *, for_group: bool = False) -> dict[str, Any] | None:
        aid = validate_account_id(account_id)
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            rec = (reg.get("accounts") or {}).get(aid)
            if rec is None:
                return None
            dup_map = self._compute_duplicates(reg)
            return to_public_dict(
                rec,
                active_account_id=reg.get("active_account_id"),
                is_duplicate=(aid in dup_map),
                duplicate_of=dup_map.get(aid),
                for_group=for_group,
            )

    def get_active_account(self, *, for_group: bool = False) -> dict[str, Any] | None:
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            aid = reg.get("active_account_id")
            if not aid or aid not in (reg.get("accounts") or {}):
                return None
            dup_map = self._compute_duplicates(reg)
            return to_public_dict(
                reg["accounts"][aid],
                active_account_id=aid,
                is_duplicate=(aid in dup_map),
                duplicate_of=dup_map.get(aid),
                for_group=for_group,
            )

    def get_active_account_context(self) -> tuple[str, str]:
        """Return `(active_account_id, plan_tier)` for cost ledger tagging without side effects."""
        try:
            with self._exclusive_lock():
                reg = self._load_registry_locked()
                aid = reg.get("active_account_id")
                if not aid or aid not in (reg.get("accounts") or {}):
                    return "unassigned", "unknown"
                rec = reg["accounts"][aid]
                return str(aid), str(rec.get("plan_tier") or "unknown")
        except Exception:
            return "unassigned", "unknown"

    # -- Account Lifecycle Mutations ----------------------------------------

    def add_account(self, account_id: str, alias: str | None = None) -> dict[str, Any]:
        aid = validate_account_id(account_id)
        clean_alias = sanitize_alias(alias, aid)
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            accounts = reg.setdefault("accounts", {})
            if aid in accounts:
                raise AccountError(f"Account '{aid}' already exists")
            _ensure_secure_dir(self.profile_dir_for(aid) / "antigravity-acp", boundary=self.root_dir, enforce_mode=True)
            now_iso = _iso_utc_now()
            accounts[aid] = {
                "account_id": aid,
                "alias": clean_alias,
                "is_host_adopted": False,
                "auth_method": "oauth-personal",
                "email": "",
                "google_user_id": "",
                "credential_fingerprint": "",
                "plan_tier": "unknown",
                "plan_label": PLAN_TIER_LABELS["unknown"],
                "paid_tier_id": "",
                "current_tier_id": "",
                "quota": None,
                "status": "pending_login",
                "last_error": "",
                "last_checked_at": "",
                "created_at": now_iso,
                "lifecycle_generation": uuid.uuid4().hex,
                "updated_at": now_iso,
            }
            self._save_registry_locked(reg)
            return to_public_dict(accounts[aid], active_account_id=reg.get("active_account_id"))

    def register_logged_in_account(
        self,
        account_id: str,
        *,
        alias: str | None = None,
        token_doc: dict[str, Any],
    ) -> dict[str, Any]:
        """Register a fresh login/import lifecycle, never a routine token renewal."""
        aid = validate_account_id(account_id)
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            accounts = reg.setdefault("accounts", {})
            now_iso = _iso_utc_now()
            existing = accounts.get(aid) or {}
            clean_alias = sanitize_alias(alias or existing.get("alias"), aid)
            email = _normalized_identity_email(token_doc.get("id_token_email"))
            same_identity = bool(email and email == _normalized_identity_email(existing.get("email")))
            old = existing if same_identity else {}
            auth_method = str(token_doc.get("auth_method") or "oauth-personal").strip()
            accounts[aid] = {
                "account_id": aid, "alias": clean_alias,
                "is_host_adopted": bool(existing.get("is_host_adopted", False)),
                "auth_method": auth_method or "oauth-personal", "email": email,
                "google_user_id": str(old.get("google_user_id") or ""),
                "credential_fingerprint": str(old.get("credential_fingerprint") or ""),
                "plan_tier": str(old.get("plan_tier") or "unknown"),
                "plan_label": str(old.get("plan_label") or PLAN_TIER_LABELS["unknown"]),
                "paid_tier_id": str(old.get("paid_tier_id") or ""),
                "current_tier_id": str(old.get("current_tier_id") or ""),
                "quota": old.get("quota"), "tier": old.get("tier", {}),
                "catalog": old.get("catalog", {}), "sources": old.get("sources", {}),
                "status": "ready", "last_error": str(old.get("last_error") or ""),
                "last_checked_at": str(old.get("last_checked_at") or ""),
                "created_at": str(existing.get("created_at") or now_iso),
                "lifecycle_generation": uuid.uuid4().hex, "updated_at": now_iso,
            }
            if same_identity:
                for state in accounts[aid]["sources"].values():
                    if isinstance(state, dict) and state.get("outcome") in BLOCKED_OUTCOMES:
                        state.update(outcome="unknown", freshness="stale", safe_error_code="", next_attempt_at="")
                if accounts[aid]["last_error"] == ELIGIBILITY_LOCATION_ERROR:
                    accounts[aid]["last_error"] = ""
            if not reg.get("active_account_id") and not self.host_token_path.exists():
                reg["active_account_id"] = aid
            self._save_registry_locked(reg)
            if reg.get("active_account_id") == aid:
                self._sync_quota_and_cost_caches_locked(aid, accounts[aid])
            dup_map = self._compute_duplicates(reg)
            return to_public_dict(
                accounts[aid],
                active_account_id=reg.get("active_account_id"),
                is_duplicate=(aid in dup_map),
                duplicate_of=dup_map.get(aid),
            )

    @staticmethod
    def _active_owner_locked(reg: dict[str, Any]) -> dict[str, str] | None:
        aid = reg.get("active_account_id")
        rec = (reg.get("accounts") or {}).get(aid)
        if (not isinstance(aid, str) or not isinstance(rec, dict) or rec.get("status") != "ready"
                or not isinstance(rec.get("lifecycle_generation"), str) or not rec["lifecycle_generation"]):
            return None
        return {"account_id": aid, "lifecycle_generation": rec["lifecycle_generation"]}

    def active_cache_owner(self) -> dict[str, str] | None:
        """Pure ownership lookup: never adopts credentials or performs upstream I/O."""
        if self.registry_path.is_symlink() or not self.registry_path.is_file():
            return None
        with self._exclusive_lock():
            return self._active_owner_locked(self._load_registry_locked())

    @staticmethod
    def _activation_epoch_locked(reg: dict[str, Any]) -> int:
        # Legacy registries start at zero. Never derive a fence from wall time or
        # process-local state: same-second ABA and a second manager must differ.
        epoch = reg.get("activation_epoch", 0)
        if type(epoch) is not int or epoch < 0:
            raise AccountError("Invalid account activation epoch")
        return epoch

    @classmethod
    def _advance_activation_epoch_locked(cls, reg: dict[str, Any]) -> None:
        reg["activation_epoch"] = cls._activation_epoch_locked(reg) + 1

    def catalog_collection_epoch(self, owner: dict[str, str]) -> int | None:
        """Capture the ambient host activation fence atomically with its owner."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            if not owner or self._active_owner_locked(reg) != owner:
                return None
            return self._activation_epoch_locked(reg)

    def cache_snapshot_matches(self, snapshot: Any, *, max_age_sec: float = 86400) -> bool:
        if not isinstance(snapshot, dict):
            return False
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            owner = self._active_owner_locked(reg)
            if not owner or any(snapshot.get(k) != v for k, v in owner.items()):
                return False
            # File ownership/age is not evidence of current account eligibility.
            # A refusal from any source wins even if a delayed writer restores a
            # pre-refusal cache, or an unrelated source succeeds afterwards.
            rec = reg["accounts"][owner["account_id"]]
            if (rec.get("last_error") == ELIGIBILITY_LOCATION_ERROR or
                    any(_source_view(rec, name, now=self._now())["outcome"] in BLOCKED_OUTCOMES
                        for name in SOURCE_NAMES)):
                return False
            try:
                stamp = float(snapshot.get("fetched_at_epoch"))
                age = self._now() - stamp
                return (math.isfinite(age) and 0 <= age <= max_age_sec and stamp > 0
                        and snapshot.get("freshness") != "invalidated")
            except (ValueError, TypeError, OverflowError):
                return False

    def publish_active_quota(self, owner: dict[str, str], snapshot: dict[str, Any]) -> bool:
        """Publish only after an atomic active owner/generation recheck."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            current = self._active_owner_locked(reg)
            if not current or current != owner:
                return False
            if any(k in snapshot and snapshot[k] != v for k, v in owner.items()):
                return False
            # Publication is a registry projection, not another collection path.
            # Never graft caller facts onto source metadata: even a matching owner
            # is not evidence that those groups/timestamps were observed.
            rec = reg["accounts"][owner["account_id"]]
            self._sync_quota_and_cost_caches_locked(owner["account_id"], rec)
            return True

    def active_catalog_snapshot(self, owner: dict[str, str]) -> dict[str, Any] | None:
        if self.registry_path.is_symlink() or not self.registry_path.is_file():
            return None
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            if not owner or self._active_owner_locked(reg) != owner:
                return None
            rec = reg["accounts"][owner["account_id"]]
            blocked = next((_source_view(rec, name, now=self._now())["outcome"]
                for name in SOURCE_NAMES if _source_view(rec, name, now=self._now())["outcome"] in BLOCKED_OUTCOMES), "")
            if not blocked and rec.get("last_error") == ELIGIBILITY_LOCATION_ERROR:
                blocked = "eligibility_blocked"
            return {**owner, "catalog": _safe_catalog(rec.get("catalog")), "blocked_outcome": blocked,
                    "sources": {"catalog": _source_view(rec, "catalog", now=self._now())}}

    def publish_catalog(self, owner: dict[str, str], models: list[dict[str, Any]], outcome: str,
                        observed_at_epoch: float | None = None, *,
                        activation_epoch: int | None = None) -> bool:
        """Ambient collectors supply their captured epoch for an atomic ABA fence."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            if self._active_owner_locked(reg) != owner or not owner:
                return False
            if activation_epoch is not None and (type(activation_epoch) is not int or
                    activation_epoch != self._activation_epoch_locked(reg)):
                return False
            rec = reg["accounts"][owner["account_id"]]
            outcome = outcome if outcome in SOURCE_OUTCOMES else "schema_error"
            now = self._now()
            observed = _iso_at(observed_at_epoch if observed_at_epoch is not None else now)
            _set_source_outcome(rec, "catalog", outcome, now=now,
                                observed_at=observed if outcome == "success" else "",
                                error_code="" if outcome == "success" else "catalog_collection_failed")
            if outcome == "success":
                rec["catalog"] = _safe_catalog({"models": models, "observed_at": observed})
            self._save_registry_locked(reg)
            return True

    def _sync_quota_and_cost_caches(self, account_id: str, rec: dict[str, Any]) -> None:
        with self._exclusive_lock():
            self._sync_quota_and_cost_caches_locked(account_id, rec)

    def _invalidate_active_quota_cache_locked(self) -> None:
        if self.quota_cache_file is not None:
            _write_bytes_atomic_0600(self.quota_cache_file,
                b'{"groups":[],"freshness":"invalidated","outcome":"unknown"}\n',
                enforce_parent_0700=False)

    def _sync_quota_and_cost_caches_locked(self, account_id: str, rec: dict[str, Any]) -> None:
        """No ownerless adoption, fabricated timestamp, or previous account fallback."""
        reg = self._load_registry_locked()
        owner = self._active_owner_locked(reg)
        current = (reg.get("accounts") or {}).get(account_id)
        if (not owner or owner["account_id"] != account_id or
                _account_lifecycle_snapshot(current) != _account_lifecycle_snapshot(rec)):
            return
        quota = rec.get("quota")
        source = _source_view(rec, "quota", now=self._now())
        if self.quota_cache_file is not None:
            observed = _parse_iso_utc(source["observed_at"])
            snap = dict(owner, groups=[], fetched_at_epoch=0, fetched_at_iso="",
                        freshness="invalidated", outcome=source["outcome"], sources={"quota": source})
            if isinstance(quota, dict) and quota.get("groups") and observed:
                snap.update(groups=quota["groups"], fetched_at_epoch=observed.timestamp(),
                            fetched_at_iso=source["observed_at"], freshness=source["freshness"],
                            description=_safe_fact_label(quota.get("description")),
                            plan_tier=str(rec.get("plan_tier") or "unknown"))
            _write_bytes_atomic_0600(self.quota_cache_file,
                (json.dumps(snap, ensure_ascii=False, indent=2) + "\n").encode("utf-8"),
                enforce_parent_0700=False)
        if self.cost_config_file is not None and _current_quota(rec) and isinstance(quota, dict):
            wk = quota.get("weekly_reset_utc")
            if isinstance(wk, dict) and "weekday" in wk and "hour" in wk:
                try:
                    try:
                        import cost_usage
                    except ImportError:
                        from bridge import cost_usage
                    cost_usage.save_weekly_reset_utc(str(self.cost_config_file), int(wk["weekday"]),
                        int(wk["hour"]), int(wk.get("minute", 0)), account_id=account_id)
                except (ValueError, TypeError, OSError):
                    pass

    def switch_account(self, account_id: str) -> dict[str, Any]:
        """Atomically switch active Google account under `fcntl.flock`.

        1. Verify the saved target token and identity against the registered account before any mutation.
        2. Persist a valid current host token only when its identity matches the previously active account.
        3. Restore the verified saved target on drift (including self-switch), while preserving a matching
           same-identity host refresh on self-switch.
        4. Persist the new active ID and sync quota/cost caches.
        """
        aid = validate_account_id(account_id)
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            accounts = reg.get("accounts") or {}
            if aid not in accounts:
                raise AccountError(f"Account '{aid}' not found")

            # Fail closed on hostile paths before any mutation.
            _assert_no_symlink_chain(self.host_token_path)
            target_tpath = self.token_path_for(aid)
            if target_tpath.is_symlink():
                raise SymlinkSecurityError("Target account token path is a symlink")
            if not target_tpath.exists():
                raise AccountError(f"Account '{aid}' has no OAuth token; please login first")

            target_raw = _read_bytes_nofollow(target_tpath, boundary=self.root_dir)
            target_doc = parse_oauth_token_bytes(target_raw)
            if not _matches_registered_identity(target_doc, accounts[aid]):
                raise AccountError(
                    f"Account '{aid}' saved OAuth identity does not match its registered identity; "
                    "please log in again to that account"
                )

            prev_id = reg.get("active_account_id")
            host_raw: bytes | None = None
            host_doc: dict[str, Any] | None = None
            if self.host_token_path.exists():
                try:
                    candidate = _read_bytes_nofollow(self.host_token_path)
                    candidate_doc = parse_oauth_token_bytes(candidate)
                except SymlinkSecurityError:
                    raise
                except Exception:
                    candidate = None
                    candidate_doc = None
                if candidate is not None and candidate_doc is not None:
                    host_raw = candidate
                    host_doc = candidate_doc

            previous_record = accounts.get(prev_id) if isinstance(prev_id, str) else None
            host_matches_previous = (
                host_raw is not None
                and host_doc is not None
                and _matches_registered_identity(host_doc, previous_record)
            )

            # For a self-switch, preserve a legitimate refreshed host token only when it
            # demonstrably matches both the registered account and verified target identity.
            if prev_id == aid and host_matches_previous and host_doc is not None:
                if not _matches_registered_identity(host_doc, accounts[aid]):
                    host_matches_previous = False
                else:
                    target_raw = host_raw  # type: ignore[assignment]

            # Do not overwrite any slot until the target has been fully identity-validated.
            if prev_id and prev_id in accounts and host_matches_previous and host_raw is not None:
                prev_tpath = self.token_path_for(prev_id)
                _write_bytes_atomic_0600(prev_tpath, host_raw, boundary=self.root_dir, enforce_parent_0700=True)

            # Advance under the same lock before changing ambient credentials,
            # including self-switches. Publication rechecks this persistent fence.
            self._advance_activation_epoch_locked(reg)
            # Replace host and active state only with the verified target (or its valid same-identity refresh).
            _write_bytes_atomic_0600(self.host_token_path, target_raw, enforce_parent_0700=False)
            reg["active_account_id"] = aid
            accounts[aid]["status"] = "ready"
            accounts[aid]["updated_at"] = _iso_utc_now()
            self._save_registry_locked(reg)
            self._sync_quota_and_cost_caches_locked(aid, accounts[aid])

            dup_map = self._compute_duplicates(reg)
            return {
                "ok": True,
                "previous_account_id": prev_id,
                "active_account_id": aid,
                "switched": prev_id != aid,
                "account": to_public_dict(
                    accounts[aid],
                    active_account_id=aid,
                    is_duplicate=(aid in dup_map),
                    duplicate_of=dup_map.get(aid),
                ),
            }

    def logout_account(self, account_id: str) -> dict[str, Any]:
        """Remove an account's isolated OAuth token and mark it logged out."""
        aid = validate_account_id(account_id)
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            accounts = reg.get("accounts") or {}
            if aid not in accounts:
                raise AccountError(f"Account '{aid}' not found")
            tpath = self.token_path_for(aid)
            _assert_no_symlink_chain(tpath, stop_at=self.root_dir)
            if tpath.exists():
                tpath.unlink()
            was_active = reg.get("active_account_id") == aid
            if was_active:
                reg["active_account_id"] = None
            accounts[aid]["status"] = "logged_out"
            accounts[aid]["lifecycle_generation"] = uuid.uuid4().hex
            accounts[aid]["quota"] = None
            accounts[aid]["catalog"] = {"models": [], "entitlement": "unknown"}
            accounts[aid]["sources"] = {key: {"freshness": "invalidated", "outcome": "unknown"}
                                        for key in SOURCE_NAMES}
            accounts[aid]["updated_at"] = _iso_utc_now()
            self._save_registry_locked(reg)
            if was_active:
                self._invalidate_active_quota_cache_locked()
            return {
                "ok": True,
                "account_id": aid,
                "was_active": was_active,
                "account": to_public_dict(accounts[aid], active_account_id=reg.get("active_account_id")),
            }

    def delete_account(self, account_id: str) -> dict[str, Any]:
        """Remove an account slot and its isolated profile directory under `fcntl.flock`."""
        aid = validate_account_id(account_id)
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            accounts = reg.get("accounts") or {}
            if aid not in accounts:
                raise AccountError(f"Account '{aid}' not found")
            pdir = self.profile_dir_for(aid)
            _assert_no_symlink_chain(pdir, stop_at=self.root_dir)
            if pdir.exists():
                shutil.rmtree(pdir)
            was_active = reg.get("active_account_id") == aid
            if was_active:
                reg["active_account_id"] = None
            accounts.pop(aid, None)
            self._save_registry_locked(reg)
            if was_active:
                self._invalidate_active_quota_cache_locked()
            return {
                "ok": True,
                "account_id": aid,
                "was_active": was_active,
            }

    # -- Host-to-Active-Slot Keepalive & Periodic Slot Renewal ----------------

    # -- Official Quota & Tier Collection (zero LLM tokens) ------------------

    @contextmanager
    def _isolated_probe_profile(self, account_id: str, *, usage: bool = False):
        """Copy one credential into a disposable HOME; never link to a real profile.

        Only successful probes can commit a refreshed credential. Process teardown
        belongs inside this context and precedes removal of every private file.
        """
        aid = validate_account_id(account_id)
        source = self.token_path_for(aid)
        # Check BEFORE the registry lock, whose setup repairs root permissions.
        try:
            raw, version = _read_probe_token(source, self.root_dir)
            original = parse_oauth_token_bytes(raw)
        except AccountError:
            raise
        except Exception:
            raise AccountError("Target credential unavailable or unsafe") from None
        with self._exclusive_lock():
            rec = (self._load_registry_locked().get("accounts") or {}).get(aid)
            snapshot = _account_lifecycle_snapshot(rec)
            if snapshot is None:
                raise AccountError("Target account no longer exists or is logged out")
            if _read_probe_token(source, self.root_dir)[1] != version:
                raise AccountError("Target credential changed before probe")
        with tempfile.TemporaryDirectory(prefix="agy-account-") as td:
            home = Path(td)
            _assert_no_symlink_chain(home, stop_at=Path(home.anchor))
            home_info = home.lstat()
            if stat.S_IMODE(home_info.st_mode) != 0o700:
                raise AccountError("Probe HOME must be 0700")
            gemini = home / ".gemini"
            app = "antigravity-cli" if usage else "antigravity-acp"
            token = gemini / app / "antigravity-oauth-token"
            _write_bytes_atomic_0600(token, raw, boundary=home)
            env = build_isolated_acp_env(home=home)
            try:
                yield home, gemini, token, env
                if home.lstat() != home_info:
                    # Directory mtime changes as the CLI writes auxiliary files;
                    # compare identity/mode rather than timestamps.
                    now = home.lstat()
                    if ((now.st_dev, now.st_ino, stat.S_IMODE(now.st_mode)) !=
                            (home_info.st_dev, home_info.st_ino, 0o700)):
                        raise AccountError("Probe HOME changed during collection")
                updated, _ = _read_probe_token(token, home)
                refreshed = parse_oauth_token_bytes(updated)
                if is_token_expiring(refreshed, skew_sec=0):
                    raise AccountError("Probe left an expired credential")
                if updated != raw:
                    expected_identity = (_normalized_identity_email(original.get("id_token_email"))
                                         or _normalized_identity_email(rec.get("email")))
                    if (not expected_identity or expected_identity !=
                            _normalized_identity_email(refreshed.get("id_token_email"))):
                        raise AccountError("Probe changed the target OAuth identity")
                    with self._exclusive_lock():
                        reg = self._load_registry_locked()
                        current = (reg.get("accounts") or {}).get(aid)
                        if _account_lifecycle_snapshot(current) != snapshot:
                            return
                        try:
                            committed = _commit_probe_token(source, self.root_dir, updated, version)
                        except FileNotFoundError:
                            return
                        if committed and _heal_token_source_locked(
                            current, now=self._now(), require_existing_state=True
                        ):
                            self._save_registry_locked(reg)
            except (AccountError, GoogleProbeError, GeneratorExit, KeyboardInterrupt, SystemExit):
                raise
            except Exception as exc:
                # Never interpolate CLI stdout/stderr/exception strings: an
                # arbitrary credential need not match any known token regex.
                raise AccountError("Isolated account probe failed") from exc

    def fetch_account_quota_isolated(
        self, account_id: str, *, timeout_sec: float = 120.0,
    ) -> dict[str, Any]:
        """Official zero-token usage, with a real per-invocation private HOME."""
        with self._isolated_probe_profile(account_id, usage=True) as (home, _, token, env):
            proc = None
            try:
                # Validate again immediately before launch; no symlinks or loose
                # permissions created during environment preparation are accepted.
                _read_probe_token(token, home)
                proc = self._popen_fn(
                    [self.agy_bin, "usage", "--json"], stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True, env=env, cwd=str(home), text=True, umask=0o077,
                )
                out, err = proc.communicate(timeout=max(0.05, min(120.0, float(timeout_sec))))
                if proc.returncode != 0:
                    if _is_location_eligibility_error(err):
                        raise AccountEligibilityError(ELIGIBILITY_LOCATION_ERROR)
                    raise AccountError("usage probe failed")
                if len(out) > MAX_PROBE_RESPONSE_BYTES:
                    raise AccountError("usage probe response exceeded size limit")
                try:
                    doc = json.loads(out)
                    data = doc["command"]["data"]
                    groups = data["groups"]
                except (ValueError, TypeError, KeyError):
                    raise AccountError("usage probe returned invalid JSON") from None
                if not isinstance(groups, list) or not groups or not all(isinstance(g, dict) for g in groups):
                    raise AccountError("no quota summary is available for this account")
                observed = self._now()
                safe = _extract_quota_summary({"groups": groups, "fetched_at_iso": _iso_at(observed)})
                result = {"groups": safe["groups"], "fetched_at_epoch": observed,
                          "fetched_at_iso": _iso_at(observed),
                          "description": _safe_fact_label(data.get("description"))}
            except subprocess.TimeoutExpired:
                raise AccountError("usage probe timed out") from None
            except AccountError:
                raise
            except Exception:
                raise AccountError("failed to run usage probe") from None
            finally:
                terminate_process_group(proc, grace_sec=0.5)
        return result

    @staticmethod
    def _acp_request(
        proc: Any, rid: int, method: str, params: dict[str, Any], deadline: float,
    ) -> dict[str, Any]:
        if proc.stdin is None:
            raise AccountError("ACP stdin unavailable")
        proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": rid,
                                     "method": method, "params": params}) + "\n")
        proc.stdin.flush()
        return _acp_read_response(proc, rid, deadline)

    def _run_isolated_acp(self, account_id: str, *, tier: bool, timeout_sec: float) -> dict[str, Any]:
        with self._isolated_probe_profile(account_id) as (home, gemini, token, env):
            proc = None
            session_new_error: AccountError | None = None
            try:
                _read_probe_token(token, home)
                proc = self._popen_fn(
                    [self.agy_bin, "acp", "--gemini-dir", str(gemini),
                     "--app-data-dir", "antigravity-acp"],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                    start_new_session=True, env=env, cwd=str(home), text=True, bufsize=1, umask=0o077,
                )
                deadline = time.monotonic() + max(0.05, min(60.0, float(timeout_sec)))
                self._acp_request(proc, 1, "initialize",
                                  {"protocolVersion": 1, "clientCapabilities": {}}, deadline)
                if tier:
                    response = self._acp_request(
                        proc, 2, "session/new", {"cwd": str(home), "mcpServers": []}, deadline
                    )
                    meta = response["result"].get("_meta") or {}
                    value = (meta.get("antigravity") or {}).get("tier") or {}
                    tier_id, tier_name = str(value.get("id") or ""), str(value.get("name") or "")
                    if not tier_id and not tier_name:
                        raise AccountError("tier probe: no tier metadata in session response")
                    result = {"tier_id": tier_id, "tier_name": tier_name}
                else:
                    # Newer `agy acp` releases refresh OAuth tokens lazily on session/new
                    # rather than initialize; fall back to session/new (0 LLM tokens) when still expired.
                    current = parse_oauth_token_bytes(_read_probe_token(token, home)[0])
                    if is_token_expiring(current, skew_sec=0):
                        try:
                            self._acp_request(
                                proc, 2, "session/new", {"cwd": str(home), "mcpServers": []}, deadline
                            )
                        except GoogleProbeError:
                            raise
                        except AccountError as exc:
                            session_new_error = exc
            finally:
                terminate_process_group(proc, grace_sec=0.5)
            if not tier:
                result = parse_oauth_token_bytes(_read_probe_token(token, home)[0])
                if is_token_expiring(result, skew_sec=0):
                    if session_new_error is not None:
                        raise session_new_error
                    raise AccountError("Isolated token refresh did not renew expired credential")
        return result

    def fetch_account_tier_isolated(
        self, account_id: str, *, timeout_sec: float = 60.0,
    ) -> dict[str, Any]:
        """Initialize + session/new only; never send a prompt or inherit a daemon."""
        return self._run_isolated_acp(account_id, tier=True, timeout_sec=timeout_sec)

    def _collect_account_source(self, aid: str, source: str, snapshot: tuple) -> dict[str, Any]:
        """Collect under a per-lifecycle lease, publish only to its captured lifecycle."""
        changed = {"ok": False, "state_changed": True, "receipt_status": "blocked",
                   "error": "Account state changed during collection"}
        with self._source_lease(aid, snapshot, source) as status:
            with self._exclusive_lock():
                rec = (self._load_registry_locked().get("accounts") or {}).get(aid)
                if _account_lifecycle_snapshot(rec) != snapshot:
                    return changed
                view = _source_view(rec, source, now=self._now())
            if status != "started":
                result = {"ok": status == "cached", "receipt_status": status, "source": view}
                if status == "blocked":
                    result["error"] = "Account collection blocked; explicit reauthorization required"
                    if view["outcome"] == "eligibility_blocked":
                        result.update(error=ELIGIBILITY_LOCATION_ERROR, eligibility_blocked=True)
                return result
            data, outcome, code, retry_after = None, "success", "", None
            try:
                data = (self.fetch_account_quota_isolated(aid) if source == "quota" else
                        self.fetch_account_tier_isolated(aid))
                if (not isinstance(data, dict) or
                        (source == "quota" and not isinstance(data.get("groups"), list)) or
                        (source == "tier" and not (data.get("tier_id") or data.get("tier_name")))):
                    raise GoogleProbeError("Collector schema not recognized", error_code="schema_error")
            except Exception as exc:
                outcome, code = _failure_outcome(exc, source)
                retry_after = getattr(exc, "retry_after_sec", None)
            with self._exclusive_lock():
                reg = self._load_registry_locked()
                rec = (reg.get("accounts") or {}).get(aid)
                if _account_lifecycle_snapshot(rec) != snapshot:
                    return changed
                now = self._now()
                _set_source_outcome(rec, source, outcome, now=now, error_code=code,
                    observed_at=_safe_fact_time(data.get("fetched_at_iso"))
                        if source == "quota" and isinstance(data, dict) else "",
                    retry_after_sec=retry_after)
                if outcome == "success" and source == "quota":
                    safe_quota = _extract_quota_summary(data)
                    rec["quota"] = {"groups": safe_quota["groups"],
                        "fetched_at_iso": _source_view(rec, source, now=now)["observed_at"],
                        "fetched_at_epoch": (_parse_iso_utc(_source_view(rec, source, now=now)["observed_at"]).timestamp()),
                        "description": _safe_fact_label(data.get("description"))}
                    if isinstance(data.get("weekly_reset_utc"), dict):
                        # Backward compatible local reset policy only when explicit numeric fields are supplied.
                        wr = data["weekly_reset_utc"]
                        if (type(wr.get("weekday")) is int and 0 <= wr["weekday"] <= 6 and
                            type(wr.get("hour")) is int and 0 <= wr["hour"] <= 23 and
                            type(wr.get("minute", 0)) is int and 0 <= wr.get("minute", 0) <= 59):
                            rec["quota"]["weekly_reset_utc"] = {key: wr.get(key, 0) for key in ("weekday", "hour", "minute")}
                    if (rec.get("last_error") == ELIGIBILITY_LOCATION_ERROR and
                            not any(_source_view(rec, other)["outcome"] == "eligibility_blocked"
                                    for other in SOURCE_NAMES if other != source)):
                        rec["last_error"] = ""
                elif outcome == "success":
                    plan, label = classify_plan_tier(data.get("tier_id"), data.get("tier_name"))
                    rec.update(plan_tier=plan, plan_label=label,
                               current_tier_id=_safe_fact_label(data.get("tier_id")))
                    rec["tier"] = {"raw_id": _safe_fact_label(data.get("tier_id")),
                                   "raw_name": _safe_fact_label(data.get("tier_name")),
                                   "normalized_class": plan, "source": "native_acp_effective_tier"}
                elif outcome == "eligibility_blocked":
                    rec["last_error"] = ELIGIBILITY_LOCATION_ERROR
                rec["updated_at"] = _iso_at(now)
                self._save_registry_locked(reg)
                # Failed attempts also invalidate freshness in the active cache.
                if source == "quota":
                    self._sync_quota_and_cost_caches_locked(aid, rec)
                result = {"ok": outcome == "success", "source": _source_view(rec, source, now=now),
                          "receipt_status": "started"}
                if outcome != "success":
                    result["error"] = (ELIGIBILITY_LOCATION_ERROR if outcome == "eligibility_blocked"
                                       else "Account " + source + " collection failed")
                    if outcome == "eligibility_blocked":
                        result["eligibility_blocked"] = True
                if source == "tier" and outcome == "success":
                    result.update(plan_tier=rec["plan_tier"], plan_label=rec["plan_label"])
                return result

    def refresh_account_quota_and_tier(self, account_id: str) -> dict[str, Any]:
        """Manual/batch/host refresh all join the same bounded per-source policy."""
        aid = validate_account_id(account_id)
        with self._exclusive_lock():
            snapshot = _account_lifecycle_snapshot((self._load_registry_locked().get("accounts") or {}).get(aid))
        result: dict[str, Any] = {"account_id": aid, "quota_ok": False, "tier_ok": False, "sources": {}}
        receipts = {}
        abort = snapshot is None
        for source in ("quota", "tier"):
            item = ({"ok": False, "receipt_status": "blocked", "state_changed": True,
                     "error": "Account state changed during collection"} if abort else
                    self._collect_account_source(aid, source, snapshot))
            abort = abort or item.get("state_changed", False)
            result[source + "_ok"] = item["ok"]
            if item.get("error"):
                result[source + "_error"] = item["error"]
            if item.get("source"):
                result["sources"][source] = item["source"]
            for key in ("eligibility_blocked", "plan_tier", "plan_label"):
                if key in item:
                    result[key] = item[key]
            receipts[source] = {"status": item["receipt_status"],
                                "next_attempt_at": item.get("source", {}).get("next_attempt_at", "")}
            # A strict refusal is not permission to try another source/account/host.
            if item.get("source", {}).get("outcome") in BLOCKED_OUTCOMES:
                abort = True
        statuses = [v["status"] for v in receipts.values()]
        result["receipt"] = {"status": next((x for x in ("started", "joined", "blocked", "cooldown", "cached")
                                                          if x in statuses), "blocked"), "sources": receipts}
        return result

    def refresh_all_quotas_and_tiers(self) -> dict[str, Any]:
        with self._try_collection_lock("automatic-bulk") as acquired:
            if not acquired:
                return {"ok": True, "results": {}, "receipt": {"status": "joined", "sources": {}}}
            return self._refresh_all_quotas_and_tiers()

    def _refresh_all_quotas_and_tiers(self) -> dict[str, Any]:
        """Collect official quota + tier for every logged-in account (zero LLM tokens).

        Per-account failures never abort the loop; each result is returned in the
        summary. Intended to be called from the token keepalive loop and the Studio
        refresh-quota endpoint.
        """
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            candidate_ids = [
                aid
                for aid, rec in (reg.get("accounts") or {}).items()
                if rec.get("status") != "logged_out" and self.token_path_for(aid).exists()
            ]
        results: dict[str, dict[str, Any]] = {}
        for aid in candidate_ids:
            try:
                results[aid] = self.refresh_account_quota_and_tier(aid)
            except Exception:
                results[aid] = {
                    "account_id": aid,
                    "quota_ok": False,
                    "tier_ok": False,
                    "error": "Account quota/tier collection failed",
                }
        return {
            "ok": all(r.get("quota_ok") and r.get("tier_ok") for r in results.values()) if results else True,
            "results": results,
        }

    def sync_host_to_active_slot(self) -> dict[str, Any]:
        """Sync the CLI-kept-fresh host token back into the ACTIVE account's slot.

        The native CLI continuously refreshes the host token file for whichever account is
        active. The slot copy made at activation time goes stale, so Studio-side refreshes
        eventually hit HTTP 401 and force a manual re-login. This method copies the host
        token back into the active account's slot whenever its identity matches the
        registered identity, keeping the slot permanently fresh at zero cost.

        Fail-closed: any identity mismatch, unreadable host token, or hostile path aborts
        the sync without touching the slot.
        """
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            aid = reg.get("active_account_id")
            if not aid or not isinstance(aid, str) or aid not in (reg.get("accounts") or {}):
                return {"ok": True, "status": "skipped_no_active"}
            rec = reg["accounts"][aid]
            tpath = self.token_path_for(aid)
            _assert_no_symlink_chain(tpath, stop_at=self.root_dir)
            if not tpath.exists():
                return {"ok": True, "status": "skipped_no_token", "account_id": aid}
            _assert_no_symlink_chain(self.host_token_path)
            if not self.host_token_path.exists():
                return {"ok": True, "status": "skipped_host_missing", "account_id": aid}
            try:
                host_raw = _read_bytes_nofollow(self.host_token_path)
                host_doc = parse_oauth_token_bytes(host_raw)
            except Exception:
                return {"ok": True, "status": "skipped_host_unreadable", "account_id": aid}
            if not _matches_registered_identity(host_doc, rec):
                return {"ok": True, "status": "skipped_identity_mismatch", "account_id": aid}
            _write_bytes_atomic_0600(tpath, host_raw, boundary=self.root_dir, enforce_parent_0700=True)
            if not is_token_expiring(host_doc, skew_sec=0):
                if _heal_token_source_locked(rec, now=self._now()):
                    self._save_registry_locked(reg)
            return {"ok": True, "status": "synced", "account_id": aid}

    def _renew_token_scheduled(self, aid: str, snapshot: tuple, *,
                               timeout_sec: float = DEFAULT_REFRESH_SUBPROC_TIMEOUT_SEC) -> dict[str, Any]:
        """Valid credentials are not renewed as keepalive; failure never changes account."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            rec = (reg.get("accounts") or {}).get(aid)
            if _account_lifecycle_snapshot(rec) != snapshot:
                return {"ok": False, "status": "blocked", "error": "Account state changed during collection"}
            raw = _read_bytes_nofollow(self.token_path_for(aid), boundary=self.root_dir)
            doc = parse_oauth_token_bytes(raw)
            if not is_token_expiring(doc):
                if _heal_token_source_locked(rec, now=self._now()):
                    self._save_registry_locked(reg)
                return {"ok": True, "status": "valid", "token_doc": doc}
        with self._source_lease(aid, snapshot, "token") as status:
            if status != "started":
                # Expiry is authoritative: a cached renewal receipt cannot bless an expired file.
                return {"ok": False, "status": status, "error": "Token renewal deferred"}
            outcome, code, renewed, retry_after = "success", "", None, None
            try:
                renewed = self.refresh_token_isolated(aid, timeout_sec=timeout_sec)
                renewed = parse_oauth_token_bytes(json.dumps(renewed).encode())
                if is_token_expiring(renewed, skew_sec=0):
                    raise AccountError("Token renewal left an expired credential")
            except Exception as exc:
                outcome, code = _failure_outcome(exc, "token")
                retry_after = getattr(exc, "retry_after_sec", None)
            with self._exclusive_lock():
                reg = self._load_registry_locked()
                rec = (reg.get("accounts") or {}).get(aid)
                if _account_lifecycle_snapshot(rec) != snapshot:
                    return {"ok": False, "status": "blocked", "error": "Account state changed during collection"}
                _set_source_outcome(rec, "token", outcome, now=self._now(), error_code=code,
                                    retry_after_sec=retry_after)
                rec["updated_at"] = _iso_at(self._now())
                self._save_registry_locked(reg)
            return {"ok": outcome == "success", "status": "started", "token_doc": renewed,
                    "error": "" if outcome == "success" else "Account token collection failed"}

    def refresh_all_slots_periodic(self, *, timeout_sec: float = DEFAULT_REFRESH_SUBPROC_TIMEOUT_SEC) -> dict[str, Any]:
        """Serial automatic renewal; TTL/backoff and lifecycle leases are shared with manual refresh."""
        with self._try_collection_lock("automatic-bulk") as acquired:
            if not acquired:
                return {"ok": True, "renewed": [], "skipped": {}, "errors": {}, "status": "joined"}
            with self._exclusive_lock():
                reg = self._load_registry_locked()
                candidates = [(aid, _account_lifecycle_snapshot(rec))
                    for aid, rec in (reg.get("accounts") or {}).items()
                    if rec.get("status") != "logged_out" and self.token_path_for(aid).exists()]
            renewed, skipped, errors = [], {}, {}
            for aid, snapshot in candidates:
                try:
                    item = self._renew_token_scheduled(aid, snapshot, timeout_sec=timeout_sec)
                    if item["ok"] and item["status"] == "started":
                        renewed.append(aid)
                    elif item["ok"] or item["status"] in ("joined", "cooldown", "cached"):
                        skipped[aid] = item["status"]
                    else:
                        errors[aid] = item["error"]
                except Exception:
                    errors[aid] = "Account token collection failed"
            return {"ok": not errors, "renewed": renewed, "skipped": skipped, "errors": errors}

    # -- Isolated Zero-Token Token Renewal ----------------------------------

    def refresh_token_isolated(self, account_id: str, *, timeout_sec: float = DEFAULT_REFRESH_SUBPROC_TIMEOUT_SEC) -> dict[str, Any]:
        """Renew an expired isolated profile token via headless `agy acp` JSON-RPC `initialize` (0 LLM tokens).

        Never touches host `~/.gemini/antigravity-cli/`.
        """
        return self._run_isolated_acp(account_id, tier=False, timeout_sec=timeout_sec)

    # -- Direct Google Identity Sync (Official Userinfo Only) ---------------

    def _probe_endpoints_for_token(
        self,
        access_token: str,
        auth_method: str = "oauth-personal",
        *,
        timeout_sec: float = MAX_PROBE_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Fetch official Google OAuth userinfo identity fields only (zero internal quota API calls)."""
        _ = auth_method
        userinfo = self._http_request_fn(
            "GET",
            GOOGLE_USERINFO_URL,
            access_token=access_token,
            timeout_sec=timeout_sec,
        )
        google_uid = str(userinfo.get("id") or "").strip()
        email = str(userinfo.get("email") or "").strip()
        fingerprint = compute_credential_fingerprint(google_uid) if google_uid else ""
        return {
            "google_user_id": google_uid,
            "email": email,
            "credential_fingerprint": fingerprint,
        }

    def refresh_account(self, account_id: str | None = None, *, timeout_sec: float = MAX_PROBE_TIMEOUT_SEC) -> dict[str, Any]:
        """Official userinfo only; fenced identity I/O cannot revive an obsolete login."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            aid = validate_account_id(account_id) if account_id is not None else reg.get("active_account_id")
            rec = (reg.get("accounts") or {}).get(aid)
            snapshot = _account_lifecycle_snapshot(rec)
            if not aid or snapshot is None:
                raise AccountError("No available target or active account found to refresh")
            auth_method = str(rec.get("auth_method") or "oauth-personal")
            expected_subject = str(rec.get("google_user_id") or "").strip()
            tpath = self.token_path_for(aid)
            raw_tok, version = _read_probe_token(tpath, self.root_dir)
            tok_doc = parse_oauth_token_bytes(raw_tok)
        # Renew only when the documented credential expiry actually requires it.
        if is_token_expiring(tok_doc):
            renewal = self._renew_token_scheduled(aid, snapshot)
            if not renewal["ok"]:
                raise AccountError(renewal["error"])
            tok_doc = renewal["token_doc"]
            with self._exclusive_lock():
                current = (self._load_registry_locked().get("accounts") or {}).get(aid)
                if _account_lifecycle_snapshot(current) != snapshot:
                    raise AccountError("Account state changed during collection")
                _, version = _read_probe_token(tpath, self.root_dir)
        with self._source_lease(aid, snapshot, "identity") as status:
            if status != "started":
                account = self.get_account(aid)
                if not account:
                    raise AccountError("Account state changed during collection")
                account["refresh_receipt"] = {"status": status, "sources": {
                    "identity": {"status": status, "next_attempt_at": account["sources"]["identity"]["next_attempt_at"]}}}
                return account
            outcome, code, probe_data, failure, retry_after = "success", "", None, None, None
            try:
                access = str(tok_doc["token"]["access_token"])
                probe_data = self._probe_endpoints_for_token(access, auth_method, timeout_sec=timeout_sec)
                if not probe_data.get("google_user_id") or not _normalized_identity_email(probe_data.get("email")):
                    raise GoogleProbeError("Identity schema not recognized", error_code="schema_error")
                expected = _normalized_identity_email(tok_doc.get("id_token_email")) or snapshot[1]
                if ((expected and _normalized_identity_email(probe_data.get("email")) != expected)
                        or (expected_subject and probe_data["google_user_id"] != expected_subject)
                        or (snapshot[2] and probe_data["credential_fingerprint"] != snapshot[2])):
                    raise GoogleProbeError("Identity mismatch", error_code="invalid_grant")
            except Exception as exc:
                # No blanket 401 retry: valid token refusal/invalid grant is blocked.
                # A credential can expire between the initial check and HTTP response;
                # the next explicit refresh enters the single bounded renewal path above.
                outcome, code = _failure_outcome(exc, "identity")
                retry_after = getattr(exc, "retry_after_sec", None)
                failure = GoogleProbeError("Account identity collection failed",
                    status_code=getattr(exc, "status_code", None), error_code=code)
            with self._exclusive_lock():
                reg = self._load_registry_locked()
                rec = (reg.get("accounts") or {}).get(aid)
                if _account_lifecycle_snapshot(rec) != snapshot:
                    raise AccountError("Account state changed during collection")
                try:
                    current_version = _read_probe_token(tpath, self.root_dir)[1]
                except (OSError, AccountError):
                    raise AccountError("Account state changed during collection") from None
                if current_version != version:
                    raise AccountError("Account credential changed during collection")
                now = self._now()
                _set_source_outcome(rec, "identity", outcome, now=now, error_code=code,
                                    retry_after_sec=retry_after)
                if outcome == "success":
                    rec.update(email=probe_data["email"], google_user_id=probe_data["google_user_id"],
                               credential_fingerprint=probe_data["credential_fingerprint"],
                               status="ready", last_checked_at=_iso_at(now))
                    if str(rec.get("plan_tier") or "") not in PLAN_TIER_LABELS:
                        rec.update(plan_tier="unknown", plan_label=PLAN_TIER_LABELS["unknown"])
                rec["updated_at"] = _iso_at(now)
                self._save_registry_locked(reg)
                dup_map = self._compute_duplicates(reg)
                result = to_public_dict(rec, active_account_id=reg.get("active_account_id"),
                    is_duplicate=(aid in dup_map), duplicate_of=dup_map.get(aid))
            if failure:
                raise failure
            result["refresh_receipt"] = {"status": "started", "sources": {
                "identity": {"status": "started", "next_attempt_at": ""}}}
            return result

    def refresh_all_accounts(self, *, timeout_sec: float = MAX_PROBE_TIMEOUT_SEC) -> dict[str, Any]:
        """Refresh all logged-in accounts and return updated summaries + per-account errors."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            candidate_ids = [
                aid for aid, rec in (reg.get("accounts") or {}).items()
                if self.token_path_for(aid).exists() and rec.get("status") != "logged_out"
            ]
        refreshed: list[dict[str, Any]] = []
        errors: dict[str, str] = {}
        for aid in candidate_ids:
            try:
                refreshed.append(self.refresh_account(aid, timeout_sec=timeout_sec))
            except Exception:
                errors[aid] = "Account identity collection failed"
        return {
            "ok": len(errors) == 0,
            "refreshed": refreshed,
            "errors": errors,
            "summary": self.summarize_plan_quotas(),
        }

    # -- Multi-Plan Deduplicated Aggregation & Recommendation (C6) ----------

    def summarize_plan_quotas(self, *, for_group: bool = False) -> dict[str, Any]:
        """Aggregate multi-plan quota pools deduplicated strictly by `credential_fingerprint`."""
        with self._exclusive_lock():
            reg = self._load_registry_locked()
            active_id = reg.get("active_account_id")
            dup_map = self._compute_duplicates(reg)
            accounts = reg.get("accounts") or {}
            ordered_ids = sorted(accounts.keys(), key=lambda aid: (0 if aid == active_id else 1, aid))

            tiers: dict[str, dict[str, Any]] = {}
            seen_keys: set[str] = set()
            total_unique = 0
            total_slots = 0
            duplicate_slot_count = 0

            pool_keys = ("gemini_5h", "gemini_weekly", "claude_gpt_5h", "claude_gpt_weekly")

            for aid in ordered_ids:
                rec = accounts[aid]
                total_slots += 1
                plan_tier = str(rec.get("plan_tier") or "unknown")
                plan_label = str(rec.get("plan_label") or PLAN_TIER_LABELS.get(plan_tier, "Unknown"))
                tier_entry = tiers.setdefault(plan_tier, {
                    "plan_tier": plan_tier,
                    "plan_label": plan_label,
                    "unique_accounts": 0,
                    "slot_count": 0,
                    "duplicate_slots": 0,
                    "account_ids": [],
                    "pools": {
                        pk: {
                            "accounts_with_data": 0,
                            "total_remaining_fraction": 0.0,
                            "avg_remaining_pct": None,
                            "max_remaining_pct": None,
                            "exhausted_count": 0,
                            "earliest_reset_at": None,
                        }
                        for pk in pool_keys
                    },
                })
                tier_entry["slot_count"] += 1
                tier_entry["account_ids"].append(aid)

                fp = str(rec.get("credential_fingerprint") or "").strip()
                dedup_key = f"fp:{fp}" if fp else f"slot:{aid}"
                if aid in dup_map or dedup_key in seen_keys:
                    tier_entry["duplicate_slots"] += 1
                    duplicate_slot_count += 1
                    continue
                seen_keys.add(dedup_key)
                tier_entry["unique_accounts"] += 1
                total_unique += 1

                if not _current_quota(rec):
                    continue
                qs = _extract_quota_summary(rec.get("quota"))
                for pk in pool_keys:
                    pct_val = qs.get(f"{pk}_pct")
                    rst_val = qs.get(f"{pk}_reset_at")
                    if pct_val is None:
                        continue
                    pool = tier_entry["pools"][pk]
                    frac = max(0.0, min(1.0, float(pct_val) / 100.0))
                    pool["accounts_with_data"] += 1
                    pool["total_remaining_fraction"] = round(pool["total_remaining_fraction"] + frac, 4)
                    if pool["max_remaining_pct"] is None or pct_val > pool["max_remaining_pct"]:
                        pool["max_remaining_pct"] = round(float(pct_val), 1)
                    if pct_val <= 5.0:
                        pool["exhausted_count"] += 1
                    if rst_val:
                        cur_rst = pool["earliest_reset_at"]
                        if cur_rst is None:
                            pool["earliest_reset_at"] = rst_val
                        else:
                            dt_new = _parse_iso_utc(rst_val)
                            dt_old = _parse_iso_utc(cur_rst)
                            if dt_new is not None and (dt_old is None or dt_new < dt_old):
                                pool["earliest_reset_at"] = rst_val

            for tier_entry in tiers.values():
                for pool in tier_entry["pools"].values():
                    cnt = pool["accounts_with_data"]
                    if cnt > 0:
                        pool["avg_remaining_pct"] = round((pool["total_remaining_fraction"] / cnt) * 100.0, 1)

            ordered_tiers = sorted(
                tiers.values(),
                key=lambda t: (-PLAN_TIER_PRIORITY.get(t["plan_tier"], 0), t["plan_tier"]),
            )
            return {
                "active_account_id": active_id,
                "total_unique_accounts": total_unique,
                "total_slots": total_slots,
                "duplicate_slot_count": duplicate_slot_count,
                "for_group": bool(for_group),
                "tiers": ordered_tiers,
            }

    def recommend_account(self, model_group: str = "claude_gpt", *, for_group: bool = False) -> dict[str, Any]:
        """Recommend the best non-exhausted account for `model_group` (`claude_gpt` or `gemini`)."""
        mg = str(model_group or "claude_gpt").strip().lower()
        if mg not in ("claude_gpt", "gemini"):
            raise ValueError("model_group must be 'claude_gpt' or 'gemini'")

        with self._exclusive_lock():
            reg = self._load_registry_locked()
            active_id = reg.get("active_account_id")
            dup_map = self._compute_duplicates(reg)
            accounts = reg.get("accounts") or {}

            candidates: list[tuple[tuple[float, int, int, str], dict[str, Any], float]] = []
            seen_fps: set[str] = set()
            ordered_ids = sorted(accounts.keys(), key=lambda aid: (0 if aid == active_id else 1, aid))

            for aid in ordered_ids:
                rec = accounts[aid]
                if not _current_quota(rec):
                    continue
                fp = str(rec.get("credential_fingerprint") or "").strip()
                if aid in dup_map or (fp and fp in seen_fps):
                    continue
                if fp:
                    seen_fps.add(fp)
                qs = _extract_quota_summary(rec.get("quota"))
                if mg == "gemini":
                    p5 = qs.get("gemini_5h_pct")
                    pw = qs.get("gemini_weekly_pct")
                else:
                    p5 = qs.get("claude_gpt_5h_pct")
                    pw = qs.get("claude_gpt_weekly_pct")
                vals = [v for v in (p5, pw) if v is not None]
                if not vals:
                    continue
                eff_pct = min(vals)
                if eff_pct <= 5.0:
                    continue
                tier_prio = PLAN_TIER_PRIORITY.get(str(rec.get("plan_tier") or "unknown"), 0)
                is_active_bonus = 1 if aid == active_id else 0
                pub = to_public_dict(
                    rec,
                    active_account_id=active_id,
                    is_duplicate=False,
                    duplicate_of=None,
                    for_group=for_group,
                )
                candidates.append(((eff_pct, tier_prio, is_active_bonus, aid), pub, eff_pct))

            candidates.sort(key=lambda item: (-item[0][0], -item[0][1], -item[0][2], item[0][3]))
            if not candidates:
                return {
                    "model_group": mg,
                    "recommended": None,
                    "reason": f"No non-exhausted account available for {mg}",
                    "candidates": [],
                }
            best_pub = candidates[0][1]
            best_pct = candidates[0][2]
            return {
                "model_group": mg,
                "recommended": best_pub,
                "reason": f"Selected {best_pub['account_id']} ({best_pub['plan_label']}, min remaining {best_pct:.1f}%)",
                "candidates": [c[1] for c in candidates],
            }


# ---------------------------------------------------------------------------
# Headless OAuth Login State Machine (`GoogleLoginFlowManager`)
# ---------------------------------------------------------------------------

class _LoginFlowState:
    __slots__ = (
        "flow_id",
        "account_id",
        "alias",
        "owner_session_id",
        "oauth_state",
        "auth_url",
        "proc",
        "status",
        "created_at",
        "expires_at",
        "error",
        "account",
        "timer",
    )

    def __init__(
        self,
        *,
        flow_id: str,
        account_id: str,
        alias: str,
        owner_session_id: str,
        oauth_state: str,
        auth_url: str,
        proc: Any,
        created_at: float,
        expires_at: float,
    ) -> None:
        self.flow_id = flow_id
        self.account_id = account_id
        self.alias = alias
        self.owner_session_id = owner_session_id
        self.oauth_state = oauth_state
        self.auth_url = auth_url
        self.proc = proc
        self.status = "awaiting_code"
        self.created_at = created_at
        self.expires_at = expires_at
        self.error = ""
        self.account: dict[str, Any] | None = None
        self.timer: threading.Timer | None = None


def validate_oauth_code_or_callback_url(raw_input: Any, expected_state: str) -> str:
    """Strictly validate user-pasted OAuth authorization code or official callback URL.

    Raises `ValueError` on any control characters, non-official callback host/path,
    OAuth `state` mismatch, or malformed code. Never passes untrusted data to stdin.
    """
    if not isinstance(raw_input, str):
        raise ValueError("code_or_url must be a string")
    if not raw_input or len(raw_input) > 4096:
        raise ValueError("code_or_url is empty or exceeds maximum length")
    if any(ord(c) < 0x20 or ord(c) == 0x7f for c in raw_input):
        raise ValueError("Control characters are forbidden in OAuth code/URL")

    cleaned = raw_input.strip()
    if not cleaned:
        raise ValueError("code_or_url cannot be blank")

    lower = cleaned.lower()
    is_url_like = ("://" in cleaned) or lower.startswith(("http:", "https:", "javascript:", "data:", "file:"))
    if is_url_like:
        parsed = urllib.parse.urlsplit(cleaned)
        if parsed.scheme != "https":
            raise ValueError("Callback URL must use https scheme")
        if parsed.username or parsed.password:
            raise ValueError("Callback URL must not contain credentials")
        if (parsed.hostname or "").lower() != ALLOWED_OAUTH_CALLBACK_HOST or parsed.port is not None:
            raise ValueError(f"Callback URL host must be {ALLOWED_OAUTH_CALLBACK_HOST}")
        if parsed.path != ALLOWED_OAUTH_CALLBACK_PATH:
            raise ValueError(f"Callback URL path must be {ALLOWED_OAUTH_CALLBACK_PATH}")
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
        states = qs.get("state") or []
        codes = qs.get("code") or []
        if len(states) != 1 or len(codes) != 1:
            raise ValueError("Callback URL must contain single 'code' and 'state' query parameters")
        if not expected_state or not hmac.compare_digest(states[0], expected_state):
            raise ValueError("OAuth state mismatch")
        code_val = codes[0]
        if not OAUTH_CODE_RE.fullmatch(code_val):
            raise ValueError("Invalid OAuth authorization code format in callback URL")
        return cleaned

    if any(ch.isspace() for ch in cleaned):
        raise ValueError("OAuth code must not contain whitespace")
    if not OAUTH_CODE_RE.fullmatch(cleaned):
        raise ValueError("Invalid OAuth authorization code format")
    return cleaned


class GoogleLoginFlowManager:
    """Manages headless `agy acp --login` PKCE OAuth flows with session ownership, TTL, and killpg cleanup."""

    def __init__(
        self,
        account_manager: GoogleAccountManager,
        *,
        popen_fn: Callable[..., Any] | None = None,
        url_wait_timeout_sec: float = DEFAULT_URL_WAIT_TIMEOUT_SEC,
        submit_wait_timeout_sec: float = DEFAULT_SUBMIT_WAIT_TIMEOUT_SEC,
        auto_probe_on_login: bool = False,
    ) -> None:
        self.account_manager = account_manager
        self._popen_fn = popen_fn or account_manager._popen_fn
        self._url_wait_timeout_sec = float(url_wait_timeout_sec)
        self._submit_wait_timeout_sec = float(submit_wait_timeout_sec)
        self._auto_probe_on_login = bool(auto_probe_on_login)
        self._lock = threading.RLock()
        self._flows: dict[str, _LoginFlowState] = {}

    def _assert_owner(self, flow: _LoginFlowState, owner_session_id: Any) -> None:
        if not isinstance(owner_session_id, str):
            raise PermissionError("Cross-session access to OAuth flow denied")
        if not hmac.compare_digest(flow.owner_session_id, owner_session_id):
            raise PermissionError("Cross-session access to OAuth flow denied")

    def _public_flow_dict(self, flow: _LoginFlowState, *, include_auth_url: bool = False) -> dict[str, Any]:
        """Serialize flow state; NEVER exposes `oauth_state` and omits `auth_url` from GET views."""
        out: dict[str, Any] = {
            "flow_id": flow.flow_id,
            "account_id": flow.account_id,
            "alias": flow.alias,
            "status": flow.status,
            "created_at": round(flow.created_at, 3),
            "expires_at": round(flow.expires_at, 3),
            "error": scrub_paths_for_public(flow.error),
            "account": flow.account,
        }
        if include_auth_url and flow.status == "awaiting_code":
            out["auth_url"] = flow.auth_url
        return out

    def _expire_flow_by_id(self, flow_id: str) -> None:
        proc_to_kill = None
        with self._lock:
            flow = self._flows.get(flow_id)
            if flow is None or flow.status != "awaiting_code":
                return
            flow.status = "expired"
            flow.error = "OAuth login flow timed out"
            proc_to_kill = flow.proc
            flow.proc = None
            if flow.timer is not None:
                flow.timer.cancel()
                flow.timer = None
        if proc_to_kill is not None:
            terminate_process_group(proc_to_kill)

    def _check_expiry_locked(self, flow: _LoginFlowState) -> Any | None:
        if flow.status == "awaiting_code" and time.monotonic() >= flow.expires_at:
            flow.status = "expired"
            flow.error = "OAuth login flow timed out"
            if flow.timer is not None:
                flow.timer.cancel()
                flow.timer = None
            proc = flow.proc
            flow.proc = None
            return proc
        return None

    def _read_auth_url_from_proc(self, proc: Any, timeout_sec: float) -> tuple[str, str]:
        """Read subprocess stdout until a valid Google OAuth URL with `state` is emitted."""
        result_box: dict[str, str] = {}
        err_lines: list[str] = []

        def _reader() -> None:
            try:
                if proc.stdout is None:
                    return
                for raw_line in proc.stdout:
                    line = raw_line.strip()
                    if not line:
                        continue
                    m = GOOGLE_AUTH_URL_RE.search(line)
                    if m:
                        cand_url = m.group(0)
                        parsed = urllib.parse.urlsplit(cand_url)
                        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=False)
                        states = qs.get("state") or []
                        if parsed.scheme == "https" and (parsed.hostname or "").lower() == "accounts.google.com" and len(states) == 1 and states[0].strip():
                            result_box["auth_url"] = cand_url
                            result_box["oauth_state"] = states[0].strip()
                            return
                    if len(err_lines) < 8:
                        err_lines.append(redact_secrets(line)[:160])
            except Exception as exc:
                err_lines.append(f"read error: {type(exc).__name__}")

        rt = threading.Thread(target=_reader, daemon=True)
        rt.start()
        rt.join(timeout=max(0.2, float(timeout_sec)))
        if "auth_url" not in result_box or "oauth_state" not in result_box:
            detail = " | ".join(err_lines[-3:]) if err_lines else "timed out waiting for Google OAuth URL"
            raise RuntimeError(f"Failed to obtain Google OAuth URL: {redact_secrets(detail)}")
        return result_box["auth_url"], result_box["oauth_state"]

    def start_login(
        self,
        account_id: str,
        alias: str | None = None,
        owner_session_id: str = "",
        timeout_sec: float = DEFAULT_LOGIN_TIMEOUT_SEC,
    ) -> dict[str, Any]:
        """Start an isolated headless `agy acp --login` flow bound to `owner_session_id`."""
        aid = validate_account_id(account_id)
        if not isinstance(owner_session_id, str):
            raise ValueError("owner_session_id must be a string")
        clean_alias = sanitize_alias(alias, aid)
        eff_timeout = min(max(0.2, float(timeout_sec)), MAX_LOGIN_TIMEOUT_SEC)

        # Ensure isolated profile directory exists and is 0700 (anti-symlink checked)
        with self.account_manager._exclusive_lock():
            reg = self.account_manager._load_registry_locked()
            existing = (reg.get("accounts") or {}).get(aid)
            if existing and not alias:
                clean_alias = sanitize_alias(existing.get("alias"), aid)
            pdir = self.account_manager.profile_dir_for(aid)
            _ensure_secure_dir(pdir / "antigravity-acp", boundary=self.account_manager.root_dir, enforce_mode=True)

        # Cancel any prior active flow for the same account_id before starting a fresh one
        self.cancel_flows_for_account(aid)

        cmd = [
            self.account_manager.agy_bin,
            "acp",
            "--gemini-dir",
            str(pdir),
            "--app-data-dir",
            "antigravity-acp",
            "--login",
        ]
        env = build_isolated_acp_env(home=pdir)
        proc = self._popen_fn(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=env,
            text=True,
            bufsize=1,
            cwd=str(pdir),
            umask=0o077,
        )

        try:
            auth_url, oauth_state = self._read_auth_url_from_proc(proc, timeout_sec=min(self._url_wait_timeout_sec, eff_timeout))
        except Exception:
            terminate_process_group(proc)
            raise

        now_mono = time.monotonic()
        flow_id = f"gflow_{secrets.token_hex(12)}"
        flow = _LoginFlowState(
            flow_id=flow_id,
            account_id=aid,
            alias=clean_alias,
            owner_session_id=owner_session_id,
            oauth_state=oauth_state,
            auth_url=auth_url,
            proc=proc,
            created_at=now_mono,
            expires_at=now_mono + eff_timeout,
        )
        timer = threading.Timer(eff_timeout, self._expire_flow_by_id, args=(flow_id,))
        timer.daemon = True
        flow.timer = timer

        with self._lock:
            self._flows[flow_id] = flow
            timer.start()
            return self._public_flow_dict(flow, include_auth_url=True)

    def get_flow(self, flow_id: str, owner_session_id: str) -> dict[str, Any]:
        """Get flow status for the owning session (omits `oauth_state` and `auth_url`)."""
        proc_to_kill = None
        with self._lock:
            flow = self._flows.get(str(flow_id or ""))
            if flow is None:
                raise FlowNotFoundError(f"Unknown login flow: {flow_id}")
            self._assert_owner(flow, owner_session_id)
            proc_to_kill = self._check_expiry_locked(flow)
            resp = self._public_flow_dict(flow, include_auth_url=False)
        if proc_to_kill is not None:
            terminate_process_group(proc_to_kill)
        return resp

    def submit_code(self, flow_id: str, code_or_url: str, owner_session_id: str) -> dict[str, Any]:
        """Validate and submit an OAuth code or official callback URL to the running login flow."""
        proc_to_kill = None
        with self._lock:
            flow = self._flows.get(str(flow_id or ""))
            if flow is None:
                raise FlowNotFoundError(f"Unknown login flow: {flow_id}")
            self._assert_owner(flow, owner_session_id)
            proc_to_kill = self._check_expiry_locked(flow)
            if proc_to_kill is None and flow.status != "awaiting_code":
                raise FlowConflictError(f"OAuth login flow is no longer active (status={flow.status})")
            if proc_to_kill is None:
                # Validate BEFORE mutating state or touching stdin!
                validated_input = validate_oauth_code_or_callback_url(code_or_url, flow.oauth_state)
                flow.status = "submitting"
                if flow.timer is not None:
                    flow.timer.cancel()
                    flow.timer = None
                proc = flow.proc
                aid = flow.account_id
                alias = flow.alias
            else:
                validated_input = ""
                proc = None
                aid = flow.account_id
                alias = flow.alias

        if proc_to_kill is not None:
            terminate_process_group(proc_to_kill)
            raise FlowConflictError("OAuth login flow has expired")

        try:
            if proc is None or proc.stdin is None:
                raise RuntimeError("OAuth subprocess stdin unavailable")
            proc.stdin.write(validated_input + "\n")
            proc.stdin.flush()
            try:
                proc.stdin.close()
            except Exception:
                pass

            try:
                rc = proc.wait(timeout=self._submit_wait_timeout_sec)
            except subprocess.TimeoutExpired as exc:
                terminate_process_group(proc)
                raise RuntimeError("OAuth login subprocess timed out after code submission") from exc
            finally:
                if proc is not None and proc.poll() is not None:
                    _close_proc_pipes(proc)

            if rc != 0:
                raise RuntimeError(f"OAuth login subprocess exited with code {rc}")

            tpath = self.account_manager.token_path_for(aid)
            if tpath.is_symlink():
                raise SymlinkSecurityError("OAuth login produced a symlinked token file")
            if not tpath.exists():
                raise RuntimeError("OAuth login completed without writing token file")
            raw_tok = _read_bytes_nofollow(tpath, boundary=self.account_manager.root_dir)
            os.chmod(tpath, 0o600)
            tok_doc = parse_oauth_token_bytes(raw_tok)
            pub_acct = self.account_manager.register_logged_in_account(aid, alias=alias, token_doc=tok_doc)

            if self._auto_probe_on_login:
                try:
                    pub_acct = self.account_manager.refresh_account(aid)
                except Exception:
                    pass

            with self._lock:
                flow.status = "completed"
                flow.account = pub_acct
                flow.proc = None
                flow.oauth_state = ""
                flow.auth_url = ""
                return self._public_flow_dict(flow, include_auth_url=False)
        except Exception as exc:
            terminate_process_group(proc)
            with self._lock:
                flow.status = "failed"
                flow.error = scrub_paths_for_public(str(exc))[:240]
                flow.proc = None
                flow.oauth_state = ""
                flow.auth_url = ""
            raise
        finally:
            if proc is not None:
                _close_proc_pipes(proc)

    def cancel_flow(self, flow_id: str, owner_session_id: str) -> dict[str, Any]:
        """Cancel an active flow owned by `owner_session_id` and terminate its process group."""
        proc_to_kill = None
        with self._lock:
            flow = self._flows.get(str(flow_id or ""))
            if flow is None:
                raise FlowNotFoundError(f"Unknown login flow: {flow_id}")
            self._assert_owner(flow, owner_session_id)
            if flow.timer is not None:
                flow.timer.cancel()
                flow.timer = None
            proc_to_kill = flow.proc
            flow.proc = None
            if flow.status in ("awaiting_code", "submitting"):
                flow.status = "cancelled"
            flow.oauth_state = ""
            flow.auth_url = ""
            resp = self._public_flow_dict(flow, include_auth_url=False)
        if proc_to_kill is not None:
            terminate_process_group(proc_to_kill)
        return resp

    def cancel_flows_for_session(self, owner_session_id: str) -> int:
        """Cancel and reap all active flows belonging to `owner_session_id`."""
        if not isinstance(owner_session_id, str):
            return 0
        procs: list[Any] = []
        cancelled = 0
        with self._lock:
            for flow in self._flows.values():
                if hmac.compare_digest(flow.owner_session_id, owner_session_id):
                    if flow.timer is not None:
                        flow.timer.cancel()
                        flow.timer = None
                    if flow.proc is not None:
                        procs.append(flow.proc)
                        flow.proc = None
                    if flow.status in ("awaiting_code", "submitting"):
                        flow.status = "cancelled"
                        cancelled += 1
                    flow.oauth_state = ""
                    flow.auth_url = ""
        for p in procs:
            terminate_process_group(p)
        return cancelled

    def cancel_flows_for_account(self, account_id: str) -> int:
        """Cancel and reap all active flows targeting `account_id`."""
        aid = validate_account_id(account_id)
        procs: list[Any] = []
        cancelled = 0
        with self._lock:
            for flow in self._flows.values():
                if flow.account_id == aid:
                    if flow.timer is not None:
                        flow.timer.cancel()
                        flow.timer = None
                    if flow.proc is not None:
                        procs.append(flow.proc)
                        flow.proc = None
                    if flow.status in ("awaiting_code", "submitting"):
                        flow.status = "cancelled"
                        cancelled += 1
                    flow.oauth_state = ""
                    flow.auth_url = ""
        for p in procs:
            terminate_process_group(p)
        return cancelled

    def cleanup_all_flows(self) -> int:
        """Terminate and reap all tracked OAuth subprocesses (called on shutdown/hot-reload)."""
        procs: list[Any] = []
        cancelled = 0
        with self._lock:
            for flow in self._flows.values():
                if flow.timer is not None:
                    flow.timer.cancel()
                    flow.timer = None
                if flow.proc is not None:
                    procs.append(flow.proc)
                    flow.proc = None
                if flow.status in ("awaiting_code", "submitting"):
                    flow.status = "cancelled"
                    cancelled += 1
                flow.oauth_state = ""
                flow.auth_url = ""
        for p in procs:
            terminate_process_group(p)
        return cancelled

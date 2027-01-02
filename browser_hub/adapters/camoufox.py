"""Pure-stdlib HTTP adapter for the hosted Camoufox Live Browser Hub (`/internal/*`).

Always bypasses ambient `HTTP_PROXY`/`HTTPS_PROXY` via `urllib.request.ProxyHandler({})`
and authenticates strictly via a 0600 non-symlink `local.token` file.
"""

from __future__ import annotations

import json
import math
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ..config import BrowserHubConfig, VALID_NOTIFY_CHANNELS, load_local_token
from ..sanitizer import (
    DEFAULT_META_MAX_BYTES,
    DEFAULT_TEXT_MAX_BYTES,
    redact_secrets_and_paths,
    resolve_screenshot_path,
    sanitize_untrusted_text,
    validate_navigation_url,
    validate_owner_id,
    validate_profile_name,
    validate_proxy_args,
)


from ..upload_policy import (
    UploadError,
    UploadPolicy,
    require_local_hub,
    scrub_upload_result,
    validate_upload_payload,
)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Internal credentials and upload source metadata never follow redirects."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str,
                         headers: Any, newurl: str) -> None:
        return None


_ERR_CODE_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,63}$")


def _validate_expected_screen_state(raw: Any) -> str:
    if not isinstance(raw, str):
        raise CamoufoxError(
            "expected_screen_state must be a non-empty string",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if not raw or not raw.strip() or raw != raw.strip():
        raise CamoufoxError(
            "expected_screen_state must be a non-empty trimmed string",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if len(raw.encode("utf-8", errors="replace")) >= 512:
        raise CamoufoxError(
            "expected_screen_state exceeds maximum length (512 bytes)",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise CamoufoxError(
            "expected_screen_state must not contain control characters",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    if "../" in raw or "..\\" in raw:
        raise CamoufoxError(
            "expected_screen_state must not contain path traversal sequences",
            code="INVALID_ARGUMENT",
            status_code=400,
        )
    return raw


def _extract_hub_error_code(parsed_err: dict[str, Any], fallback: str) -> str:
    raw_code = parsed_err.get("code")
    if isinstance(raw_code, str):
        cand = raw_code.strip()
        if _ERR_CODE_RE.fullmatch(cand):
            return cand
    return fallback


class CamoufoxError(RuntimeError):
    """Structured error returned by `CamoufoxAdapter`."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "CAMOUFOX_ERROR",
        status_code: int = 500,
        data: dict[str, Any] | None = None,
    ) -> None:
        clean = redact_secrets_and_paths(message)
        super().__init__(clean)
        self.code = code
        self.status_code = status_code
        self.data = scrub_upload_result(data or {})


def _strict_positive_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val <= 0:
        raise CamoufoxError(f"{name} must be a positive integer", code="INVALID_ARGUMENT", status_code=400)
    return val


def _strict_finite_number(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)) or not math.isfinite(float(val)):
        raise CamoufoxError(f"{name} must be a finite number", code="INVALID_ARGUMENT", status_code=400)
    return float(val)


DEFAULT_EPHEMERAL_PROFILE = "bh-ephemeral"

_SENSITIVE_PATH_KEYS: frozenset[str] = frozenset(
    {
        "profile_dir",
        "user_data_dir",
        "lock_path",
        "lock_file",
        "profiles_file",
        "profiles_data_dir",
        "screenshot_dir",
        "local_token_file",
        "token_file",
    }
)


def _scrub_outbound(val: Any, *, preserve_top_keys: frozenset[str] = frozenset()) -> Any:
    if isinstance(val, str):
        return redact_secrets_and_paths(val)
    if isinstance(val, list):
        return [_scrub_outbound(item) for item in val]
    if isinstance(val, dict):
        cleaned: dict[str, Any] = {}
        for raw_k, raw_v in val.items():
            key = str(raw_k)
            if key in preserve_top_keys:
                cleaned[key] = raw_v
                continue
            if key.strip().lower() in _SENSITIVE_PATH_KEYS:
                continue
            cleaned[key] = _scrub_outbound(raw_v)
        return cleaned
    return val


def _sanitize_meta_text(raw: Any, *, wrap: bool = True) -> str:
    if raw is None or raw == "":
        return ""
    return sanitize_untrusted_text(raw, max_bytes=DEFAULT_META_MAX_BYTES, wrap=wrap)


def _sanitize_status_payload(raw: dict[str, Any]) -> dict[str, Any]:
    out = dict(raw)
    for meta_key in ("url", "title", "takeover_reason", "ai_status", "handback_note"):
        if meta_key in out and out[meta_key]:
            out[meta_key] = _sanitize_meta_text(out[meta_key], wrap=True)
    if isinstance(out.get("last_handback"), dict):
        hb = dict(out["last_handback"])
        if hb.get("reason"):
            hb["reason"] = _sanitize_meta_text(hb["reason"], wrap=True)
        if hb.get("handback_note"):
            hb["handback_note"] = _sanitize_meta_text(hb["handback_note"], wrap=True)
        out["last_handback"] = hb
    if isinstance(out.get("takeover_events"), list):
        clean_events: list[Any] = []
        for ev in out["takeover_events"]:
            if isinstance(ev, dict):
                ev_copy = dict(ev)
                if ev_copy.get("reason"):
                    ev_copy["reason"] = _sanitize_meta_text(ev_copy["reason"], wrap=True)
                if ev_copy.get("handback_note"):
                    ev_copy["handback_note"] = _sanitize_meta_text(ev_copy["handback_note"], wrap=True)
                clean_events.append(ev_copy)
            else:
                clean_events.append(ev)
        out["takeover_events"] = clean_events
    if isinstance(out.get("tabs"), list):
        clean_tabs: list[dict[str, Any]] = []
        for idx, item in enumerate(out["tabs"]):
            if isinstance(item, dict):
                clean_tabs.append(
                    {
                        "index": item.get("index", idx),
                        "active": bool(item.get("active", False)),
                        "url": _sanitize_meta_text(item.get("url", ""), wrap=True),
                        "title": _sanitize_meta_text(item.get("title", ""), wrap=True),
                    }
                )
        out["tabs"] = clean_tabs
    return _scrub_outbound(out)


class CamoufoxAdapter:
    """Client for the Live Browser Hub `/internal/*` JSON API."""

    def __init__(
        self,
        config: BrowserHubConfig,
        *,
        opener: urllib.request.OpenerDirector | None = None,
    ) -> None:
        self.config = config
        self._opener = opener if opener is not None else urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def _get_token(self) -> str:
        return load_local_token(self.config)

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        *,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        token = self._get_token()
        url = f"{self.config.hub_url}{path}"
        headers = {
            "X-Live-Token": token,
            "Accept": "application/json",
        }
        data_bytes: bytes | None = None
        if payload is not None:
            data_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data_bytes, headers=headers, method=method.upper())
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                raw_bytes = resp.read()
                status_code = getattr(resp, "status", 200)
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
            parsed_err: dict[str, Any] = {}
            try:
                maybe = json.loads(err_body) if err_body else {}
                if isinstance(maybe, dict):
                    parsed_err = maybe
            except Exception:
                parsed_err = {}
            msg = str(parsed_err.get("error") or err_body or f"Hub HTTP {exc.code}")
            if exc.code == 408 and parsed_err.get("timeout"):
                return parsed_err
            err_code = _extract_hub_error_code(parsed_err, f"HUB_HTTP_{exc.code}")
            raise CamoufoxError(
                redact_secrets_and_paths(msg),
                code=err_code,
                status_code=int(exc.code),
                data=_scrub_outbound(parsed_err),
            ) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise CamoufoxError(
                f"Live Browser Hub unreachable: {redact_secrets_and_paths(str(exc))}",
                code="HUB_UNREACHABLE",
                status_code=503,
            ) from None

        try:
            parsed = json.loads(raw_bytes.decode("utf-8")) if raw_bytes else {}
        except json.JSONDecodeError as exc:
            raise CamoufoxError(
                f"Invalid JSON response from Hub (status {status_code}): {exc}",
                code="HUB_BAD_RESPONSE",
                status_code=502,
            ) from None
        if not isinstance(parsed, dict):
            raise CamoufoxError("Hub response must be a JSON object", code="HUB_BAD_RESPONSE", status_code=502)
        if parsed.get("ok") is False and not parsed.get("timeout"):
            err_code = _extract_hub_error_code(parsed, "HUB_REQUEST_FAILED")
            raise CamoufoxError(
                redact_secrets_and_paths(str(parsed.get("error") or "Hub returned ok=false")),
                code=err_code,
                status_code=status_code if status_code >= 400 else 400,
                data=_scrub_outbound(parsed),
            )
        return parsed

    def raw_status(self) -> dict[str, Any]:
        return self._request("GET", "/internal/status", timeout=15.0)

    def status(self) -> dict[str, Any]:
        raw = self.raw_status()
        return _sanitize_status_payload(raw)

    def profile_list(self) -> dict[str, Any]:
        raw = self._request("GET", "/internal/profiles", timeout=15.0)
        return _scrub_outbound(
            {
                "ok": True,
                "engine": "camoufox",
                "active_profile": raw.get("active_profile"),
                "profiles": raw.get("profiles") or [],
            }
        )

    def _find_profile_meta(self, name: str, *, raise_on_error: bool = False) -> dict[str, Any] | None:
        try:
            res = self.profile_list()
        except CamoufoxError:
            if raise_on_error:
                raise
            return None
        for item in res.get("profiles") or []:
            if isinstance(item, dict) and str(item.get("name") or "") == name:
                return item
        return None

    def start(
        self,
        *,
        profile: str | None = None,
        url: str | None = None,
        ephemeral: bool = False,
        restart: bool = False,
        os_name: str | None = None,
        locale: str | None = None,
        window: str | None = None,
        proxy: str | None = None,
        proxy_bao: str | None = None,
        confirm_override: bool = False,
        notify: bool | None = None,
        owner_id: str | None = None,
        notify_channel: str | None = None,
    ) -> dict[str, Any]:
        if isinstance(ephemeral, bool) is False:
            raise CamoufoxError("ephemeral must be a boolean", code="INVALID_ARGUMENT", status_code=400)
        if isinstance(restart, bool) is False:
            raise CamoufoxError("restart must be a boolean", code="INVALID_ARGUMENT", status_code=400)
        if isinstance(confirm_override, bool) is False:
            raise CamoufoxError("confirm_override must be a boolean", code="INVALID_ARGUMENT", status_code=400)

        explicit_profile = profile is not None and bool(str(profile).strip())
        if explicit_profile:
            target_profile = validate_profile_name(str(profile).strip())
        elif ephemeral:
            target_profile = DEFAULT_EPHEMERAL_PROFILE
        elif self.config.default_profile:
            target_profile = self.config.default_profile
        else:
            raise CamoufoxError(
                "Profile is required (pass profile=<name>, set ephemeral=True, or configure non-pinned default_profile); refusing silent fallback to pinned 'default' profile",
                code="PROFILE_REQUIRED",
                status_code=400,
            )

        clean_url = validate_navigation_url(url) if (url is not None and str(url).strip()) else None
        clean_proxy, clean_bao = validate_proxy_args(proxy, proxy_bao)
        eff_owner_id = validate_owner_id(owner_id or self.config.owner_id)
        eff_channel = (notify_channel or self.config.notify_channel).strip().lower()
        if eff_channel not in VALID_NOTIFY_CHANNELS:
            raise CamoufoxError(
                f"Invalid notify_channel: {eff_channel!r}",
                code="INVALID_ARGUMENT",
                status_code=400,
            )

        has_override_args = any(
            v is not None and v is not False
            for v in (os_name, locale, window, clean_proxy, clean_bao, confirm_override)
        )

        is_pinned = target_profile == "default"
        meta: dict[str, Any] | None = None
        if not is_pinned:
            meta = self._find_profile_meta(target_profile, raise_on_error=ephemeral)
            if meta and bool(meta.get("pinned")):
                is_pinned = True

        if is_pinned and (has_override_args or ephemeral):
            raise CamoufoxError(
                "Refusing proxy/fingerprint/override parameters on pinned primary profile",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )

        if ephemeral and explicit_profile:
            if meta is None:
                raise CamoufoxError(
                    f"Ephemeral profile {target_profile!r} not found; create it first with browser_profile_create(ephemeral=True) or omit profile to use default ephemeral session",
                    code="PROFILE_NOT_FOUND",
                    status_code=404,
                )
            if (
                meta.get("persistent") is not False
                or bool(meta.get("allow_google"))
                or bool(meta.get("account"))
            ):
                raise CamoufoxError(
                    f"Profile {target_profile!r} is persistent/protected and cannot be started with ephemeral=True",
                    code="INVALID_ARGUMENT",
                    status_code=400,
                )

        if ephemeral and not explicit_profile and meta is not None:
            if (
                meta.get("persistent") is not False
                or bool(meta.get("pinned"))
                or bool(meta.get("allow_google"))
                or bool(meta.get("account"))
            ):
                raise CamoufoxError(
                    f"Default ephemeral profile {target_profile!r} conflicts with an existing persistent or protected profile",
                    code="PROFILE_CONFLICT",
                    status_code=409,
                )

        if not restart:
            st = self.raw_status()
            if st.get("running"):
                active_mode = str(st.get("engine_mode") or "")
                active_prof = st.get("profile")
                in_takeover = bool(st.get("takeover"))
                if active_mode == "sync_external":
                    raise CamoufoxError(
                        "Live Browser Hub is currently attached to an external browser session; refusing to preempt",
                        code="SESSION_CONFLICT",
                        status_code=409,
                    )
                if active_prof == target_profile:
                    reused = _sanitize_status_payload(st)
                    reused["reused"] = True
                    if clean_url and not in_takeover:
                        nav = self.open(clean_url)
                        reused["url"] = nav.get("url", reused.get("url", ""))
                        reused["title"] = nav.get("title", reused.get("title", ""))
                    return reused
                raise CamoufoxError(
                    "Another browser session or human takeover is already active; refusing to preempt without explicit restart=True",
                    code="SESSION_CONFLICT",
                    status_code=409,
                )

        if ephemeral and not explicit_profile and meta is None:
            self._request(
                "POST",
                "/internal/profiles",
                {
                    "name": DEFAULT_EPHEMERAL_PROFILE,
                    "ephemeral": True,
                    "persistent": False,
                    "allow_google": False,
                },
                timeout=20.0,
            )

        body: dict[str, Any] = {
            "profile": target_profile,
            "owner_kind": "external_harness",
            "owner_id": eff_owner_id,
            "takeover_notify_channel": eff_channel,
            "restart": restart,
            "notify": (eff_channel == "telegram") if notify is None else bool(notify),
            "allow_override": confirm_override,
        }
        if clean_url:
            body["url"] = clean_url
        if os_name is not None:
            body["os"] = str(os_name).strip()
        if locale is not None:
            body["locale"] = str(locale).strip()
        if window is not None:
            body["window"] = str(window).strip()
        if clean_proxy is not None:
            body["proxy"] = clean_proxy
        if clean_bao is not None:
            body["proxy_bao_ref"] = clean_bao

        res = self._request("POST", "/internal/start", body, timeout=90.0)
        return _sanitize_status_payload(res)

    def stop(self, *, force: bool = False) -> dict[str, Any]:
        res = self._request("POST", "/internal/stop", {"force": bool(force)}, timeout=30.0)
        return _sanitize_status_payload(res)

    def open(self, url: str, *, wait_until: str = "domcontentloaded", timeout_ms: int = 45000) -> dict[str, Any]:
        clean_url = validate_navigation_url(url)
        if wait_until not in ("load", "domcontentloaded", "networkidle", "commit"):
            raise CamoufoxError(f"Invalid wait_until: {wait_until!r}", code="INVALID_ARGUMENT", status_code=400)
        t_ms = _strict_positive_int(timeout_ms, "timeout_ms")
        res = self._request(
            "POST",
            "/internal/action",
            {"action": "goto", "url": clean_url, "wait_until": wait_until, "timeout": t_ms},
            timeout=max(30.0, t_ms / 1000.0 + 15.0),
        )
        return {
            "ok": True,
            "engine": "camoufox",
            "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
            "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
            "screen_state_token": str(res.get("screen_state_token") or ""),
        }

    def snapshot(
        self,
        *,
        selector: str = "body",
        max_bytes: int = DEFAULT_TEXT_MAX_BYTES,
        timeout_ms: int = 10000,
    ) -> dict[str, Any]:
        sel = str(selector or "body").strip() or "body"
        if sel.startswith("-"):
            raise CamoufoxError("Selector must not start with '-'", code="INVALID_ARGUMENT", status_code=400)
        budget = _strict_positive_int(max_bytes, "max_bytes")
        budget = min(budget, DEFAULT_TEXT_MAX_BYTES)
        t_ms = _strict_positive_int(timeout_ms, "timeout_ms")
        res = self._request(
            "POST",
            "/internal/action",
            {"action": "text", "selector": sel, "timeout": t_ms},
            timeout=max(20.0, t_ms / 1000.0 + 10.0),
        )
        return {
            "ok": True,
            "engine": "camoufox",
            "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
            "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
            "content": sanitize_untrusted_text(res.get("text", ""), max_bytes=budget, wrap=True),
            "screen_state_token": str(res.get("screen_state_token") or ""),
        }

    def screenshot(self, *, filename: str | None = None, full_page: bool = False) -> dict[str, Any]:
        target = resolve_screenshot_path(self.config.screenshot_dir, filename)
        res = self._request(
            "POST",
            "/internal/action",
            {"action": "screenshot", "path": str(target), "full_page": bool(full_page)},
            timeout=45.0,
        )
        size_bytes = target.stat().st_size if target.is_file() and not target.is_symlink() else 0
        if target.is_file() and not target.is_symlink():
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
        return _scrub_outbound(
            {
                "ok": True,
                "engine": "camoufox",
                "filename": target.name,
                "path": str(target),
                "size_bytes": size_bytes,
                "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
                "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
                "screen_state_token": str(res.get("screen_state_token") or ""),
            },
            preserve_top_keys=frozenset({"path"}),
        )

    def set_input_files(self, files: list[str], **options: Any) -> dict[str, Any]:
        """Use only the authenticated local execution boundary; never send file bytes."""
        payload = validate_upload_payload({"files": files, **options})
        require_local_hub(self.config.hub_url)
        UploadPolicy.from_env(config=self.config).preflight(payload["files"])
        payload.setdefault("owner_id", self.config.owner_id)
        payload.setdefault("engine", "camoufox")
        try:
            result = self._request("POST", "/internal/upload", payload, timeout=45.0)
        except CamoufoxError as exc:
            code = exc.data.get("code") if isinstance(exc.data, dict) else None
            if code:
                raise UploadError(code) from None
            raise CamoufoxError("Upload request failed", code=exc.code, status_code=exc.status_code) from None
        return scrub_upload_result(result)

    def click(
        self,
        target: str,
        *,
        timeout_ms: int = 15000,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        clean_target = str(target or "").strip()
        if not clean_target:
            raise CamoufoxError("click target must not be empty", code="INVALID_ARGUMENT", status_code=400)
        t_ms = _strict_positive_int(timeout_ms, "timeout_ms")
        payload: dict[str, Any] = {"action": "click", "target": clean_target, "timeout": t_ms}
        if expected_screen_state is not None:
            payload["expected_screen_state"] = _validate_expected_screen_state(expected_screen_state)
        res = self._request(
            "POST",
            "/internal/action",
            payload,
            timeout=max(25.0, t_ms / 1000.0 + 10.0),
        )
        return {
            "ok": True,
            "engine": "camoufox",
            "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
            "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
            "screen_state_token": str(res.get("screen_state_token") or ""),
        }

    def type_text(
        self,
        text: str,
        *,
        selector: str | None = None,
        submit: bool = False,
        delay_ms: int = 20,
        timeout_ms: int = 15000,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(text, str):
            raise CamoufoxError("text must be a string", code="INVALID_ARGUMENT", status_code=400)
        t_ms = _strict_positive_int(timeout_ms, "timeout_ms")
        clean_ess = (
            _validate_expected_screen_state(expected_screen_state)
            if expected_screen_state is not None
            else None
        )
        if selector is not None and str(selector).strip():
            payload: dict[str, Any] = {
                "action": "fill",
                "selector": str(selector).strip(),
                "text": text,
                "submit": bool(submit),
                "timeout": t_ms,
            }
        else:
            d_ms = _strict_positive_int(delay_ms, "delay_ms") if delay_ms != 0 else 0
            payload = {
                "action": "type",
                "text": text,
                "delay": d_ms,
                "submit": bool(submit),
            }
        if clean_ess is not None:
            payload["expected_screen_state"] = clean_ess
        res = self._request("POST", "/internal/action", payload, timeout=max(25.0, t_ms / 1000.0 + 10.0))
        return {
            "ok": True,
            "engine": "camoufox",
            "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
            "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
            "screen_state_token": str(res.get("screen_state_token") or ""),
        }

    def press(
        self,
        key: str,
        *,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        clean_key = str(key or "").strip()
        if not clean_key or clean_key.startswith("-"):
            raise CamoufoxError("Invalid key", code="INVALID_ARGUMENT", status_code=400)
        payload: dict[str, Any] = {"action": "press", "key": clean_key}
        if expected_screen_state is not None:
            payload["expected_screen_state"] = _validate_expected_screen_state(expected_screen_state)
        res = self._request("POST", "/internal/action", payload, timeout=20.0)
        return {
            "ok": True,
            "engine": "camoufox",
            "key": clean_key,
            "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
            "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
            "screen_state_token": str(res.get("screen_state_token") or ""),
        }

    def scroll(
        self,
        *,
        dx: float = 0,
        dy: float = 400,
        x: float | None = None,
        y: float | None = None,
        expected_screen_state: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "action": "scroll",
            "dx": _strict_finite_number(dx, "dx"),
            "dy": _strict_finite_number(dy, "dy"),
        }
        if x is not None:
            payload["x"] = _strict_finite_number(x, "x")
        if y is not None:
            payload["y"] = _strict_finite_number(y, "y")
        if expected_screen_state is not None:
            payload["expected_screen_state"] = _validate_expected_screen_state(expected_screen_state)
        res = self._request("POST", "/internal/action", payload, timeout=20.0)
        return {
            "ok": True,
            "engine": "camoufox",
            "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
            "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
            "screen_state_token": str(res.get("screen_state_token") or ""),
        }

    def tabs(self, *, action: str = "list", tab_index: int | None = None, url: str | None = None) -> dict[str, Any]:
        act = str(action or "list").strip().lower()
        if act != "list":
            raise CamoufoxError(
                f"Camoufox internal API only supports tabs action='list' (got {act!r})",
                code="UNSUPPORTED_OPERATION",
                status_code=400,
            )
        st = self.status()
        return {
            "ok": True,
            "engine": "camoufox",
            "tabs": st.get("tabs") or [],
            "url": st.get("url", ""),
            "title": st.get("title", ""),
            "screen_state_token": str(st.get("screen_state_token") or ""),
        }

    def wait_human(
        self,
        *,
        reason: str = "",
        timeout_sec: float = 120.0,
        owner_id: str | None = None,
        notify_channel: str | None = None,
    ) -> dict[str, Any]:
        t_sec = _strict_finite_number(timeout_sec, "timeout_sec")
        if not (1.0 <= t_sec <= 600.0):
            raise CamoufoxError("timeout_sec must be between 1 and 600", code="INVALID_ARGUMENT", status_code=400)
        eff_owner_id = validate_owner_id(owner_id or self.config.owner_id)
        eff_channel = (notify_channel or self.config.notify_channel).strip().lower()
        if eff_channel not in VALID_NOTIFY_CHANNELS:
            raise CamoufoxError(f"Invalid notify_channel: {eff_channel!r}", code="INVALID_ARGUMENT", status_code=400)

        payload: dict[str, Any] = {
            "reason": str(reason or "Human action required"),
            "timeout": t_sec,
            "keep_takeover_on_timeout": True,
            "owner_kind": "external_harness",
            "owner_id": eff_owner_id,
            "takeover_notify_channel": eff_channel,
            "notify": eff_channel == "telegram",
        }
        res = self._request("POST", "/internal/wait-human", payload, timeout=t_sec + 15.0)
        status_val = str(res.get("status") or "").strip().lower()

        if status_val == "handed_back" or res.get("resumed") is True:
            raw_note = res.get("handback_note") or ""
            return _scrub_outbound(
                {
                    "ok": True,
                    "status": "handed_back",
                    "resumed": True,
                    "session_gen": res.get("session_gen"),
                    "takeover_gen": res.get("takeover_gen"),
                    "takeover_event_seq": res.get("takeover_event_seq"),
                    "released_source": str(res.get("released_source") or ""),
                    "handback_note": _sanitize_meta_text(raw_note, wrap=True),
                    "elapsed_sec": res.get("elapsed_sec"),
                    "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
                    "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
                }
            )

        if status_val == "waiting_human" or res.get("timeout") is True:
            return _scrub_outbound(
                {
                    "ok": True,
                    "status": "waiting_human",
                    "resumed": False,
                    "timeout": True,
                    "takeover": True,
                    "session_gen": res.get("session_gen"),
                    "takeover_gen": res.get("takeover_gen"),
                    "takeover_event_seq": res.get("takeover_event_seq"),
                    "elapsed_sec": res.get("elapsed_sec"),
                    "hint": "Human takeover remains active; poll browser_takeover_status or call browser_wait_human again to continue waiting.",
                    "url": _sanitize_meta_text(res.get("url", ""), wrap=True),
                    "title": _sanitize_meta_text(res.get("title", ""), wrap=True),
                }
            )

        raise CamoufoxError(
            redact_secrets_and_paths(str(res.get("error") or f"Unexpected wait_human status: {status_val}")),
            code="WAIT_HUMAN_FAILED",
            status_code=500,
            data=res,
        )

    def takeover_status(self) -> dict[str, Any]:
        st = self.status()
        return _scrub_outbound(
            {
                "ok": True,
                "running": bool(st.get("running", False)),
                "engine": st.get("engine") or "",
                "engine_mode": st.get("engine_mode") or "idle",
                "profile": st.get("profile"),
                "session_gen": st.get("session_gen"),
                "takeover": bool(st.get("takeover", False)),
                "takeover_gen": st.get("takeover_gen"),
                "takeover_reason": st.get("takeover_reason", ""),
                "takeover_event_seq": st.get("takeover_event_seq"),
                "owner_kind": st.get("owner_kind"),
                "owner_id": st.get("owner_id"),
                "takeover_notify_channel": st.get("takeover_notify_channel"),
                "last_handback": st.get("last_handback"),
                "url": st.get("url", ""),
                "title": st.get("title", ""),
            }
        )

    def release_takeover(
        self,
        *,
        expected_takeover_gen: int,
        reason: str = "",
        instruction: str | None = None,
    ) -> dict[str, Any]:
        exp_tgen = _strict_positive_int(expected_takeover_gen, "expected_takeover_gen")
        st = self.raw_status()
        cur_tgen = st.get("takeover_gen")
        cur_sgen = st.get("session_gen")
        if not st.get("takeover") or cur_tgen != exp_tgen:
            raise CamoufoxError(
                f"Takeover generation mismatch (expected={exp_tgen}, current={cur_tgen}, active={bool(st.get('takeover'))})",
                code="TAKEOVER_GEN_MISMATCH",
                status_code=409,
            )

        body: dict[str, Any] = {
            "active": False,
            "expected_takeover_gen": exp_tgen,
            "reason": str(reason or "Released via browser_hub"),
        }
        if isinstance(cur_sgen, int) and not isinstance(cur_sgen, bool):
            body["expected_session_gen"] = cur_sgen
        if instruction is not None:
            clean_instr = str(instruction)
            body["instruction"] = clean_instr
            body["handback_note"] = clean_instr

        res = self._request("POST", "/internal/takeover", body, timeout=20.0)
        return _sanitize_status_payload(res)

    def profile_create(
        self,
        name: str,
        *,
        allow_google: bool = False,
        account: str | None = None,
        os_name: str | None = None,
        locale: str | None = None,
        window: str | None = None,
        proxy: str | None = None,
        proxy_bao: str | None = None,
        ephemeral: bool = False,
        overwrite: bool = False,
        confirm_google_profile_change: bool | None = None,
    ) -> dict[str, Any]:
        clean_name = validate_profile_name(name)
        if clean_name == "default":
            raise CamoufoxError(
                "Refusing to create or overwrite pinned primary profile 'default'",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )
        if not isinstance(allow_google, bool) or not isinstance(ephemeral, bool) or not isinstance(overwrite, bool):
            raise CamoufoxError("Boolean flags must be strict booleans", code="INVALID_ARGUMENT", status_code=400)
        if confirm_google_profile_change is not None and not isinstance(confirm_google_profile_change, bool):
            raise CamoufoxError(
                "confirm_google_profile_change must be a strict boolean",
                code="INVALID_ARGUMENT",
                status_code=400,
            )
        if ephemeral and allow_google:
            raise CamoufoxError(
                "allow_google=True cannot be combined with ephemeral=True",
                code="INVALID_ARGUMENT",
                status_code=400,
            )

        clean_proxy, clean_bao = validate_proxy_args(proxy, proxy_bao)
        clean_account = str(account).strip() if isinstance(account, str) and account.strip() else None

        existing = self._find_profile_meta(clean_name) if overwrite else None
        is_protected_existing = bool(
            existing and (existing.get("allow_google") or bool(existing.get("account")))
        )
        is_protected_target = bool(allow_google or clean_account)
        if overwrite and (is_protected_existing or is_protected_target):
            if confirm_google_profile_change is not True:
                raise CamoufoxError(
                    "Overwriting a Google-enabled or account-bound persistent profile requires strict confirm_google_profile_change=True",
                    code="CONFIRM_REQUIRED",
                    status_code=400,
                )

        body: dict[str, Any] = {
            "name": clean_name,
            "allow_google": allow_google,
            "ephemeral": ephemeral,
            "persistent": not ephemeral,
            "overwrite": overwrite,
        }
        if confirm_google_profile_change is not None:
            body["confirm_google_profile_change"] = confirm_google_profile_change
        if clean_account is not None:
            body["account"] = clean_account
        if os_name is not None:
            body["os"] = str(os_name).strip()
        if locale is not None:
            body["locale"] = str(locale).strip()
        if window is not None:
            body["window"] = str(window).strip()
        if clean_proxy is not None:
            body["proxy"] = clean_proxy
        if clean_bao is not None:
            body["proxy_bao_ref"] = clean_bao

        res = self._request("POST", "/internal/profiles", body, timeout=20.0)
        return _scrub_outbound(res)

    def profile_delete(self, name: str) -> dict[str, Any]:
        clean_name = validate_profile_name(name)
        if clean_name == "default":
            raise CamoufoxError(
                "Refusing to delete pinned primary profile 'default'",
                code="PINNED_PROFILE_IMMUTABLE",
                status_code=400,
            )
        quoted = urllib.parse.quote(clean_name, safe="")
        res = self._request("DELETE", f"/internal/profiles/{quoted}", timeout=20.0)
        return _scrub_outbound(res)

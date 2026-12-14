#!/usr/bin/env python3
"""Restricted `muse-cli` wrapper CLI & isolated profile / CloudMail-OTP relogin controller.

Flat standalone module (no top-level `import bridge`; no top-level `playwright` or
`camoufox` imports) built atop `bridge/muse_cli_common.py` primitives (MC1–MC6):
- Mandatory `--profile <name>` validated fail-closed before touching the filesystem.
- Strictly whitelisted subcommands (`profile init|show`, `status`, `threads`,
  `session-start`, `send`, `files`, `download`, `history`, `wake`, `relogin`) and
  whitelisted executable path (`shell=False`, fixed-order argv, `--` before data).
- Minimal secret-free subprocess environment with isolated `HOME`/`XDG_CONFIG_HOME`.
- Single-layer exclusive `fcntl.flock` (`profile.lock`) and process-group teardown.
- Download containment (`task_root` boundary, zero symlinks/leftovers, quota, cleanup
  on failure/violation).
- Controlled `relogin` requiring `relogin_method == "cloudmail_otp"` + valid `email`
  + isolated non-protected `browser_profile` (rejecting `default`, `pinned`, env
  pinned profiles, registry `pinned`/`allow_google`/`is_primary`, and symlink/realpath
  collisions BEFORE launching any browser), instant abort on CAPTCHA/Turnstile with
  `needs_human_verification` and untouched `cookies.txt`, atomic `0600` cookie write,
  and full secret scrubbing.
- Fail-closed readonly guard (`--readonly`, `AGY_MEMORY_READONLY=1`,
  `AGY_RBAC_ROLE=readonly`) blocking all mutating/artifact-writing commands with zero
  subprocess spawns and zero filesystem writes.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

if __package__:
    if __package__ == "bridge" and "muse_cli_common" in sys.modules and "bridge.muse_cli_common" not in sys.modules:
        sys.modules["bridge.muse_cli_common"] = sys.modules["muse_cli_common"]
    from . import muse_cli_common as _common
else:
    _common = sys.modules.get("bridge.muse_cli_common")  # type: ignore[assignment]
    if _common is None:
        _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
        if _THIS_DIR not in sys.path:
            sys.path.append(_THIS_DIR)
        import muse_cli_common as _common  # type: ignore[no-redef] # noqa: E402


DownloadSecurityError = _common.DownloadSecurityError
MuseCommandResult = _common.MuseCommandResult
MuseExecutionError = _common.MuseExecutionError
MuseProfileLock = _common.MuseProfileLock
MuseProfilePaths = _common.MuseProfilePaths
MuseReadonlyError = _common.MuseReadonlyError
MuseSecurityError = _common.MuseSecurityError

WRAPPER_ONLY_SUBCOMMANDS = frozenset({"profile init", "profile update", "profile show", "profile list", "check-egress"})
ALL_CTL_SUBCOMMANDS = _common.MUSE_CTL_ALLOWED_SUBCOMMANDS | WRAPPER_ONLY_SUBCOMMANDS

_COOKIE_KV_SPLIT_RE = re.compile(r"\s*;\s*")


def _default_browser_profiles_file() -> str:
    return _common._default_browser_profiles_file()


def _default_browser_profiles_dir() -> str:
    return _common._default_browser_profiles_dir()


def _extract_secret_values(payload: Any) -> List[str]:
    """Collect known sensitive token/cookie/OTP values from structured payloads for scrubbing."""
    secrets: List[str] = []
    if isinstance(payload, str):
        for part in _COOKIE_KV_SPLIT_RE.split(payload.strip()):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip().lower() in {"hatch_sess", "hatch_token", "access_token", "refresh_token"} and v.strip():
                    secrets.append(v.strip())
        return secrets
    if isinstance(payload, Mapping):
        for k, v in payload.items():
            kl = str(k).strip().lower()
            if kl in {
                "hatch_sess",
                "hatch_token",
                "access_token",
                "refresh_token",
                "otp",
                "passcode",
                "verification_code",
                "cookies",
                "cookies_txt",
                "cookie",
            }:
                if isinstance(v, str) and v.strip():
                    secrets.append(v.strip())
                    secrets.extend(_extract_secret_values(v))
                elif isinstance(v, (Mapping, list, tuple)):
                    secrets.extend(_extract_secret_values(v))
    elif isinstance(payload, (list, tuple)):
        for item in payload:
            secrets.extend(_extract_secret_values(item))
    return secrets


def _scrub_obj(obj: Any, extra_secrets: Sequence[str] = ()) -> Any:
    if isinstance(obj, str):
        return _common.scrub_muse_secrets(obj, extra_secrets=extra_secrets)
    if isinstance(obj, list):
        return [_scrub_obj(x, extra_secrets) for x in obj]
    if isinstance(obj, tuple):
        return [_scrub_obj(x, extra_secrets) for x in obj]
    if isinstance(obj, dict):
        return {str(k): _scrub_obj(v, extra_secrets) for k, v in obj.items()}
    return obj


def _resolve_task_root(
    task_root: Optional[Union[str, os.PathLike[str]]],
    env: Optional[Mapping[str, str]],
) -> str:
    if task_root is not None:
        raw = str(task_root).strip()
        if not raw:
            raise DownloadSecurityError("INVALID_TASK_ROOT: task_root cannot be empty")
        return os.path.abspath(os.path.expanduser(raw))
    e = os.environ if env is None else env
    env_root = str(e.get("AGY_MUSE_TASK_ROOT") or "").strip()
    if env_root:
        return os.path.abspath(os.path.expanduser(env_root))
    return os.getcwd()


def _enforce_wrapper_readonly(
    subcommand: str,
    *,
    readonly: bool = False,
    env: Optional[Mapping[str, str]] = None,
    download_dir: Optional[str] = None,
) -> None:
    """Enforce MC6 readonly guard across both `muse-cli` and wrapper-level `profile` commands."""
    if not _common.is_readonly_mode(readonly, env=env):
        return
    cmd = str(subcommand or "").strip()
    if cmd in ("profile show", "profile list", "check-egress"):
        return
    if cmd in ("profile init", "profile update"):
        raise MuseReadonlyError(f"READONLY_DENIED: mutating command {cmd!r} is blocked in readonly mode")
    _common.enforce_muse_readonly(
        cmd,
        readonly=readonly,
        env=env,
        download_dir=download_dir,
    )


def _profile_extra_env(meta: Mapping[str, Any]) -> Dict[str, str]:
    return _common._profile_extra_env(meta)


# ---------------------------------------------------------------- MC5 Browser Profile Isolation Guard
validate_browser_profile_isolation = _common.validate_browser_profile_isolation
_collect_protected_browser_names = _common.collect_protected_browser_names
_load_browser_registry = _common.load_browser_registry_readonly
_is_registry_entry_protected = _common.is_registry_entry_protected
_dirs_collide = _common._dirs_collide


def _normalize_cookies_payload(raw_cookies: Any) -> Tuple[str, List[str]]:
    """Validate exported cookies payload, require non-empty `hatch_sess`, return formatted `cookies.txt`."""
    secrets: List[str] = _extract_secret_values(raw_cookies)
    if raw_cookies is None:
        raise MuseExecutionError("RELOGIN_NO_COOKIES: browser/cookie exporter returned no cookies")

    text = ""
    if isinstance(raw_cookies, str):
        text = raw_cookies.strip()
    elif isinstance(raw_cookies, Mapping):
        if isinstance(raw_cookies.get("cookies_txt"), str) and raw_cookies["cookies_txt"].strip():
            text = raw_cookies["cookies_txt"].strip()
        elif isinstance(raw_cookies.get("cookies"), (str, Mapping, list, tuple)):
            return _normalize_cookies_payload(raw_cookies["cookies"])
        else:
            pairs: List[str] = []
            for k, v in raw_cookies.items():
                ks = str(k).strip()
                vs = str(v or "").strip()
                if ks and vs:
                    pairs.append(f"{ks}={vs}")
            text = "; ".join(pairs)
    elif isinstance(raw_cookies, (list, tuple)):
        pairs = []
        for item in raw_cookies:
            if isinstance(item, Mapping):
                name = str(item.get("name") or "").strip()
                val = str(item.get("value") or "").strip()
                if name and val:
                    pairs.append(f"{name}={val}")
                    if name.lower() in {"hatch_sess", "hatch_token", "access_token", "refresh_token"}:
                        secrets.append(val)
        text = "; ".join(pairs)
    else:
        raise MuseExecutionError(f"RELOGIN_INVALID_COOKIES: unsupported cookie payload type {type(raw_cookies).__name__}")

    if not text or "\x00" in text or "\r" in text or "\n" in text:
        if "\n" in text and "hatch_sess" in text:
            # Allow valid multi-line Netscape cookie jar format if non-empty and free of NUL.
            if "\x00" in text:
                raise MuseExecutionError("RELOGIN_INVALID_COOKIES: NUL byte forbidden in cookies.txt")
        else:
            raise MuseExecutionError("RELOGIN_INVALID_COOKIES: empty or malformed cookies payload")

    has_hatch_sess = False
    if text.lstrip().startswith("{"):
        try:
            parsed = json.loads(text)
            if isinstance(parsed, dict) and str(parsed.get("hatch_sess") or "").strip():
                has_hatch_sess = True
                secrets.append(str(parsed["hatch_sess"]).strip())
        except Exception:
            has_hatch_sess = False
    elif "\thatch_sess\t" in text:
        for line in text.splitlines():
            cols = line.split("\t")
            if len(cols) >= 7 and cols[5].strip() == "hatch_sess" and cols[6].strip():
                has_hatch_sess = True
                secrets.append(cols[6].strip())
                break
    else:
        for part in _COOKIE_KV_SPLIT_RE.split(text):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == "hatch_sess" and v.strip():
                    has_hatch_sess = True
                    secrets.append(v.strip())
                    break

    if not has_hatch_sess:
        raise MuseExecutionError("RELOGIN_NO_HATCH_SESS: exported cookies do not contain a valid hatch_sess")

    return text + "\n", secrets


def _detect_challenge_in_result(res: Any) -> Optional[str]:
    if isinstance(res, Mapping):
        if bool(res.get("challenge_detected")):
            return str(res.get("challenge") or "human_verification")
        status = str(res.get("status") or "").strip().lower()
        if status in {"needs_human_verification", "captcha", "challenge"}:
            return str(res.get("challenge") or status)
        for field in ("challenge", "detail", "message", "error", "html", "text", "url", "title"):
            val = res.get(field)
            if val:
                matched = _common.detect_captcha_challenge(val)
                if matched:
                    return matched
    elif res is not None:
        matched = _common.detect_captcha_challenge(str(res))
        if matched:
            return matched
    return None


def _default_otp_fetcher(
    *,
    email: str,
    mail_account: Optional[str] = None,
    profile: str = "",
    profile_meta: Optional[Mapping[str, Any]] = None,
    timeout_sec: float = 120.0,
) -> Optional[str]:
    raise MuseExecutionError(
        "OTP_FETCHER_UNCONFIGURED: provide otp_fetcher_fn or configure external CloudMail OTP helper"
    )


def _default_browser_login(
    *,
    email: str,
    browser_profile: str,
    browser_profile_dir: str,
    profile: str,
    profile_meta: Mapping[str, Any],
    otp_fetcher_fn: Optional[Callable[..., Optional[str]]] = None,
    cookie_exporter_fn: Optional[Callable[..., Any]] = None,
    timeout_sec: float = 120.0,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Lazy runtime browser login path (never imports browser libs at module import time)."""
    e = os.environ if env is None else env
    login_url = str(
        profile_meta.get("login_url")
        or profile_meta.get("muse_url")
        or e.get("AGY_MUSE_LOGIN_URL")
        or e.get("MUSE_WEB_URL")
        or ""
    ).strip()
    if not login_url:
        raise MuseExecutionError(
            "MISSING_LOGIN_URL: set login_url in profile.json or AGY_MUSE_LOGIN_URL for browser relogin"
        )
    # Lazy import only when real browser relogin is actually invoked after all MC5 guards pass.
    from camoufox.sync_api import Camoufox  # type: ignore[import-not-found]

    _common.ensure_dir_0700(browser_profile_dir, label="browser_profile_dir")
    timeout_ms = max(5000, int(float(timeout_sec) * 1000))
    with Camoufox(
        user_data_dir=browser_profile_dir,
        persistent_context=True,
        headless="virtual",
        os="windows",
        humanize=True,
    ) as ctx:
        page = ctx.pages[0] if ctx.pages else ctx.new_page()
        page.set_default_timeout(timeout_ms)
        page.goto(login_url, wait_until="domcontentloaded")
        body_text = ""
        with _common.contextlib.suppress(Exception):
            body_text = page.inner_text("body")
        title_text = ""
        with _common.contextlib.suppress(Exception):
            title_text = page.title()
        matched = _common.detect_captcha_challenge(f"{title_text}\n{body_text}")
        if matched:
            return {
                "status": "needs_human_verification",
                "challenge": matched,
                "detail": f"Human verification gate detected ({matched}); manual takeover required",
            }
        cookies = ctx.cookies()
        if any(str(c.get("name") or "") == "hatch_sess" and str(c.get("value") or "") for c in cookies):
            return {"status": "ok", "cookies": cookies}
        if otp_fetcher_fn is None:
            raise MuseExecutionError("OTP_FETCHER_REQUIRED: email OTP login requires otp_fetcher_fn")
        raise MuseExecutionError(
            "BROWSER_LOGIN_INCOMPLETE: interactive login flow requires browser_login_fn or existing session"
        )


def relogin_profile(
    profile: str,
    *,
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profile: Optional[str] = None,
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profile_dir: Optional[Union[str, os.PathLike[str]]] = None,
    readonly: bool = False,
    timeout_sec: float = 120.0,
    lock_timeout: float = 30.0,
    env: Optional[Mapping[str, str]] = None,
    browser_login_fn: Optional[Callable[..., Mapping[str, Any]]] = None,
    otp_fetcher_fn: Optional[Callable[..., Optional[str]]] = None,
    cookie_exporter_fn: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Execute controlled CloudMail-OTP `relogin` for `profile` with MC2/MC3/MC5/MC6 enforcement."""
    clean_profile = _common.validate_profile_name(profile)
    _enforce_wrapper_readonly("relogin", readonly=readonly, env=env)

    e = os.environ if env is None else env
    paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=False)
    meta = _common.load_profile_meta(paths)
    if not meta:
        raise MuseSecurityError(
            f"MISSING_PROFILE_META: profile.json not found for {clean_profile!r}; run 'profile init' first"
        )

    relogin_method = str(meta.get("relogin_method") or "").strip()
    if relogin_method != "cloudmail_otp":
        raise MuseSecurityError(
            f"FORBIDDEN_RELOGIN_METHOD: profile {clean_profile!r} must declare relogin_method='cloudmail_otp'"
        )

    email = str(meta.get("email") or "").strip()
    if not email or not _common._EMAIL_BASIC_RE.fullmatch(email):
        raise MuseSecurityError(
            f"INVALID_RELOGIN_EMAIL: profile {clean_profile!r} requires a valid email in profile.json"
        )

    effective_bp = browser_profile if browser_profile is not None else meta.get("browser_profile")
    if browser_profile is not None and meta.get("browser_profile"):
        if str(browser_profile).strip() != str(meta["browser_profile"]).strip():
            raise MuseSecurityError(
                "BROWSER_PROFILE_MISMATCH: CLI browser_profile does not match profile.json browser_profile"
            )
    bp_info = validate_browser_profile_isolation(
        effective_bp,
        browser_profiles_path=browser_profiles_path,
        browser_profiles_dir=browser_profiles_dir,
        browser_profile_dir=browser_profile_dir,
        env=e,
    )

    _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=True)
    extra_secrets: List[str] = []

    with MuseProfileLock(paths.lock_file, timeout_sec=lock_timeout):
        login_fn = browser_login_fn or _default_browser_login
        raw_otp_fn = otp_fetcher_fn or _default_otp_fetcher

        def _tracked_otp_fetcher(*args: Any, **kwargs: Any) -> Optional[str]:
            code = raw_otp_fn(*args, **kwargs)
            if isinstance(code, str) and code.strip():
                extra_secrets.append(code.strip())
            return code

        otp_fn = _tracked_otp_fetcher
        login_res: Any = None
        try:
            if browser_login_fn is not None:
                login_res = login_fn(
                    email=email,
                    browser_profile=bp_info["browser_profile"],
                    browser_profile_dir=bp_info["browser_profile_dir"],
                    profile=clean_profile,
                    profile_meta=dict(meta),
                    otp_fetcher_fn=otp_fn,
                    cookie_exporter_fn=cookie_exporter_fn,
                    timeout_sec=timeout_sec,
                )
            else:
                login_res = login_fn(
                    email=email,
                    browser_profile=bp_info["browser_profile"],
                    browser_profile_dir=bp_info["browser_profile_dir"],
                    profile=clean_profile,
                    profile_meta=dict(meta),
                    otp_fetcher_fn=otp_fn,
                    cookie_exporter_fn=cookie_exporter_fn,
                    timeout_sec=timeout_sec,
                    env=e,
                )
        except Exception as exc:
            extra_secrets.extend(_extract_secret_values(str(exc)))
            challenge_kw = _common.detect_captcha_challenge(str(exc))
            if challenge_kw:
                return {
                    "ok": False,
                    "subcommand": "relogin",
                    "status": "needs_human_verification",
                    "challenge": challenge_kw,
                    "profile": clean_profile,
                    "browser_profile": bp_info["browser_profile"],
                    "cookies_written": False,
                    "cookies_preserved": os.path.exists(paths.cookies_file),
                    "retries": 0,
                    "message": _common.scrub_muse_secrets(str(exc), extra_secrets=extra_secrets),
                }
            raise MuseExecutionError(
                _common.scrub_muse_secrets(f"RELOGIN_FAILED: {exc}", extra_secrets=extra_secrets)
            ) from None

        if isinstance(login_res, Mapping):
            extra_secrets.extend(_extract_secret_values(login_res))

        challenge_kw = _detect_challenge_in_result(login_res)
        if challenge_kw:
            detail_msg = ""
            if isinstance(login_res, Mapping):
                detail_msg = str(login_res.get("message") or login_res.get("detail") or "")
            return {
                "ok": False,
                "subcommand": "relogin",
                "status": "needs_human_verification",
                "challenge": challenge_kw,
                "profile": clean_profile,
                "browser_profile": bp_info["browser_profile"],
                "cookies_written": False,
                "cookies_preserved": os.path.exists(paths.cookies_file),
                "retries": 0,
                "message": _common.scrub_muse_secrets(
                    detail_msg or f"Human verification challenge detected ({challenge_kw}); aborted without retry",
                    extra_secrets=extra_secrets,
                ),
            }

        raw_cookies: Any = None
        if isinstance(login_res, Mapping):
            if login_res.get("cookies_txt") is not None:
                raw_cookies = login_res.get("cookies_txt")
            elif login_res.get("cookies") is not None:
                raw_cookies = login_res.get("cookies")

        if raw_cookies is None and cookie_exporter_fn is not None:
            try:
                exported = cookie_exporter_fn(
                    browser_profile=bp_info["browser_profile"],
                    browser_profile_dir=bp_info["browser_profile_dir"],
                    profile=clean_profile,
                    login_result=login_res,
                )
            except Exception as exc:
                extra_secrets.extend(_extract_secret_values(str(exc)))
                challenge_kw = _common.detect_captcha_challenge(str(exc))
                if challenge_kw:
                    return {
                        "ok": False,
                        "subcommand": "relogin",
                        "status": "needs_human_verification",
                        "challenge": challenge_kw,
                        "profile": clean_profile,
                        "browser_profile": bp_info["browser_profile"],
                        "cookies_written": False,
                        "cookies_preserved": os.path.exists(paths.cookies_file),
                        "retries": 0,
                        "message": _common.scrub_muse_secrets(str(exc), extra_secrets=extra_secrets),
                    }
                raise MuseExecutionError(
                    _common.scrub_muse_secrets(f"COOKIE_EXPORT_FAILED: {exc}", extra_secrets=extra_secrets)
                ) from None
            extra_secrets.extend(_extract_secret_values(exported))
            challenge_kw = _detect_challenge_in_result(exported)
            if challenge_kw:
                return {
                    "ok": False,
                    "subcommand": "relogin",
                    "status": "needs_human_verification",
                    "challenge": challenge_kw,
                    "profile": clean_profile,
                    "browser_profile": bp_info["browser_profile"],
                    "cookies_written": False,
                    "cookies_preserved": os.path.exists(paths.cookies_file),
                    "retries": 0,
                    "message": _common.scrub_muse_secrets(
                        f"Human verification challenge detected ({challenge_kw}); aborted without retry",
                        extra_secrets=extra_secrets,
                    ),
                }
            raw_cookies = exported

        try:
            cookies_content, cookie_secrets = _normalize_cookies_payload(raw_cookies)
            extra_secrets.extend(cookie_secrets)
        except Exception as exc:
            extra_secrets.extend(_extract_secret_values(str(exc)))
            raise MuseExecutionError(
                _common.scrub_muse_secrets(str(exc), extra_secrets=extra_secrets)
            ) from None

        _common.atomic_write_0600(paths.cookies_file, cookies_content)
        return {
            "ok": True,
            "subcommand": "relogin",
            "status": "relogin_ok",
            "profile": clean_profile,
            "browser_profile": bp_info["browser_profile"],
            "cookies_written": True,
            "cookies_file": paths.cookies_file,
            "message": _common.scrub_muse_secrets(
                "Relogin succeeded and cookies.txt updated atomically (0600).",
                extra_secrets=extra_secrets,
            ),
        }


def _build_profile_meta_updates(
    *,
    extra_meta: Optional[Mapping[str, Any]] = None,
    email: Optional[str] = None,
    relogin_method: Optional[str] = None,
    browser_profile: Optional[str] = None,
    mail_account: Optional[str] = None,
    vm_id: Optional[str] = None,
    node_id: Optional[str] = None,
    login_url: Optional[str] = None,
    egress_mode: Optional[str] = None,
    proxy_bao_ref: Optional[str] = None,
    proxy_bao_field: Optional[str] = None,
    local_proxy_url: Optional[str] = None,
    egress_pool_node: Optional[str] = None,
    expected_exit_ip: Optional[str] = None,
    egress_provider: Optional[str] = None,
    egress_region: Optional[str] = None,
    fingerprint: Optional[Mapping[str, Any]] = None,
    fingerprint_preset: Optional[str] = None,
    impersonate: Optional[str] = None,
    user_agent: Optional[str] = None,
    accept_language: Optional[str] = None,
    sec_ch_ua: Optional[str] = None,
    sec_ch_ua_platform: Optional[str] = None,
    timezone: Optional[str] = None,
    fingerprint_os: Optional[str] = None,
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    updates: Dict[str, Any] = {}
    if extra_meta:
        _common._scan_nested_forbidden_meta(extra_meta)
        updates.update(dict(extra_meta))
    if email is not None:
        updates["email"] = str(email).strip()
    if relogin_method is not None:
        updates["relogin_method"] = str(relogin_method).strip()
    if browser_profile is not None:
        updates["browser_profile"] = _common.validate_profile_name(str(browser_profile).strip())
    if mail_account is not None:
        updates["mail_account"] = str(mail_account).strip()
    if vm_id is not None:
        updates["vm_id"] = str(vm_id).strip()
    if node_id is not None:
        updates["node_id"] = str(node_id).strip()
    if login_url is not None:
        updates["login_url"] = str(login_url).strip()
    if egress_mode is not None:
        updates["egress_mode"] = str(egress_mode).strip().lower()
    if proxy_bao_ref is not None:
        updates["proxy_bao_ref"] = str(proxy_bao_ref).strip()
    if proxy_bao_field is not None:
        updates["proxy_bao_field"] = str(proxy_bao_field).strip()
    if local_proxy_url is not None:
        updates["local_proxy_url"] = str(local_proxy_url).strip()
    if egress_pool_node is not None:
        updates["egress_pool_node"] = str(egress_pool_node).strip()
    if expected_exit_ip is not None:
        updates["expected_exit_ip"] = str(expected_exit_ip).strip()
    if egress_provider is not None:
        updates["egress_provider"] = str(egress_provider).strip()
    if egress_region is not None:
        updates["egress_region"] = str(egress_region).strip()

    fp_updates: Dict[str, Any] = {}
    if isinstance(updates.get("fingerprint"), Mapping):
        fp_updates.update(dict(updates["fingerprint"]))
    elif "fingerprint" in updates and updates["fingerprint"] is not None:
        raise ValueError("INVALID_FINGERPRINT: fingerprint must be a JSON object")
    if fingerprint is not None:
        if not isinstance(fingerprint, Mapping):
            raise ValueError("INVALID_FINGERPRINT: fingerprint must be a mapping")
        _common._scan_nested_forbidden_meta(fingerprint, path="fingerprint")
        fp_updates.update(dict(fingerprint))
    for k, v in (
        ("preset", fingerprint_preset),
        ("impersonate", impersonate),
        ("user_agent", user_agent),
        ("accept_language", accept_language),
        ("sec_ch_ua", sec_ch_ua),
        ("sec_ch_ua_platform", sec_ch_ua_platform),
        ("timezone", timezone),
        ("os", fingerprint_os),
    ):
        if v is not None:
            fp_updates[k] = str(v).strip()
    if fp_updates:
        updates["fingerprint"] = fp_updates
    return updates, fp_updates


def _merge_profile_meta_updates(
    existing: Mapping[str, Any],
    updates: Mapping[str, Any],
    fp_updates: Mapping[str, Any],
) -> Dict[str, Any]:
    merged = dict(existing)
    for k, v in updates.items():
        if k == "fingerprint":
            continue
        merged[k] = v

    if "egress_mode" in updates:
        mode = str(updates["egress_mode"] or "direct").strip().lower()
        if mode == "direct":
            merged.pop("proxy_bao_ref", None)
            merged.pop("proxy_bao_field", None)
            merged.pop("local_proxy_url", None)
        elif mode == "local_proxy":
            merged.pop("proxy_bao_ref", None)
            merged.pop("proxy_bao_field", None)
        elif mode == "proxy_bao":
            merged.pop("local_proxy_url", None)

    if fp_updates:
        if isinstance(existing.get("fingerprint"), Mapping) and not fp_updates.get("preset") and not fp_updates.get("impersonate"):
            combined_fp = dict(existing["fingerprint"])
            combined_fp.update(fp_updates)
            merged["fingerprint"] = combined_fp
        else:
            merged["fingerprint"] = dict(fp_updates)

    return _common.sanitize_profile_metadata(merged)


# ---------------------------------------------------------------- Core Wrapper Dispatcher
def run_muse_ctl(
    *,
    profile: Optional[str] = None,
    subcommand: str,
    base_dir: Optional[Union[str, os.PathLike[str]]] = None,
    task_root: Optional[Union[str, os.PathLike[str]]] = None,
    readonly: bool = False,
    timeout_sec: float = 120.0,
    lock_timeout: float = 30.0,
    binary_path: Optional[str] = None,
    allowed_bins: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
    popen_fn: Any = _common.subprocess.Popen,
    cancel_event: Optional[Any] = None,
    # Subcommand-specific args
    thread: Optional[str] = None,
    title: Optional[str] = None,
    text: Optional[str] = None,
    wait_sec: Optional[int] = None,
    download_dir: Optional[str] = None,
    output_dir: Optional[str] = None,
    ref: Optional[str] = None,
    limit: Optional[int] = None,
    include_all: bool = False,
    raw: bool = False,
    force: bool = False,
    # Profile init / update args
    email: Optional[str] = None,
    relogin_method: Optional[str] = None,
    browser_profile: Optional[str] = None,
    mail_account: Optional[str] = None,
    vm_id: Optional[str] = None,
    node_id: Optional[str] = None,
    login_url: Optional[str] = None,
    egress_mode: Optional[str] = None,
    proxy_bao_ref: Optional[str] = None,
    proxy_bao_field: Optional[str] = None,
    local_proxy_url: Optional[str] = None,
    egress_pool_node: Optional[str] = None,
    expected_exit_ip: Optional[str] = None,
    egress_provider: Optional[str] = None,
    egress_region: Optional[str] = None,
    fingerprint: Optional[Mapping[str, Any]] = None,
    fingerprint_preset: Optional[str] = None,
    impersonate: Optional[str] = None,
    user_agent: Optional[str] = None,
    accept_language: Optional[str] = None,
    sec_ch_ua: Optional[str] = None,
    sec_ch_ua_platform: Optional[str] = None,
    timezone: Optional[str] = None,
    fingerprint_os: Optional[str] = None,
    auto_fingerprint: bool = False,
    confirm_egress_change: bool = False,
    confirm_fingerprint_change: bool = False,
    extra_meta: Optional[Mapping[str, Any]] = None,
    # Diagnostics / check-egress args
    probe_url: Optional[str] = None,
    bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
    egress_probe_fn: Optional[Callable[..., str]] = None,
    # Download quota / test overrides
    max_download_files: int = _common.DEFAULT_MAX_DOWNLOAD_FILES,
    max_download_total_bytes: int = _common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES,
    known_preexisting: Optional[Set[str]] = None,
    # Relogin DI hooks
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profile_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_login_fn: Optional[Callable[..., Mapping[str, Any]]] = None,
    otp_fetcher_fn: Optional[Callable[..., Optional[str]]] = None,
    cookie_exporter_fn: Optional[Callable[..., Any]] = None,
) -> Dict[str, Any]:
    """Execute one strictly whitelisted `muse_ctl` action with full MC1–MC6 & MI1–MI8 enforcement."""
    cmd = str(subcommand or "").strip()
    if cmd not in ALL_CTL_SUBCOMMANDS:
        raise MuseSecurityError(
            f"FORBIDDEN_SUBCOMMAND: {subcommand!r} is not in {sorted(ALL_CTL_SUBCOMMANDS)}"
        )

    effective_dl_dir = output_dir if cmd == "download" else (download_dir if cmd in {"send", "history"} else None)
    _enforce_wrapper_readonly(
        cmd,
        readonly=readonly,
        env=env,
        download_dir=effective_dl_dir,
    )

    if cmd == "profile list":
        return _common.scan_profiles_readonly(
            base_dir=base_dir,
            browser_profiles_path=browser_profiles_path,
            browser_profiles_dir=browser_profiles_dir,
            env=env,
        )

    clean_profile = _common.validate_profile_name(profile)

    if cmd == "profile show":
        paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=False)
        meta_exists = os.path.exists(paths.profile_meta_file)
        issues: List[Dict[str, str]] = []
        meta: Dict[str, Any] = {}
        valid = False
        if meta_exists:
            try:
                meta = _common.load_validated_profile_meta(paths, fix_perms=False)
                valid = True
            except Exception as exc:
                issues.append(
                    {
                        "code": "INVALID_PROFILE_META",
                        "severity": "error",
                        "message": _common.scrub_muse_secrets(str(exc)),
                    }
                )
        if os.path.exists(paths.cookies_file) or os.path.islink(paths.cookies_file):
            _common._reject_if_symlink(paths.cookies_file, "cookies.txt")
        browser_check = (
            _common.inspect_browser_profile_consistency(
                meta,
                browser_profiles_path=browser_profiles_path,
                browser_profiles_dir=browser_profiles_dir,
                env=env,
            )
            if valid
            else {"bound": False, "registered": None, "protected": False, "issues": []}
        )
        issues.extend(browser_check.get("issues", []))
        if browser_check.get("protected"):
            valid = False
        return {
            "ok": (not meta_exists) or valid,
            "valid": valid,
            "subcommand": "profile show",
            "profile": clean_profile,
            "exists": meta_exists,
            "profile_dir": paths.profile_dir,
            "profile_meta_file": paths.profile_meta_file,
            "cookies_present": os.path.exists(paths.cookies_file),
            "egress": _common.extract_egress_spec(meta) if valid else None,
            "fingerprint": _common.extract_fingerprint_spec(meta) if valid else None,
            "browser_registry": browser_check,
            "issues": issues,
            "meta": _scrub_obj(meta),
        }

    if cmd == "check-egress":
        return _common.check_profile_egress_readonly(
            clean_profile,
            base_dir=base_dir,
            probe_url=probe_url,
            timeout_sec=timeout_sec,
            binary_path=binary_path,
            allowed_bins=allowed_bins,
            browser_profiles_path=browser_profiles_path,
            browser_profiles_dir=browser_profiles_dir,
            env=env,
            bao_runner=bao_runner,
            egress_probe_fn=egress_probe_fn,
        )

    if cmd in ("profile init", "profile update"):
        updates, fp_updates = _build_profile_meta_updates(
            extra_meta=extra_meta,
            email=email,
            relogin_method=relogin_method,
            browser_profile=browser_profile,
            mail_account=mail_account,
            vm_id=vm_id,
            node_id=node_id,
            login_url=login_url,
            egress_mode=egress_mode,
            proxy_bao_ref=proxy_bao_ref,
            proxy_bao_field=proxy_bao_field,
            local_proxy_url=local_proxy_url,
            egress_pool_node=egress_pool_node,
            expected_exit_ip=expected_exit_ip,
            egress_provider=egress_provider,
            egress_region=egress_region,
            fingerprint=fingerprint,
            fingerprint_preset=fingerprint_preset,
            impersonate=impersonate,
            user_agent=user_agent,
            accept_language=accept_language,
            sec_ch_ua=sec_ch_ua,
            sec_ch_ua_platform=sec_ch_ua_platform,
            timezone=timezone,
            fingerprint_os=fingerprint_os,
        )

        paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=False)
        pre_existing = _common.load_profile_meta(paths, fix_perms=False) if os.path.exists(paths.profile_meta_file) else {}
        if cmd == "profile update" and not pre_existing:
            raise MuseSecurityError(
                f"MISSING_PROFILE_META: profile.json not found for {clean_profile!r}; run 'profile init' first"
            )

        if auto_fingerprint and not fp_updates and not pre_existing.get("fingerprint"):
            scan = _common.scan_profiles_readonly(base_dir=base_dir, env=env)
            existing_metas: List[Mapping[str, Any]] = []
            for p_entry in scan.get("profiles", []):
                if p_entry.get("profile") != clean_profile and p_entry.get("fingerprint"):
                    existing_metas.append({"fingerprint": p_entry["fingerprint"]})
            rec_fp = _common.recommend_fingerprint(existing_metas, preferred_os=fingerprint_os)
            fp_updates = dict(rec_fp)
            updates["fingerprint"] = dict(rec_fp)

        candidate_preview = _merge_profile_meta_updates(pre_existing, updates, fp_updates)

        if candidate_preview.get("browser_profile"):
            _common.validate_browser_profile_isolation(
                candidate_preview["browser_profile"],
                browser_profiles_path=browser_profiles_path,
                browser_profiles_dir=browser_profiles_dir,
                browser_profile_dir=browser_profile_dir,
                env=env,
            )

        if pre_existing:
            old_egress = _common.extract_egress_spec(pre_existing)
            new_egress = _common.extract_egress_spec(candidate_preview)
            if new_egress != old_egress and not confirm_egress_change:
                raise MuseSecurityError(
                    "EGRESS_CHANGE_UNCONFIRMED: egress configuration changed; pass --confirm-egress-change to apply"
                )
            old_fp = _common.extract_fingerprint_spec(pre_existing)
            new_fp = _common.extract_fingerprint_spec(candidate_preview)
            if new_fp != old_fp and not confirm_fingerprint_change:
                raise MuseSecurityError(
                    "FINGERPRINT_CHANGE_UNCONFIRMED: fingerprint configuration changed; pass --confirm-fingerprint-change to apply"
                )

        _common.check_profile_collisions(clean_profile, candidate_preview, base_dir=base_dir)

        paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=True)
        changed = False
        with MuseProfileLock(paths.lock_file, timeout_sec=lock_timeout):
            existing = _common.load_profile_meta(paths, fix_perms=False)
            merged = _merge_profile_meta_updates(existing, updates, fp_updates)
            if existing:
                old_egress = _common.extract_egress_spec(existing)
                new_egress = _common.extract_egress_spec(merged)
                if new_egress != old_egress and not confirm_egress_change:
                    raise MuseSecurityError(
                        "EGRESS_CHANGE_UNCONFIRMED: egress configuration changed; pass --confirm-egress-change to apply"
                    )
                old_fp = _common.extract_fingerprint_spec(existing)
                new_fp = _common.extract_fingerprint_spec(merged)
                if new_fp != old_fp and not confirm_fingerprint_change:
                    raise MuseSecurityError(
                        "FINGERPRINT_CHANGE_UNCONFIRMED: fingerprint configuration changed; pass --confirm-fingerprint-change to apply"
                    )
            _common.check_profile_collisions(clean_profile, merged, base_dir=base_dir)
            if existing and merged == existing:
                saved = dict(existing)
            else:
                saved = _common.save_profile_meta(paths, merged)
                changed = True
        return {
            "ok": True,
            "subcommand": cmd,
            "profile": clean_profile,
            "changed": changed,
            "profile_dir": paths.profile_dir,
            "profile_meta_file": paths.profile_meta_file,
            "meta": _scrub_obj(saved),
        }

    if cmd == "relogin":
        return relogin_profile(
            clean_profile,
            base_dir=base_dir,
            browser_profile=browser_profile,
            browser_profiles_path=browser_profiles_path,
            browser_profiles_dir=browser_profiles_dir,
            browser_profile_dir=browser_profile_dir,
            readonly=readonly,
            timeout_sec=timeout_sec,
            lock_timeout=lock_timeout,
            env=env,
            browser_login_fn=browser_login_fn,
            otp_fetcher_fn=otp_fetcher_fn,
            cookie_exporter_fn=cookie_exporter_fn,
        )

    # muse-cli subprocess path (MC1, MC2, MC3, MC4, MI1–MI5)
    resolved_bin = _common.validate_muse_cli_binary(
        binary_path,
        allowed_bins=allowed_bins,
        env=env,
    )

    effective_task_root: Optional[str] = None
    real_dl_dir: Optional[str] = None
    if effective_dl_dir is not None:
        effective_task_root = _resolve_task_root(task_root, env)
        real_dl_dir = _common.validate_download_dir(
            effective_dl_dir,
            task_root=effective_task_root,
            require_empty=True,
            create=False,
        )

    full_argv = _common.build_muse_cli_argv(
        resolved_bin,
        cmd,
        thread=thread,
        title=title,
        text=text,
        wait_sec=wait_sec,
        download_dir=real_dl_dir if cmd in {"send", "history"} else None,
        output_dir=real_dl_dir if cmd == "download" else None,
        ref=ref,
        limit=limit,
        include_all=include_all,
        raw=raw,
        force=force,
    )

    plan = _common.prepare_muse_execution(
        profile=clean_profile,
        resolved_bin=resolved_bin,
        muse_args=full_argv[1:],
        base_dir=base_dir,
        env=env,
        bao_runner=bao_runner,
        create_profile_dirs=True,
    )

    if effective_dl_dir is not None and effective_task_root is not None:
        real_dl_dir = _common.validate_download_dir(
            effective_dl_dir,
            task_root=effective_task_root,
            require_empty=True,
            create=True,
        )

    with MuseProfileLock(plan.paths.lock_file, timeout_sec=lock_timeout):
        try:
            res = _common.run_muse_execution_plan(
                plan,
                cwd=effective_task_root,
                timeout_sec=timeout_sec,
                cancel_event=cancel_event,
                popen_fn=popen_fn,
            )
        except Exception:
            if real_dl_dir is not None:
                _common._cleanup_download_dir_contents(real_dl_dir)
            raise

    if res.returncode != 0:
        if real_dl_dir is not None:
            _common._cleanup_download_dir_contents(real_dl_dir)
        return {
            "ok": False,
            "subcommand": cmd,
            "profile": clean_profile,
            "returncode": res.returncode,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "duration_sec": res.duration_sec,
            "artifacts": [],
        }

    artifacts: List[Dict[str, Any]] = []
    if real_dl_dir is not None:
        artifacts = _common.collect_and_verify_downloads(
            real_dl_dir,
            task_root=effective_task_root,
            max_files=max_download_files,
            max_total_bytes=max_download_total_bytes,
            known_preexisting=known_preexisting,
            cleanup_on_error=True,
        )

    return {
        "ok": True,
        "subcommand": cmd,
        "profile": clean_profile,
        "returncode": res.returncode,
        "stdout": res.stdout,
        "stderr": res.stderr,
        "duration_sec": res.duration_sec,
        "artifacts": artifacts,
    }


# ---------------------------------------------------------------- CLI Parser & Main
def _add_profile_meta_args(subparser: argparse.ArgumentParser) -> None:
    subparser.add_argument("--email", default=None)
    subparser.add_argument("--relogin-method", default=None)
    subparser.add_argument("--browser-profile", default=None)
    subparser.add_argument("--browser-profiles-file", default=None, dest="browser_profiles_path")
    subparser.add_argument("--browser-profiles-dir", default=None, dest="browser_profiles_dir")
    subparser.add_argument("--mail-account", default=None)
    subparser.add_argument("--vm-id", default=None)
    subparser.add_argument("--node-id", default=None)
    subparser.add_argument("--login-url", default=None)
    subparser.add_argument("--egress-mode", default=None, choices=sorted(_common.MUSE_EGRESS_MODES))
    subparser.add_argument("--proxy-bao-ref", default=None)
    subparser.add_argument("--proxy-bao-field", default=None)
    subparser.add_argument("--local-proxy-url", default=None)
    subparser.add_argument("--egress-pool-node", default=None)
    subparser.add_argument("--expected-exit-ip", default=None)
    subparser.add_argument("--egress-provider", default=None)
    subparser.add_argument("--egress-region", default=None)
    subparser.add_argument("--fingerprint-preset", default=None)
    subparser.add_argument("--impersonate", default=None)
    subparser.add_argument("--user-agent", default=None)
    subparser.add_argument("--accept-language", default=None)
    subparser.add_argument("--sec-ch-ua", default=None)
    subparser.add_argument("--sec-ch-ua-platform", default=None)
    subparser.add_argument("--timezone", default=None)
    subparser.add_argument("--fingerprint-os", default=None)
    subparser.add_argument("--auto-fingerprint", action="store_true")
    subparser.add_argument("--confirm-egress-change", action="store_true")
    subparser.add_argument("--confirm-fingerprint-change", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse-ctl",
        description="Restricted, profile-isolated wrapper for muse-cli (MC1–MC6 & MI1–MI8 enforced).",
    )
    parser.add_argument(
        "--profile",
        required=False,
        default=None,
        help="Isolated profile identifier (^[a-z0-9][a-z0-9_-]{0,63}$).",
    )
    parser.add_argument("--base-dir", default=None, help="Override base directory for profiles.")
    parser.add_argument("--task-root", default=None, help="Task workspace root for download containment.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    parser.add_argument("--readonly", action="store_true", help="Fail closed on mutating/writing commands.")
    parser.add_argument("--timeout", type=float, default=120.0, help="Subprocess timeout in seconds.")
    parser.add_argument("--lock-timeout", type=float, default=30.0, help="Lock acquire timeout in seconds.")

    sub = parser.add_subparsers(dest="subcommand", required=True)

    p_prof = sub.add_parser("profile", help="Manage non-secret profile metadata.")
    p_prof_sub = p_prof.add_subparsers(dest="profile_action", required=True)
    p_init = p_prof_sub.add_parser("init", help="Initialize or update profile.json metadata (no secrets).")
    _add_profile_meta_args(p_init)
    p_update = p_prof_sub.add_parser("update", help="Update existing profile.json metadata with confirmation.")
    _add_profile_meta_args(p_update)
    p_show = p_prof_sub.add_parser("show", help="Show profile metadata (readonly-safe).")
    p_show.add_argument("--browser-profiles-file", default=None, dest="browser_profiles_path")
    p_show.add_argument("--browser-profiles-dir", default=None, dest="browser_profiles_dir")
    p_list = p_prof_sub.add_parser("list", help="List all profiles and diagnostics (readonly-safe, no --profile).")
    p_list.add_argument("--base-dir", default=argparse.SUPPRESS)
    p_list.add_argument("--json", action="store_true", dest="as_json", default=argparse.SUPPRESS)
    p_list.add_argument("--readonly", action="store_true", default=argparse.SUPPRESS)
    p_list.add_argument("--browser-profiles-file", default=None, dest="browser_profiles_path")
    p_list.add_argument("--browser-profiles-dir", default=None, dest="browser_profiles_dir")

    p_check = sub.add_parser("check-egress", help="Verify profile egress proxy and expected exit IP (readonly-safe).")
    p_check.add_argument("--probe-url", default=None)
    p_check.add_argument("--browser-profiles-file", default=None, dest="browser_profiles_path")
    p_check.add_argument("--browser-profiles-dir", default=None, dest="browser_profiles_dir")

    sub.add_parser("status", help="Show muse-cli status (readonly-safe).")

    p_threads = sub.add_parser("threads", help="List chats and side chats (readonly-safe).")
    p_threads.add_argument("--all", action="store_true", dest="include_all")

    p_sess = sub.add_parser("session-start", help="Start a new side chat.")
    p_sess.add_argument("--title", default=None)

    p_send = sub.add_parser("send", help="Send a message (pass prompt after `--`).")
    p_send.add_argument("--thread", default=None)
    p_send.add_argument("--wait", type=int, default=None, dest="wait_sec")
    p_send.add_argument("--download", default=None, dest="download_dir")
    p_send.add_argument("text", metavar="TEXT")

    p_files = sub.add_parser("files", help="List files in recent messages (readonly-safe).")
    p_files.add_argument("--thread", default=None)
    p_files.add_argument("--limit", type=int, default=None)

    p_dl = sub.add_parser("download", help="Download a file into a bounded task directory.")
    p_dl.add_argument("-o", "--output", required=True, dest="output_dir")
    p_dl.add_argument("--thread", default=None)
    p_dl.add_argument("--limit", type=int, default=None)
    p_dl.add_argument("-f", "--force", action="store_true")
    p_dl.add_argument("ref", metavar="REF")

    p_hist = sub.add_parser("history", help="Read chat history (readonly unless --download).")
    p_hist.add_argument("--thread", default=None)
    p_hist.add_argument("--limit", type=int, default=None)
    p_hist.add_argument("--raw", action="store_true")
    p_hist.add_argument("--download", default=None, dest="download_dir")

    sub.add_parser("wake", help="Request a VM wake.")

    p_relogin = sub.add_parser("relogin", help="Controlled CloudMail OTP relogin into isolated browser profile.")
    p_relogin.add_argument("--browser-profile", default=None)
    p_relogin.add_argument("--browser-profiles-file", default=None, dest="browser_profiles_path")
    p_relogin.add_argument("--browser-profiles-dir", default=None, dest="browser_profiles_dir")

    return parser


def _emit_output(payload: Mapping[str, Any], *, as_json: bool, stream: Any) -> None:
    if as_json:
        stream.write(json.dumps(dict(payload), ensure_ascii=False, indent=2) + "\n")
        return
    if payload.get("ok"):
        out = str(payload.get("stdout") or "").rstrip()
        if out:
            stream.write(out + "\n")
        elif payload.get("message"):
            stream.write(str(payload["message"]) + "\n")
        else:
            stream.write(json.dumps(dict(payload), ensure_ascii=False) + "\n")
    else:
        err = str(payload.get("error") or payload.get("message") or payload.get("stderr") or "").rstrip()
        if err:
            sys.stderr.write(err + "\n")


def main(
    argv: Optional[Sequence[str]] = None,
    *,
    binary_path: Optional[str] = None,
    allowed_bins: Optional[Sequence[str]] = None,
    env: Optional[Mapping[str, str]] = None,
    popen_fn: Any = _common.subprocess.Popen,
    browser_login_fn: Optional[Callable[..., Mapping[str, Any]]] = None,
    otp_fetcher_fn: Optional[Callable[..., Optional[str]]] = None,
    cookie_exporter_fn: Optional[Callable[..., Any]] = None,
    bao_runner: Optional[Callable[[Sequence[str], Mapping[str, str]], Tuple[int, str, str]]] = None,
    egress_probe_fn: Optional[Callable[..., str]] = None,
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    cmd = args.subcommand
    if cmd == "profile":
        cmd = f"profile {args.profile_action}"

    if cmd != "profile list" and not args.profile:
        parser.error("the following arguments are required: --profile")

    try:
        result = run_muse_ctl(
            profile=args.profile,
            subcommand=cmd,
            base_dir=args.base_dir,
            task_root=args.task_root,
            readonly=bool(args.readonly),
            timeout_sec=float(args.timeout),
            lock_timeout=float(args.lock_timeout),
            binary_path=binary_path,
            allowed_bins=allowed_bins,
            env=env,
            popen_fn=popen_fn,
            thread=getattr(args, "thread", None),
            title=getattr(args, "title", None),
            text=getattr(args, "text", None),
            wait_sec=getattr(args, "wait_sec", None),
            download_dir=getattr(args, "download_dir", None),
            output_dir=getattr(args, "output_dir", None),
            ref=getattr(args, "ref", None),
            limit=getattr(args, "limit", None),
            include_all=bool(getattr(args, "include_all", False)),
            raw=bool(getattr(args, "raw", False)),
            force=bool(getattr(args, "force", False)),
            email=getattr(args, "email", None),
            relogin_method=getattr(args, "relogin_method", None),
            browser_profile=getattr(args, "browser_profile", None),
            mail_account=getattr(args, "mail_account", None),
            vm_id=getattr(args, "vm_id", None),
            node_id=getattr(args, "node_id", None),
            login_url=getattr(args, "login_url", None),
            egress_mode=getattr(args, "egress_mode", None),
            proxy_bao_ref=getattr(args, "proxy_bao_ref", None),
            proxy_bao_field=getattr(args, "proxy_bao_field", None),
            local_proxy_url=getattr(args, "local_proxy_url", None),
            egress_pool_node=getattr(args, "egress_pool_node", None),
            expected_exit_ip=getattr(args, "expected_exit_ip", None),
            egress_provider=getattr(args, "egress_provider", None),
            egress_region=getattr(args, "egress_region", None),
            fingerprint_preset=getattr(args, "fingerprint_preset", None),
            impersonate=getattr(args, "impersonate", None),
            user_agent=getattr(args, "user_agent", None),
            accept_language=getattr(args, "accept_language", None),
            sec_ch_ua=getattr(args, "sec_ch_ua", None),
            sec_ch_ua_platform=getattr(args, "sec_ch_ua_platform", None),
            timezone=getattr(args, "timezone", None),
            fingerprint_os=getattr(args, "fingerprint_os", None),
            auto_fingerprint=bool(getattr(args, "auto_fingerprint", False)),
            confirm_egress_change=bool(getattr(args, "confirm_egress_change", False)),
            confirm_fingerprint_change=bool(getattr(args, "confirm_fingerprint_change", False)),
            probe_url=getattr(args, "probe_url", None),
            bao_runner=bao_runner,
            egress_probe_fn=egress_probe_fn,
            browser_profiles_path=getattr(args, "browser_profiles_path", None),
            browser_profiles_dir=getattr(args, "browser_profiles_dir", None),
            browser_login_fn=browser_login_fn,
            otp_fetcher_fn=otp_fetcher_fn,
            cookie_exporter_fn=cookie_exporter_fn,
        )
    except MuseReadonlyError as exc:
        payload = {
            "ok": False,
            "subcommand": cmd,
            "error_code": "READONLY_DENIED",
            "error": _common.scrub_muse_secrets(str(exc)),
            "artifacts": [],
        }
        _emit_output(payload, as_json=bool(args.as_json), stream=sys.stdout if args.as_json else sys.stderr)
        return 4
    except (DownloadSecurityError, MuseSecurityError, ValueError) as exc:
        payload = {
            "ok": False,
            "subcommand": cmd,
            "error_code": "SECURITY_OR_VALIDATION_ERROR",
            "error": _common.scrub_muse_secrets(str(exc)),
            "artifacts": [],
        }
        _emit_output(payload, as_json=bool(args.as_json), stream=sys.stdout if args.as_json else sys.stderr)
        return 2
    except (MuseExecutionError, TimeoutError) as exc:
        payload = {
            "ok": False,
            "subcommand": cmd,
            "error_code": "EXECUTION_ERROR",
            "error": _common.scrub_muse_secrets(str(exc)),
            "artifacts": [],
        }
        _emit_output(payload, as_json=bool(args.as_json), stream=sys.stdout if args.as_json else sys.stderr)
        return 1

    _emit_output(result, as_json=bool(args.as_json), stream=sys.stdout)
    if result.get("ok"):
        return 0
    if result.get("status") == "needs_human_verification":
        return 3
    rc = int(result.get("returncode") or 1)
    return rc if rc != 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())

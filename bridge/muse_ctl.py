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
import stat
import sys
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple, Union

if __package__:
    from . import muse_cli_common as _common
else:
    _THIS_DIR = os.path.dirname(os.path.abspath(__file__))
    if _THIS_DIR not in sys.path:
        sys.path.insert(0, _THIS_DIR)
    import muse_cli_common as _common  # noqa: E402


DownloadSecurityError = _common.DownloadSecurityError
MuseCommandResult = _common.MuseCommandResult
MuseExecutionError = _common.MuseExecutionError
MuseProfileLock = _common.MuseProfileLock
MuseProfilePaths = _common.MuseProfilePaths
MuseReadonlyError = _common.MuseReadonlyError
MuseSecurityError = _common.MuseSecurityError

WRAPPER_ONLY_SUBCOMMANDS = frozenset({"profile init", "profile show"})
ALL_CTL_SUBCOMMANDS = _common.MUSE_CTL_ALLOWED_SUBCOMMANDS | WRAPPER_ONLY_SUBCOMMANDS

_COOKIE_KV_SPLIT_RE = re.compile(r"\s*;\s*")
_PROTECTED_BROWSER_ENV_SINGLE = (
    "AGY_LIVE_BROWSER_PINNED_PROFILE",
    "AGY_GOOGLE_PINNED_PROFILE",
    "BROWSER_HUB_PINNED_PROFILE",
)
_PROTECTED_BROWSER_ENV_LIST = ("AGY_MUSE_PROTECTED_BROWSER_PROFILES",)
_PROTECTED_BROWSER_DIR_ENV = (
    "AGY_LIVE_BROWSER_PINNED_PROFILE_DIR",
    "GOOGLE_PROFILE_DIR",
)


def _default_browser_profiles_file() -> str:
    return os.path.join(os.path.expanduser("~"), ".config", "agy-live-browser", "profiles.json")


def _default_browser_profiles_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".local", "share", "camoufox-profiles")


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
    if cmd == "profile show":
        return
    if cmd == "profile init":
        raise MuseReadonlyError("READONLY_DENIED: mutating command 'profile init' is blocked in readonly mode")
    _common.enforce_muse_readonly(
        cmd,
        readonly=readonly,
        env=env,
        download_dir=download_dir,
    )


def _profile_extra_env(meta: Mapping[str, Any]) -> Dict[str, str]:
    extra: Dict[str, str] = {}
    if meta.get("vm_id") is not None and str(meta.get("vm_id")).strip():
        extra["MUSE_VM_ID"] = str(meta["vm_id"]).strip()
    if meta.get("node_id") is not None and str(meta.get("node_id")).strip():
        extra["MUSE_NODE_ID"] = str(meta["node_id"]).strip()
    return extra


# ---------------------------------------------------------------- MC5 Browser Profile Isolation Guard
def _collect_protected_browser_names(env: Mapping[str, str]) -> Set[str]:
    names: Set[str] = set(_common.PROTECTED_BROWSER_PROFILES)
    for key in _PROTECTED_BROWSER_ENV_SINGLE:
        val = str(env.get(key) or "").strip()
        if val:
            names.add(val)
    for key in _PROTECTED_BROWSER_ENV_LIST:
        raw = str(env.get(key) or "").strip()
        if raw:
            for item in re.split(r"[,:]", raw):
                tok = item.strip()
                if tok:
                    names.add(tok)
    return names


def _load_browser_registry(registry_path: str) -> Dict[str, Dict[str, Any]]:
    _common._reject_if_symlink(registry_path, "browser profiles registry")
    if not os.path.exists(registry_path):
        return {}
    st = os.lstat(registry_path)
    if not stat.S_ISREG(st.st_mode):
        raise MuseSecurityError(f"INVALID_BROWSER_REGISTRY: {registry_path!r} must be a regular non-symlink file")
    try:
        with open(registry_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except Exception as exc:
        raise MuseSecurityError(f"INVALID_BROWSER_REGISTRY: failed to parse {registry_path!r}: {exc}") from exc

    if not isinstance(raw, dict):
        raise MuseSecurityError("INVALID_BROWSER_REGISTRY: registry root must be a JSON object")
    entries_raw = raw.get("profiles") if isinstance(raw.get("profiles"), dict) else raw
    if not isinstance(entries_raw, dict):
        raise MuseSecurityError("INVALID_BROWSER_REGISTRY: profiles mapping must be a JSON object")
    out: Dict[str, Dict[str, Any]] = {}
    for k, v in entries_raw.items():
        if isinstance(v, dict):
            out[str(k)] = dict(v)
    return out


def _is_registry_entry_protected(name: str, entry: Mapping[str, Any], protected_names_lower: Set[str]) -> bool:
    if name.strip().lower() in protected_names_lower:
        return True
    if bool(entry.get("pinned")):
        return True
    if bool(entry.get("allow_google")):
        return True
    if bool(entry.get("is_primary")):
        return True
    return False


def _dirs_collide(dir_a: str, dir_b: str) -> bool:
    real_a = os.path.realpath(os.path.abspath(dir_a))
    real_b = os.path.realpath(os.path.abspath(dir_b))
    if real_a == real_b:
        return True
    try:
        common = os.path.commonpath([real_a, real_b])
    except ValueError:
        return False
    return common in (real_a, real_b)


def validate_browser_profile_isolation(
    browser_profile: Any,
    *,
    browser_profiles_path: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profiles_dir: Optional[Union[str, os.PathLike[str]]] = None,
    browser_profile_dir: Optional[Union[str, os.PathLike[str]]] = None,
    env: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """Fail-closed MC5 isolation check for a dedicated `relogin` browser profile.

    Rejects missing/invalid names, `default`/`pinned`, env-declared pinned/protected
    profiles, registry entries marked `pinned=True` / `allow_google=True` /
    `is_primary=True`, symlinks, and `realpath` collisions with protected profile dirs.
    """
    e = os.environ if env is None else env
    if not isinstance(browser_profile, str) or not browser_profile.strip():
        raise MuseSecurityError(
            "MISSING_BROWSER_PROFILE: relogin requires an explicit isolated non-protected browser_profile"
        )
    try:
        clean_bp = _common.validate_profile_name(browser_profile.strip())
    except ValueError as exc:
        raise MuseSecurityError(f"INVALID_BROWSER_PROFILE: {exc}") from exc

    protected_names = _collect_protected_browser_names(e)
    protected_names_lower = {n.lower() for n in protected_names}
    if clean_bp.lower() in protected_names_lower:
        raise MuseSecurityError(
            f"PROTECTED_BROWSER_PROFILE: browser_profile {clean_bp!r} is protected and forbidden for muse-cli relogin"
        )

    reg_raw = (
        str(browser_profiles_path)
        if browser_profiles_path is not None
        else (str(e.get("AGY_LIVE_BROWSER_PROFILES_FILE") or "").strip() or _default_browser_profiles_file())
    )
    registry_path = os.path.abspath(os.path.expanduser(reg_raw))

    data_raw = (
        str(browser_profiles_dir)
        if browser_profiles_dir is not None
        else (str(e.get("AGY_LIVE_BROWSER_PROFILES_DIR") or "").strip() or _default_browser_profiles_dir())
    )
    profiles_data_dir = os.path.abspath(os.path.expanduser(data_raw))
    _common._reject_if_symlink(profiles_data_dir, "browser_profiles_dir")

    registry = _load_browser_registry(registry_path)
    target_entry = registry.get(clean_bp)
    if target_entry is not None and _is_registry_entry_protected(clean_bp, target_entry, protected_names_lower):
        raise MuseSecurityError(
            f"PROTECTED_BROWSER_PROFILE: registry entry {clean_bp!r} is marked pinned/allow_google/is_primary"
        )

    protected_dirs: List[str] = []
    for name, entry in registry.items():
        if _is_registry_entry_protected(name, entry, protected_names_lower):
            raw_dir = str(entry.get("user_data_dir") or "").strip()
            pdir = os.path.abspath(os.path.expanduser(raw_dir)) if raw_dir else os.path.join(profiles_data_dir, name)
            protected_dirs.append(pdir)
    for key in _PROTECTED_BROWSER_DIR_ENV:
        raw_dir = str(e.get(key) or "").strip()
        if raw_dir:
            protected_dirs.append(os.path.abspath(os.path.expanduser(raw_dir)))

    if browser_profile_dir is not None and str(browser_profile_dir).strip():
        target_dir = os.path.abspath(os.path.expanduser(str(browser_profile_dir).strip()))
    elif target_entry is not None and str(target_entry.get("user_data_dir") or "").strip():
        target_dir = os.path.abspath(os.path.expanduser(str(target_entry["user_data_dir"]).strip()))
    else:
        target_dir = os.path.join(profiles_data_dir, clean_bp)

    _common._reject_if_symlink(target_dir, "browser_profile_dir")
    parent_dir = os.path.dirname(target_dir)
    if parent_dir:
        _common._reject_if_symlink(parent_dir, "browser_profile_dir parent")
    if os.path.commonpath([os.path.abspath(profiles_data_dir), target_dir]) == os.path.abspath(profiles_data_dir):
        _common._ensure_no_symlink_ancestors(target_dir, profiles_data_dir, "browser_profile_dir")

    real_target = os.path.realpath(target_dir)
    for pdir in protected_dirs:
        if _dirs_collide(real_target, pdir):
            raise MuseSecurityError(
                f"BROWSER_PROFILE_COLLISION: browser_profile {clean_bp!r} resolves to protected directory"
            )

    return {
        "browser_profile": clean_bp,
        "browser_profile_dir": real_target,
        "registry_path": registry_path,
        "profiles_data_dir": profiles_data_dir,
    }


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


# ---------------------------------------------------------------- Core Wrapper Dispatcher
def run_muse_ctl(
    *,
    profile: str,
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
    # Profile init args
    email: Optional[str] = None,
    relogin_method: Optional[str] = None,
    browser_profile: Optional[str] = None,
    mail_account: Optional[str] = None,
    vm_id: Optional[str] = None,
    node_id: Optional[str] = None,
    login_url: Optional[str] = None,
    extra_meta: Optional[Mapping[str, Any]] = None,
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
    """Execute one strictly whitelisted `muse_ctl` action with full MC1–MC6 enforcement."""
    clean_profile = _common.validate_profile_name(profile)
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

    if cmd == "profile show":
        paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=False)
        meta = _common.load_profile_meta(paths)
        if os.path.exists(paths.cookies_file) or os.path.islink(paths.cookies_file):
            _common._reject_if_symlink(paths.cookies_file, "cookies.txt")
        return {
            "ok": True,
            "subcommand": "profile show",
            "profile": clean_profile,
            "exists": os.path.exists(paths.profile_meta_file),
            "profile_dir": paths.profile_dir,
            "profile_meta_file": paths.profile_meta_file,
            "cookies_present": os.path.exists(paths.cookies_file),
            "meta": _scrub_obj(meta),
        }

    if cmd == "profile init":
        updates: Dict[str, Any] = {}
        if extra_meta:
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

        _common.sanitize_profile_metadata(updates)
        paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=True)
        with MuseProfileLock(paths.lock_file, timeout_sec=lock_timeout):
            existing = _common.load_profile_meta(paths)
            merged = dict(existing)
            merged.update(updates)
            saved = _common.save_profile_meta(paths, merged)
        return {
            "ok": True,
            "subcommand": "profile init",
            "profile": clean_profile,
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

    # muse-cli subprocess path (MC1, MC2, MC3, MC4)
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
            create=True,
        )

    argv = _common.build_muse_cli_argv(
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

    paths = _common.resolve_profile_paths(clean_profile, base_dir=base_dir, create=True)
    meta = _common.load_profile_meta(paths)
    child_env = _common.build_minimal_muse_env(
        paths.home_dir,
        source_env=env,
        extra_env=_profile_extra_env(meta),
    )

    with MuseProfileLock(paths.lock_file, timeout_sec=lock_timeout):
        try:
            res = _common.run_muse_subprocess(
                argv,
                env=child_env,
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
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="muse-ctl",
        description="Restricted, profile-isolated wrapper for muse-cli (MC1–MC6 enforced).",
    )
    parser.add_argument(
        "--profile",
        required=True,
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
    p_init.add_argument("--email", default=None)
    p_init.add_argument("--relogin-method", default=None)
    p_init.add_argument("--browser-profile", default=None)
    p_init.add_argument("--mail-account", default=None)
    p_init.add_argument("--vm-id", default=None)
    p_init.add_argument("--node-id", default=None)
    p_init.add_argument("--login-url", default=None)
    p_prof_sub.add_parser("show", help="Show profile metadata (readonly-safe).")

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
) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)

    cmd = args.subcommand
    if cmd == "profile":
        cmd = f"profile {args.profile_action}"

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
            browser_profiles_path=getattr(args, "browser_profiles_path", None),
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

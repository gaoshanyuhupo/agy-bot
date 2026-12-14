#!/usr/bin/env python3
"""Controlled in-memory runtime adapter for isolated `muse-cli` egress & client fingerprints.

Executed ONLY via `shell=False` using the sibling `python` interpreter derived from a
whitelisted `muse-cli` executable, receiving its ephemeral configuration strictly over an
anonymous inherited pipe (`MUSE_CTL_RUNTIME_FD`).

Security invariants:
- Never modifies third-party `site-packages` on disk.
- Never loads arbitrary external/user-supplied script paths.
- Never reads proxy secrets from argv, environment variables, or disk files.
- Fails closed on missing/incompatible `curl_cffi` or `muse_cli.gateway` interfaces
  (never silently falls back to direct egress).
- Enforces `verify=True` on all HTTPS and WebSocket connections and strips proxy env vars.
- Scrubs proxy credentials and tokens from all error output.
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import sys
import time
from typing import Any, Callable, Dict, List, Mapping, Optional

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


_PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


def _strip_proxy_env() -> None:
    for key in _PROXY_ENV_KEYS:
        os.environ.pop(key, None)


def _read_runtime_payload_from_fd() -> Dict[str, Any]:
    raw_fd = os.environ.pop("MUSE_CTL_RUNTIME_FD", "").strip()
    if not raw_fd:
        raise _common.MuseSecurityError("MISSING_RUNTIME_FD: MUSE_CTL_RUNTIME_FD is required")
    try:
        fd = int(raw_fd)
    except ValueError as exc:
        raise _common.MuseSecurityError(f"INVALID_RUNTIME_FD: non-integer fd ({exc})") from None
    if fd < 3:
        raise _common.MuseSecurityError(f"INVALID_RUNTIME_FD: fd {fd} must be >= 3")
    with os.fdopen(fd, "r", encoding="utf-8") as fh:
        raw_json = fh.read()
    if not raw_json.strip():
        raise _common.MuseSecurityError("EMPTY_RUNTIME_PAYLOAD: runtime pipe contained no configuration")
    data = json.loads(raw_json)
    if not isinstance(data, dict):
        raise _common.MuseSecurityError("INVALID_RUNTIME_PAYLOAD: runtime payload must be a JSON object")
    return data


def _accepts_kwarg(fn: Any, kw: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind == inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == kw and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _has_explicit_param(fn: Any, kw: str) -> bool:
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    param = sig.parameters.get(kw)
    return param is not None and param.kind in (
        inspect.Parameter.POSITIONAL_OR_KEYWORD,
        inspect.Parameter.KEYWORD_ONLY,
    )


def _verify_curl_cffi_compatibility(
    cf_rq: Any,
    fingerprint: Optional[Mapping[str, str]],
) -> None:
    for attr in ("request", "get", "post", "WebSocket"):
        if not hasattr(cf_rq, attr):
            raise _common.MuseExecutionError(
                f"RUNTIME_INCOMPATIBLE: curl_cffi.requests missing {attr!r}"
            )
    ws_cls = getattr(cf_rq, "WebSocket")
    ws_connect = getattr(ws_cls, "connect", None)
    if not callable(ws_connect):
        raise _common.MuseExecutionError("RUNTIME_INCOMPATIBLE: curl_cffi.requests.WebSocket.connect is not callable")

    for req_kw in ("proxy", "verify", "impersonate"):
        if not _accepts_kwarg(cf_rq.request, req_kw):
            raise _common.MuseExecutionError(
                f"RUNTIME_INCOMPATIBLE: curl_cffi.requests.request does not accept {req_kw!r}"
            )
        if not _accepts_kwarg(ws_connect, req_kw):
            raise _common.MuseExecutionError(
                f"RUNTIME_INCOMPATIBLE: WebSocket.connect does not accept {req_kw!r}"
            )

    if fingerprint:
        imp_target = str(fingerprint["impersonate"])
        imp_mod = getattr(cf_rq, "impersonate", None)
        if imp_mod is not None and hasattr(imp_mod, "BrowserType"):
            browser_type = getattr(imp_mod, "BrowserType")
            try:
                supported = {
                    str(getattr(item, "value", item))
                    for item in browser_type
                }
            except TypeError:
                supported = set()
            if supported and imp_target not in supported:
                raise _common.MuseExecutionError(
                    f"RUNTIME_INCOMPATIBLE: impersonate target {imp_target!r} unsupported by curl_cffi"
                )


def _verify_muse_gateway_compatibility(gw: Any, cli_mod: Any) -> None:
    for attr in ("_hatch_headers", "connect_websocket", "rq", "WebSocket"):
        if not hasattr(gw, attr):
            raise _common.MuseExecutionError(
                f"RUNTIME_INCOMPATIBLE: muse_cli.gateway missing {attr!r}"
            )
    if not callable(gw._hatch_headers) or not callable(gw.connect_websocket):
        raise _common.MuseExecutionError(
            "RUNTIME_INCOMPATIBLE: muse_cli.gateway handlers are not callable"
        )
    if not hasattr(cli_mod, "main") or not callable(cli_mod.main):
        raise _common.MuseExecutionError("RUNTIME_INCOMPATIBLE: muse_cli.cli.main is not callable")


def _apply_fingerprint_headers(
    headers: Any,
    fingerprint: Optional[Mapping[str, str]],
) -> Optional[Dict[str, str]]:
    if not fingerprint:
        return dict(headers) if isinstance(headers, Mapping) else headers
    merged: Dict[str, str] = {}
    if isinstance(headers, Mapping):
        for k, v in headers.items():
            if v is not None:
                merged[str(k)] = str(v)
    elif isinstance(headers, (list, tuple)):
        for item in headers:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                merged[str(item[0])] = str(item[1])

    # Remove case-variants of overridden fingerprint headers before setting canonical values.
    override_lower = {"user-agent", "accept-language", "sec-ch-ua", "sec-ch-ua-platform"}
    cleaned: Dict[str, str] = {
        k: v for k, v in merged.items() if k.lower() not in override_lower
    }
    cleaned["User-Agent"] = str(fingerprint["user_agent"])
    if fingerprint.get("accept_language"):
        cleaned["Accept-Language"] = str(fingerprint["accept_language"])
    if fingerprint.get("sec_ch_ua"):
        cleaned["Sec-CH-UA"] = str(fingerprint["sec_ch_ua"])
    if fingerprint.get("sec_ch_ua_platform"):
        cleaned["Sec-CH-UA-Platform"] = str(fingerprint["sec_ch_ua_platform"])
    return cleaned


def _patch_http_kwargs(
    kwargs: Dict[str, Any],
    *,
    proxy_url: Optional[str],
    fingerprint: Optional[Mapping[str, str]],
    orig_fn: Any,
) -> Dict[str, Any]:
    out = dict(kwargs)
    if proxy_url:
        out.pop("proxies", None)
        out["proxy"] = proxy_url
    # Security invariant: TLS certificate verification is ALWAYS forced ON.
    out["verify"] = True
    if _has_explicit_param(orig_fn, "trust_env"):
        out["trust_env"] = False
    if fingerprint:
        out["impersonate"] = str(fingerprint["impersonate"])
        out["headers"] = _apply_fingerprint_headers(out.get("headers"), fingerprint)
    return out


def _wrap_http_callable(
    orig_fn: Callable[..., Any],
    *,
    proxy_url: Optional[str],
    fingerprint: Optional[Mapping[str, str]],
) -> Callable[..., Any]:
    if getattr(orig_fn, "_muse_runtime_wrapped", False):
        return orig_fn

    @functools.wraps(orig_fn)
    def _wrapped(*args: Any, **kwargs: Any) -> Any:
        patched = _patch_http_kwargs(
            kwargs,
            proxy_url=proxy_url,
            fingerprint=fingerprint,
            orig_fn=orig_fn,
        )
        return orig_fn(*args, **patched)

    setattr(_wrapped, "_muse_runtime_wrapped", True)
    return _wrapped


def _wrap_ws_connect(
    orig_connect: Callable[..., Any],
    *,
    proxy_url: Optional[str],
    fingerprint: Optional[Mapping[str, str]],
) -> Callable[..., Any]:
    if getattr(orig_connect, "_muse_runtime_wrapped", False):
        return orig_connect

    @functools.wraps(orig_connect)
    def _wrapped_connect(self: Any, url: str, *args: Any, **kwargs: Any) -> Any:
        out = dict(kwargs)
        if proxy_url:
            out.pop("proxies", None)
            out["proxy"] = proxy_url
        out["verify"] = True
        if fingerprint:
            out["impersonate"] = str(fingerprint["impersonate"])
            out["headers"] = _apply_fingerprint_headers(out.get("headers"), fingerprint)
        return orig_connect(self, url, *args, **out)

    setattr(_wrapped_connect, "_muse_runtime_wrapped", True)
    return _wrapped_connect


def _install_patches(
    cf_rq: Any,
    gw: Any,
    *,
    proxy_url: Optional[str],
    fingerprint: Optional[Mapping[str, str]],
) -> None:
    targets = [cf_rq]
    gw_rq = getattr(gw, "rq", None)
    if gw_rq is not None and gw_rq is not cf_rq:
        targets.append(gw_rq)

    for rq_mod in targets:
        for fn_name in ("request", "get", "post", "put", "delete", "head", "options", "patch"):
            fn = getattr(rq_mod, fn_name, None)
            if callable(fn):
                setattr(
                    rq_mod,
                    fn_name,
                    _wrap_http_callable(fn, proxy_url=proxy_url, fingerprint=fingerprint),
                )
        sess_cls = getattr(rq_mod, "Session", None)
        if sess_cls is not None and callable(getattr(sess_cls, "request", None)):
            sess_cls.request = _wrap_http_callable(
                sess_cls.request,
                proxy_url=proxy_url,
                fingerprint=fingerprint,
            )
        ws_cls = getattr(rq_mod, "WebSocket", None)
        if ws_cls is not None and callable(getattr(ws_cls, "connect", None)):
            ws_cls.connect = _wrap_ws_connect(
                ws_cls.connect,
                proxy_url=proxy_url,
                fingerprint=fingerprint,
            )

    gw_ws = getattr(gw, "WebSocket", None)
    if gw_ws is not None and callable(getattr(gw_ws, "connect", None)):
        gw_ws.connect = _wrap_ws_connect(
            gw_ws.connect,
            proxy_url=proxy_url,
            fingerprint=fingerprint,
        )

    if fingerprint:
        if hasattr(gw, "UA"):
            gw.UA = str(fingerprint["user_agent"])
        orig_headers = gw._hatch_headers
        if not getattr(orig_headers, "_muse_runtime_wrapped", False):

            @functools.wraps(orig_headers)
            def _wrapped_headers(*args: Any, **kwargs: Any) -> Any:
                res = orig_headers(*args, **kwargs)
                return _apply_fingerprint_headers(res, fingerprint)

            setattr(_wrapped_headers, "_muse_runtime_wrapped", True)
            gw._hatch_headers = _wrapped_headers


def main() -> int:
    extra_secrets: List[str] = []
    try:
        _strip_proxy_env()
        payload = _read_runtime_payload_from_fd()
        _strip_proxy_env()

        mode = str(payload.get("mode") or "cli").strip()
        if mode not in ("cli", "probe_egress"):
            raise _common.MuseSecurityError(f"UNSUPPORTED_RUNTIME_MODE: {mode!r}")

        egress_mode = str(payload.get("egress_mode") or "direct").strip().lower()
        if egress_mode not in _common.MUSE_EGRESS_MODES:
            raise _common.MuseSecurityError(f"UNSUPPORTED_EGRESS_MODE: {egress_mode!r}")

        raw_proxy = payload.get("proxy_url")
        proxy_url: Optional[str] = None
        if raw_proxy is not None and str(raw_proxy).strip():
            proxy_url, proxy_secrets = _common.validate_proxy_url(
                str(raw_proxy),
                local_only=(egress_mode == "local_proxy"),
            )
            extra_secrets.extend(proxy_secrets)
        elif mode == "cli" and egress_mode in ("proxy_bao", "local_proxy"):
            raise _common.MuseSecurityError(
                f"MISSING_RUNTIME_PROXY: egress_mode={egress_mode!r} requires a valid proxy_url"
            )

        fp_raw = payload.get("fingerprint")
        fingerprint = _common.normalize_fingerprint_config(fp_raw, allow_none=True)
        if fingerprint and fingerprint.get("timezone"):
            os.environ["TZ"] = str(fingerprint["timezone"])
            if hasattr(time, "tzset"):
                time.tzset()

        from curl_cffi import requests as cf_rq  # type: ignore[import-not-found]

        _verify_curl_cffi_compatibility(cf_rq, fingerprint)

        if mode == "probe_egress":
            probe_url = _common.validate_probe_url(str(payload.get("probe_url") or ""))
            timeout_sec = float(payload.get("timeout_sec") or 15.0)
            kwargs: Dict[str, Any] = {
                "timeout": timeout_sec,
                "verify": True,
            }
            if _has_explicit_param(cf_rq.request, "trust_env"):
                kwargs["trust_env"] = False
            if proxy_url:
                kwargs["proxy"] = proxy_url
            if fingerprint:
                kwargs["impersonate"] = str(fingerprint["impersonate"])
                kwargs["headers"] = _apply_fingerprint_headers({}, fingerprint)
            resp = cf_rq.get(probe_url, **kwargs)
            if int(resp.status_code) != 200:
                raise _common.MuseExecutionError(f"EGRESS_PROBE_HTTP_{resp.status_code}: probe failed")
            sys.stdout.write(str(resp.text or ""))
            return 0

        import muse_cli.cli as muse_cli_mod  # type: ignore[import-not-found]
        import muse_cli.gateway as muse_gw  # type: ignore[import-not-found]

        _verify_muse_gateway_compatibility(muse_gw, muse_cli_mod)
        _install_patches(cf_rq, muse_gw, proxy_url=proxy_url, fingerprint=fingerprint)

        expected_bin = str(payload.get("expected_bin") or "muse-cli")
        muse_args_raw = payload.get("muse_args")
        if not isinstance(muse_args_raw, list):
            raise _common.MuseSecurityError("INVALID_RUNTIME_ARGS: muse_args must be a list")
        muse_args = [str(a) for a in muse_args_raw]
        sys.argv = [expected_bin, *muse_args]
        rc = muse_cli_mod.main()
        return int(rc) if isinstance(rc, int) else 0
    except SystemExit as exc:
        code = exc.code
        if isinstance(code, int):
            return code
        if code is None:
            return 0
        sys.stderr.write(_common.scrub_muse_secrets(str(code), extra_secrets=extra_secrets) + "\n")
        return 1
    except Exception as exc:
        sys.stderr.write(_common.scrub_muse_secrets(str(exc), extra_secrets=extra_secrets) + "\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

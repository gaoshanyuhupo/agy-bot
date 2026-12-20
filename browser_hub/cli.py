"""Unified neutral CLI (`browser-hub`) covering browser, takeover, profile, egress, mcp, and doctor.

Pure Python 3.11+ standard library only.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from typing import Any, Sequence

from .adapters.camoufox import CamoufoxAdapter, CamoufoxError
from .adapters.egress_pool import EgressPoolAdapter, EgressPoolError
from .adapters.external_chromium import ExternalChromiumAdapter, ExternalChromiumError
from .config import BrowserHubConfig, ConfigSecurityError, load_config, load_local_token
from .mcp_server import BrowserHubMCPServer
from .sanitizer import (
    DEFAULT_TEXT_MAX_BYTES,
    redact_secrets_and_paths,
    reject_cli_token_args,
    resolve_screenshot_path,
)


def _add_json_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", dest="json_sub", action="store_true", default=False, help="Emit structured JSON")


def _add_engine_profile_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--engine", choices=["camoufox", "chromium", "external_chromium"], default=None)
    parser.add_argument("--profile", default=None)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="browser-hub", description="Neutral Browser Hub CLI & MCP Server")
    parser.add_argument("--json", dest="json_global", action="store_true", default=False, help="Emit structured JSON")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("status", help="Show browser session status")
    _add_engine_profile_args(sp)
    _add_json_arg(sp)

    sp = sub.add_parser("start", help="Start or reuse a browser session")
    _add_engine_profile_args(sp)
    sp.add_argument("--url", default=None)
    sp.add_argument("--ephemeral", action="store_true", default=False)
    sp.add_argument("--restart", action="store_true", default=False)
    sp.add_argument("--os", dest="os_name", choices=["windows", "macos", "linux"], default=None)
    sp.add_argument("--locale", default=None)
    sp.add_argument("--window", default=None)
    sp.add_argument("--proxy", default=None)
    sp.add_argument("--proxy-bao", dest="proxy_bao", default=None)
    sp.add_argument("--confirm-override", dest="confirm_override", action="store_true", default=False)
    sp.add_argument("--owner-id", dest="owner_id", default=None)
    sp.add_argument("--notify-channel", dest="notify_channel", choices=["telegram", "webui", "none"], default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("stop", help="Stop a running browser session")
    _add_engine_profile_args(sp)
    sp.add_argument("--force", action="store_true", default=False)
    _add_json_arg(sp)

    sp = sub.add_parser("open", help="Open a URL in the active browser")
    sp.add_argument("url")
    _add_engine_profile_args(sp)
    sp.add_argument("--wait-until", dest="wait_until", default="domcontentloaded")
    sp.add_argument("--timeout-ms", dest="timeout_ms", type=int, default=45000)
    _add_json_arg(sp)

    sp = sub.add_parser("snapshot", help="Capture sanitized page snapshot")
    _add_engine_profile_args(sp)
    sp.add_argument("--selector", default="body")
    sp.add_argument("--max-bytes", dest="max_bytes", type=int, default=DEFAULT_TEXT_MAX_BYTES)
    _add_json_arg(sp)

    sp = sub.add_parser("screenshot", help="Save page screenshot in controlled directory")
    _add_engine_profile_args(sp)
    sp.add_argument("--filename", default=None)
    sp.add_argument("--full-page", dest="full_page", action="store_true", default=False)
    _add_json_arg(sp)

    sp = sub.add_parser("set-input-files", help="Upload controlled local files to a file input or chooser")
    _add_engine_profile_args(sp)
    target = sp.add_mutually_exclusive_group(required=True)
    target.add_argument("--selector")
    target.add_argument("--chooser-id")
    target.add_argument("--trigger-selector")
    sp.add_argument("--session-gen", type=int, required=True)
    sp.add_argument("--owner-id")
    sp.add_argument("--bot")
    sp.add_argument("--user-id", type=int)
    sp.add_argument("--source", choices=["tg_cmd", "external_harness"])
    sp.add_argument("--timeout-ms", type=int)
    sp.add_argument("files", nargs="+")
    _add_json_arg(sp)

    sp = sub.add_parser("click", help="Click target selector or x,y coordinates")
    sp.add_argument("target")
    _add_engine_profile_args(sp)
    sp.add_argument("--timeout-ms", dest="timeout_ms", type=int, default=15000)
    sp.add_argument("--expected-screen-state", dest="expected_screen_state", default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("type", help="Type or fill text")
    sp.add_argument("text")
    _add_engine_profile_args(sp)
    sp.add_argument("--selector", default=None)
    sp.add_argument("--submit", action="store_true", default=False)
    sp.add_argument("--delay-ms", dest="delay_ms", type=int, default=20)
    sp.add_argument("--expected-screen-state", dest="expected_screen_state", default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("press", help="Press a keyboard key")
    sp.add_argument("key")
    _add_engine_profile_args(sp)
    sp.add_argument("--expected-screen-state", dest="expected_screen_state", default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("scroll", help="Scroll viewport")
    _add_engine_profile_args(sp)
    sp.add_argument("--dx", type=float, default=0.0)
    sp.add_argument("--dy", type=float, default=400.0)
    sp.add_argument("--x", type=float, default=None)
    sp.add_argument("--y", type=float, default=None)
    sp.add_argument("--expected-screen-state", dest="expected_screen_state", default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("tabs", help="Inspect or manage tabs")
    _add_engine_profile_args(sp)
    sp.add_argument("--action", choices=["list", "new", "switch", "close"], default="list")
    sp.add_argument("--tab-index", dest="tab_index", type=int, default=None)
    sp.add_argument("--url", default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("wait-human", help="Wait for human takeover handback (bounded)")
    _add_engine_profile_args(sp)
    sp.add_argument("--reason", default="")
    sp.add_argument("--timeout", dest="timeout_sec", type=float, default=120.0)
    sp.add_argument("--owner-id", dest="owner_id", default=None)
    sp.add_argument("--notify-channel", dest="notify_channel", choices=["telegram", "webui", "none"], default=None)
    _add_json_arg(sp)

    sp = sub.add_parser("takeover-status", help="Inspect current human takeover state")
    _add_json_arg(sp)

    sp = sub.add_parser("release-takeover", help="Release takeover with expected_takeover_gen CAS")
    sp.add_argument("--expected-takeover-gen", dest="expected_takeover_gen", type=int, required=True)
    sp.add_argument("--reason", default="")
    sp.add_argument("--instruction", default=None)
    _add_json_arg(sp)

    # Profile subcommands
    sp_prof = sub.add_parser("profile", help="Manage browser profiles")
    prof_sub = sp_prof.add_subparsers(dest="profile_cmd", required=True)

    sp = prof_sub.add_parser("list", help="List profiles")
    sp.add_argument("--engine", choices=["camoufox", "chromium", "external_chromium"], default=None)
    _add_json_arg(sp)

    sp = prof_sub.add_parser("create", help="Create or update a profile")
    sp.add_argument("name")
    sp.add_argument("--engine", choices=["camoufox", "chromium", "external_chromium"], default=None)
    sp.add_argument("--allow-google", dest="allow_google", action="store_true", default=False)
    sp.add_argument("--account", default=None)
    sp.add_argument("--os", dest="os_name", choices=["windows", "macos", "linux"], default=None)
    sp.add_argument("--locale", default=None)
    sp.add_argument("--lang", default=None)
    sp.add_argument("--tz", default=None)
    sp.add_argument("--window", default=None)
    sp.add_argument("--user-agent", dest="user_agent", default=None)
    sp.add_argument("--proxy", default=None)
    sp.add_argument("--proxy-bao", dest="proxy_bao", default=None)
    sp.add_argument("--proxy-bypass", dest="proxy_bypass", default=None)
    sp.add_argument("--ephemeral", action="store_true", default=False)
    sp.add_argument("--overwrite", action="store_true", default=False)
    sp.add_argument(
        "--confirm-google-profile-change",
        dest="confirm_google_profile_change",
        action="store_true",
        default=None,
    )
    _add_json_arg(sp)

    sp = prof_sub.add_parser("delete", help="Delete a secondary profile")
    sp.add_argument("name")
    sp.add_argument("--engine", choices=["camoufox", "chromium", "external_chromium"], default=None)
    sp.add_argument("--purge-data", dest="purge_data", action="store_true", default=False)
    _add_json_arg(sp)

    # Egress subcommands
    sp_eg = sub.add_parser("egress", help="Manage egress pool nodes")
    eg_sub = sp_eg.add_subparsers(dest="egress_cmd", required=True)

    sp = eg_sub.add_parser("list", help="List egress pool nodes and slot counts")
    sp.add_argument("--all", dest="include_all", action="store_true", default=False)
    _add_json_arg(sp)

    sp = eg_sub.add_parser("draw", help="Draw and verify clean residential egress node(s)")
    sp.add_argument("--country", default="US")
    sp.add_argument("--want", type=int, default=1)
    sp.add_argument("--max-tries", dest="max_tries", type=int, default=8)
    sp.add_argument("--tiers", default="1,2,3")
    sp.add_argument("--min-mbps", dest="min_mbps", type=float, default=0.5)
    sp.add_argument("--exclude-tiers", dest="exclude_tiers", default="12,13,14")
    _add_json_arg(sp)

    sp = eg_sub.add_parser("verify", help="Verify egress node(s)")
    sp.add_argument("names", nargs="+")
    sp.add_argument("--country", default="US")
    sp.add_argument("--min-mbps", dest="min_mbps", type=float, default=0.5)
    _add_json_arg(sp)

    sp = eg_sub.add_parser("attach", help="Attach an egress node to a browser profile")
    sp.add_argument("name")
    sp.add_argument("--profile", required=True)
    sp.add_argument("--engine", choices=["chromium", "external_chromium", "camoufox"], default="chromium")
    sp.add_argument("--via-local-bridge", dest="via_local_bridge", action="store_true", default=False)
    sp.add_argument("--os", dest="os_name", choices=["windows", "macos", "linux"], default=None)
    sp.add_argument("--locale", default=None)
    sp.add_argument("--tz", default=None)
    sp.add_argument("--window", default=None)
    sp.add_argument("--account", default=None)
    sp.add_argument("--persistent", action="store_true", default=False)
    _add_json_arg(sp)

    sp = eg_sub.add_parser("rm", help="Remove egress node(s)")
    sp.add_argument("names", nargs="+")
    _add_json_arg(sp)

    sp = eg_sub.add_parser("prune", help="Prune stale remote proxies and local bridges")
    sp.add_argument("--dry-run", dest="dry_run", action="store_true", default=False)
    _add_json_arg(sp)

    # MCP & Doctor
    sub.add_parser("mcp", help="Run stdio JSON-RPC 2.0 MCP Server")

    sp = sub.add_parser("doctor", help="Check Browser Hub configuration, permissions, and backend availability")
    _add_json_arg(sp)

    return parser


def run_doctor(
    config: BrowserHubConfig,
    *,
    camoufox: CamoufoxAdapter | None = None,
    chromium: ExternalChromiumAdapter | None = None,
    egress: EgressPoolAdapter | None = None,
) -> dict[str, Any]:
    cf = camoufox if camoufox is not None else CamoufoxAdapter(config)
    cr = chromium if chromium is not None else ExternalChromiumAdapter(config)
    eg = egress if egress is not None else EgressPoolAdapter(config)

    checks: dict[str, Any] = {}

    # 1. Config check
    checks["config"] = {
        "ok": True,
        "hub_url": config.hub_url,
        "allow_remote_hub": config.allow_remote_hub,
        "default_engine": config.normalized_default_engine(),
        "default_profile": config.default_profile,
        "owner_id": config.owner_id,
        "notify_channel": config.notify_channel,
        "config_file_loaded": config.config_file is not None,
    }

    # 2. Token check (never exposes token content)
    try:
        tok = load_local_token(config)
        checks["local_token"] = {"ok": bool(tok), "present": True}
    except Exception as exc:
        checks["local_token"] = {
            "ok": False,
            "present": False,
            "error": redact_secrets_and_paths(str(exc)),
        }

    # 3. Hub reachability check
    try:
        st = cf.status()
        checks["camoufox_hub"] = {
            "ok": True,
            "running": bool(st.get("running", False)),
            "engine_mode": st.get("engine_mode", "idle"),
            "profile": st.get("profile"),
            "takeover": bool(st.get("takeover", False)),
        }
    except Exception as exc:
        checks["camoufox_hub"] = {
            "ok": False,
            "error": redact_secrets_and_paths(str(exc)),
        }

    # 4. External Chromium CLI availability
    checks["external_chromium"] = {
        "available": cr.is_available(),
        "configured": bool(config.external_chromium_cli),
    }

    # 5. Egress pool CLI availability
    checks["egress_pool"] = {
        "available": eg.is_available(),
        "configured": bool(config.egress_pool_cli),
    }

    # 6. Screenshot dir check
    try:
        probe = resolve_screenshot_path(config.screenshot_dir, "doctor-check.png")
        st_dir = os.lstat(probe.parent)
        checks["screenshot_dir"] = {
            "ok": True,
            "mode": oct(stat.S_IMODE(st_dir.st_mode)),
        }
    except Exception as exc:
        checks["screenshot_dir"] = {
            "ok": False,
            "error": redact_secrets_and_paths(str(exc)),
        }

    overall_ok = bool(
        checks["config"]["ok"]
        and checks["local_token"]["ok"]
        and checks["camoufox_hub"]["ok"]
        and checks["screenshot_dir"]["ok"]
    )
    return {"ok": overall_ok, "checks": checks}


def _emit(payload: dict[str, Any], *, as_json: bool, stream: Any = None) -> None:
    out = sys.stdout if stream is None else stream
    if as_json:
        out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    out.flush()


def main(
    argv: Sequence[str] | None = None,
    *,
    config: BrowserHubConfig | None = None,
    server: BrowserHubMCPServer | None = None,
) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        reject_cli_token_args(raw_argv)
    except ValueError as exc:
        sys.stderr.write(f"ERROR: {redact_secrets_and_paths(str(exc))}\n")
        return 2

    parser = build_parser()
    args = parser.parse_args(raw_argv)
    as_json = bool(getattr(args, "json_global", False) or getattr(args, "json_sub", False))

    try:
        cfg = config if config is not None else load_config()
    except (ValueError, PermissionError, ConfigSecurityError) as exc:
        err = {"ok": False, "code": "CONFIG_ERROR", "error": redact_secrets_and_paths(str(exc))}
        _emit(err, as_json=as_json, stream=sys.stdout if as_json else sys.stderr)
        return 2

    if args.cmd == "mcp":
        mcp_srv = server if server is not None else BrowserHubMCPServer(cfg)
        return mcp_srv.serve_stdio()

    mcp_srv = server if server is not None else BrowserHubMCPServer(cfg)
    try:
        if args.cmd == "doctor":
            res = run_doctor(cfg, camoufox=mcp_srv.camoufox, chromium=mcp_srv.chromium, egress=mcp_srv.egress)
            _emit(res, as_json=as_json)
            return 0 if res.get("ok") else 1

        tool_name, tool_args = _map_cli_to_tool(args)
        clean_tool_args = {k: v for k, v in tool_args.items() if v is not None}
        res = mcp_srv.call_tool(tool_name, clean_tool_args)
        _emit(res, as_json=as_json)
        return 0 if res.get("ok", True) else 1
    except (CamoufoxError, ExternalChromiumError, EgressPoolError, ConfigSecurityError, PermissionError, ValueError, FileNotFoundError) as exc:
        err_payload = {
            "ok": False,
            "code": getattr(exc, "code", type(exc).__name__.upper()),
            "error": redact_secrets_and_paths(str(exc)),
        }
        if hasattr(exc, "available"):
            err_payload["available"] = bool(getattr(exc, "available"))
        cur_ss = getattr(exc, "current_screen_state", None)
        if cur_ss is None and isinstance(getattr(exc, "data", None), dict):
            cur_ss = exc.data.get("current_screen_state")
        if isinstance(cur_ss, str) and cur_ss:
            err_payload["current_screen_state"] = cur_ss
        _emit(err_payload, as_json=as_json, stream=sys.stdout if as_json else sys.stderr)
        return 1
    finally:
        if server is None:
            mcp_srv.close()


def _map_cli_to_tool(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    cmd = args.cmd
    if cmd == "status":
        return "browser_status", {"engine": args.engine, "profile": args.profile}
    if cmd == "start":
        return "browser_start", {
            "engine": args.engine,
            "profile": args.profile,
            "url": args.url,
            "ephemeral": args.ephemeral,
            "restart": args.restart,
            "os": args.os_name,
            "locale": args.locale,
            "window": args.window,
            "proxy": args.proxy,
            "proxy_bao": args.proxy_bao,
            "confirm_override": args.confirm_override,
            "owner_id": args.owner_id,
            "notify_channel": args.notify_channel,
        }
    if cmd == "stop":
        return "browser_stop", {"engine": args.engine, "profile": args.profile, "force": args.force}
    if cmd == "open":
        return "browser_open", {
            "url": args.url,
            "engine": args.engine,
            "profile": args.profile,
            "wait_until": args.wait_until,
            "timeout_ms": args.timeout_ms,
        }
    if cmd == "snapshot":
        return "browser_snapshot", {
            "engine": args.engine,
            "profile": args.profile,
            "selector": args.selector,
            "max_bytes": args.max_bytes,
        }
    if cmd == "screenshot":
        return "browser_screenshot", {
            "engine": args.engine,
            "profile": args.profile,
            "filename": args.filename,
            "full_page": args.full_page,
        }
    if cmd == "set-input-files":
        return "browser_set_input_files", {
            key: getattr(args, key) for key in (
                "engine", "profile", "selector", "chooser_id", "trigger_selector",
                "session_gen", "owner_id", "bot", "user_id", "source", "timeout_ms", "files",
            )
        }
    if cmd == "click":
        return "browser_click", {
            "target": args.target,
            "engine": args.engine,
            "profile": args.profile,
            "timeout_ms": args.timeout_ms,
            "expected_screen_state": args.expected_screen_state,
        }
    if cmd == "type":
        return "browser_type", {
            "text": args.text,
            "selector": args.selector,
            "submit": args.submit,
            "delay_ms": args.delay_ms,
            "engine": args.engine,
            "profile": args.profile,
            "expected_screen_state": args.expected_screen_state,
        }
    if cmd == "press":
        return "browser_press", {
            "key": args.key,
            "engine": args.engine,
            "profile": args.profile,
            "expected_screen_state": args.expected_screen_state,
        }
    if cmd == "scroll":
        return "browser_scroll", {
            "engine": args.engine,
            "profile": args.profile,
            "dx": args.dx,
            "dy": args.dy,
            "x": args.x,
            "y": args.y,
            "expected_screen_state": args.expected_screen_state,
        }
    if cmd == "tabs":
        return "browser_tabs", {
            "engine": args.engine,
            "profile": args.profile,
            "action": args.action,
            "tab_index": args.tab_index,
            "url": args.url,
        }
    if cmd == "wait-human":
        return "browser_wait_human", {
            "engine": args.engine,
            "profile": args.profile,
            "reason": args.reason,
            "timeout_sec": args.timeout_sec,
            "owner_id": args.owner_id,
            "notify_channel": args.notify_channel,
        }
    if cmd == "takeover-status":
        return "browser_takeover_status", {}
    if cmd == "release-takeover":
        return "browser_release_takeover", {
            "expected_takeover_gen": args.expected_takeover_gen,
            "reason": args.reason,
            "instruction": args.instruction,
        }
    if cmd == "profile":
        pcmd = args.profile_cmd
        if pcmd == "list":
            return "browser_profile_list", {"engine": args.engine}
        if pcmd == "create":
            return "browser_profile_create", {
                "name": args.name,
                "engine": args.engine,
                "allow_google": args.allow_google,
                "account": args.account,
                "os": args.os_name,
                "locale": args.locale,
                "lang": args.lang,
                "tz": args.tz,
                "window": args.window,
                "user_agent": args.user_agent,
                "proxy": args.proxy,
                "proxy_bao": args.proxy_bao,
                "proxy_bypass": args.proxy_bypass,
                "ephemeral": args.ephemeral,
                "overwrite": args.overwrite,
                "confirm_google_profile_change": args.confirm_google_profile_change,
            }
        if pcmd == "delete":
            return "browser_profile_delete", {
                "name": args.name,
                "engine": args.engine,
                "purge_data": args.purge_data,
            }
    if cmd == "egress":
        ecmd = args.egress_cmd
        if ecmd == "list":
            return "egress_list", {"include_all": args.include_all}
        if ecmd == "draw":
            return "egress_draw", {
                "country": args.country,
                "want": args.want,
                "max_tries": args.max_tries,
                "tiers": args.tiers,
                "min_mbps": args.min_mbps,
                "exclude_tiers": args.exclude_tiers,
            }
        if ecmd == "verify":
            return "egress_verify", {
                "names": args.names,
                "country": args.country,
                "min_mbps": args.min_mbps,
            }
        if ecmd == "attach":
            return "egress_attach", {
                "name": args.name,
                "profile": args.profile,
                "engine": args.engine,
                "via_local_bridge": args.via_local_bridge,
                "os": args.os_name,
                "locale": args.locale,
                "tz": args.tz,
                "window": args.window,
                "account": args.account,
                "persistent": args.persistent,
            }
        if ecmd == "rm":
            return "egress_rm", {"names": args.names}
        if ecmd == "prune":
            return "egress_prune", {"dry_run": args.dry_run}

    raise ValueError(f"Unknown CLI command: {cmd!r}")


if __name__ == "__main__":
    raise SystemExit(main())

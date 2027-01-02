#!/usr/bin/env python3
"""Prod-Release verification suite for `live-browser attach-cdp` external harness ownership,
T2 anti-spoofing, strict pre-flight validation, notify-channel semantics, JSON output boundary,
and end-to-end ExternalChromiumAdapter <-> real LiveBrowserHub takeover loop (C1-C7).
"""

from __future__ import annotations

import asyncio
import contextlib
import http.server
import io
import json
import os
from pathlib import Path
import socketserver
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parents[1]
LIVE_SCRIPTS_DIR = REPO_ROOT / ".agents" / "skills" / "live-browser" / "scripts"
for _p in (REPO_ROOT, LIVE_SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import cdp_live_bridge as cdp_bridge  # noqa: E402
import live_browser_ctl as ctl  # noqa: E402
import live_browser_server as srv  # noqa: E402
from browser_hub.adapters.camoufox import CamoufoxAdapter  # noqa: E402
from browser_hub.adapters.external_chromium import ExternalChromiumAdapter  # noqa: E402
from browser_hub.config import BrowserHubConfig, build_clean_subprocess_env  # noqa: E402

_MODULE_BUS_TMP: tempfile.TemporaryDirectory[str] | None = None
_MODULE_BUS_DIR: str | None = None
_ORIG_MODULE_BUS_DIR: str | None = None
_ORIG_MODULE_BUS_DEFAULT_DIR: str | None = None


def setUpModule() -> None:
    global _MODULE_BUS_TMP, _MODULE_BUS_DIR, _ORIG_MODULE_BUS_DIR, _ORIG_MODULE_BUS_DEFAULT_DIR
    _ORIG_MODULE_BUS_DIR = os.environ.get("AGY_BOT_BUS_DIR")
    _ORIG_MODULE_BUS_DEFAULT_DIR = os.environ.get("AGY_BOT_BUS_DEFAULT_DIR")
    _MODULE_BUS_TMP = tempfile.TemporaryDirectory(prefix="agy_lb_cdp_bus_")
    bus_dir = Path(_MODULE_BUS_TMP.name) / "bot_bus"
    bus_dir.mkdir(parents=True, exist_ok=True)
    _MODULE_BUS_DIR = str(bus_dir)
    os.environ["AGY_BOT_BUS_DIR"] = _MODULE_BUS_DIR
    os.environ["AGY_BOT_BUS_DEFAULT_DIR"] = _MODULE_BUS_DIR


def tearDownModule() -> None:
    global _MODULE_BUS_TMP, _MODULE_BUS_DIR, _ORIG_MODULE_BUS_DIR, _ORIG_MODULE_BUS_DEFAULT_DIR
    if _ORIG_MODULE_BUS_DIR is None:
        os.environ.pop("AGY_BOT_BUS_DIR", None)
    else:
        os.environ["AGY_BOT_BUS_DIR"] = _ORIG_MODULE_BUS_DIR
    if _ORIG_MODULE_BUS_DEFAULT_DIR is None:
        os.environ.pop("AGY_BOT_BUS_DEFAULT_DIR", None)
    else:
        os.environ["AGY_BOT_BUS_DEFAULT_DIR"] = _ORIG_MODULE_BUS_DEFAULT_DIR
    _ORIG_MODULE_BUS_DIR = None
    _ORIG_MODULE_BUS_DEFAULT_DIR = None
    _MODULE_BUS_DIR = None
    if _MODULE_BUS_TMP is not None:
        _MODULE_BUS_TMP.cleanup()
        _MODULE_BUS_TMP = None


# Dynamic synthetic IDs & non-literal secret values (never match secret patterns)
ADMIN_UID_A = 100000 + 211
ADMIN_UID_B = 100000 + 212
VIEWER_UID = 100000 + 213
REVOKED_UID = 100000 + 214
BOT_ID_A = 5000000 + 201
BOT_ID_B = 5000000 + 202
SYNTH_BOT_TOKEN = f"{BOT_ID_A}:" + "AA" + ("x" * 33)
SYNTH_BOT_TOKEN_MAIN = f"{BOT_ID_B}:" + "AA" + ("y" * 33)
LOCAL_TOKEN = "local-" + "harness-test-tok"


def _make_multi_bot_multi_admin_auth_ctx() -> tuple:
    return (
        {"main": SYNTH_BOT_TOKEN_MAIN, "sg": SYNTH_BOT_TOKEN},
        {str(BOT_ID_B): "main", str(BOT_ID_A): "sg"},
        {ADMIN_UID_A, ADMIN_UID_B, VIEWER_UID},
        {
            "main": {ADMIN_UID_A, ADMIN_UID_B},
            "sg": {ADMIN_UID_A, ADMIN_UID_B, VIEWER_UID},
        },
        {
            "main": {ADMIN_UID_A: "admin", ADMIN_UID_B: "admin"},
            "sg": {ADMIN_UID_A: "admin", ADMIN_UID_B: "admin", VIEWER_UID: "viewer"},
        },
    )


def _make_single_bot_multi_admin_auth_ctx() -> tuple:
    return (
        {"sg": SYNTH_BOT_TOKEN},
        {str(BOT_ID_A): "sg"},
        {ADMIN_UID_A, ADMIN_UID_B, VIEWER_UID},
        {"sg": {ADMIN_UID_A, ADMIN_UID_B, VIEWER_UID}},
        {"sg": {ADMIN_UID_A: "admin", ADMIN_UID_B: "admin", VIEWER_UID: "viewer"}},
    )
FORBIDDEN_HARNESS_KEYS = frozenset(
    {
        "bot",
        "bot_id",
        "owner_bot",
        "owner_bot_id",
        "user_id",
        "chat_id",
        "chat_scope",
        "source",
        "from_card",
        "message_id",
    }
)


def _make_clean_env() -> dict[str, str]:
    base = build_clean_subprocess_env()
    for k in list(base.keys()):
        if k.startswith("AGY_") or k in (
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
            "_AGY_LIVE_BROWSER_REEXEC",
        ):
            base.pop(k, None)
    if _MODULE_BUS_DIR:
        base["AGY_BOT_BUS_DIR"] = _MODULE_BUS_DIR
    return base


class _MockCDPPage:
    def __init__(self, url: str = "https://example.com/start", title: str = "Example Start") -> None:
        self.url = url
        self._title = title
        self.viewport_size = {"width": 1280, "height": 800}
        self._closed = False
        self.mouse = types.SimpleNamespace(
            move=lambda *_a, **_kw: None,
            down=lambda *_a, **_kw: None,
            up=lambda *_a, **_kw: None,
            click=lambda *_a, **_kw: None,
            dblclick=lambda *_a, **_kw: None,
            wheel=lambda *_a, **_kw: None,
        )
        self.keyboard = types.SimpleNamespace(
            type=lambda *_a, **_kw: None,
            insert_text=lambda *_a, **_kw: None,
            press=lambda *_a, **_kw: None,
        )

    def is_closed(self) -> bool:
        return self._closed

    def title(self) -> str:
        return self._title

    def screenshot(self, **_kw: object) -> bytes:
        return b"\xff\xd8\xff\xe0MOCKJPEG\xff\xd9"

    def goto(self, target_url: str, **_kw: object) -> None:
        self.url = target_url

    def evaluate(self, *_a: object, **_kw: object) -> object:
        return {"w": 1280, "h": 800}


class _MockCDPContext:
    def __init__(self, pages: list[_MockCDPPage]) -> None:
        self.pages = pages


class _MockCDPBrowser:
    def __init__(self, contexts: list[_MockCDPContext]) -> None:
        self.contexts = contexts
        self.close_calls = 0

    def is_connected(self) -> bool:
        return True

    def close(self) -> None:
        self.close_calls += 1


class _MockPlaywright:
    def __init__(self) -> None:
        self.stop_calls = 0

    def stop(self) -> None:
        self.stop_calls += 1


class _MockHTTPResponse:
    def __init__(self, status_code: int = 200, body: dict | None = None) -> None:
        self.status_code = status_code
        self._body = {} if body is None else body

    def json(self) -> dict:
        return dict(self._body)

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class _RecordingHubSession:
    """In-memory mock session recording every HTTP request (method, path, query params, json body)."""

    def __init__(self) -> None:
        self.trust_env = False
        self.records: list[dict] = []
        self.takeover = False
        self.session_gen = 7
        self.takeover_gen = 1
        self.lease_id = "lease-harness-01"
        self.push_count = 0
        self.release_takeover_on_push: int | None = None
        self.pending_cmds: list[dict] = []

    def get(self, url: str, **kwargs: object) -> _MockHTTPResponse:
        parsed = urllib.parse.urlsplit(url)
        qparams = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
        extra_params = kwargs.get("params")
        if isinstance(extra_params, dict):
            qparams.update(extra_params)
        self.records.append({"method": "GET", "path": parsed.path, "query": qparams, "json": None})
        if parsed.path == "/healthz":
            return _MockHTTPResponse(200, {"ok": True})
        return _MockHTTPResponse(200, {"ok": True})

    def post(self, url: str, **kwargs: object) -> _MockHTTPResponse:
        parsed = urllib.parse.urlsplit(url)
        qparams = {k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()}
        body = kwargs.get("json")
        self.records.append(
            {
                "method": "POST",
                "path": parsed.path,
                "query": qparams,
                "json": dict(body) if isinstance(body, dict) else body,
            }
        )
        if parsed.path == "/internal/sync/start":
            return _MockHTTPResponse(
                200,
                {
                    "ok": True,
                    "session_gen": self.session_gen,
                    "takeover_gen": self.takeover_gen,
                    "sync_lease_id": self.lease_id,
                    "takeover": self.takeover,
                    "owner_kind": (body or {}).get("owner_kind") if isinstance(body, dict) else "agy_bot",
                    "owner_id": (body or {}).get("owner_id") if isinstance(body, dict) else None,
                    "takeover_notify_channel": (body or {}).get("takeover_notify_channel")
                    if isinstance(body, dict)
                    else "telegram",
                },
            )
        if parsed.path == "/internal/sync/push":
            self.push_count += 1
            if self.release_takeover_on_push is not None and self.push_count >= self.release_takeover_on_push:
                self.takeover = False
            cmds = list(self.pending_cmds)
            self.pending_cmds.clear()
            return _MockHTTPResponse(
                200,
                {
                    "ok": True,
                    "session_gen": self.session_gen,
                    "sync_lease_id": self.lease_id,
                    "takeover": self.takeover,
                    "takeover_gen": self.takeover_gen,
                    "commands": cmds,
                },
            )
        if parsed.path == "/internal/config":
            if isinstance(body, dict) and "takeover" in body:
                self.takeover = bool(body["takeover"])
                self.takeover_gen += 1
            return _MockHTTPResponse(
                200,
                {
                    "ok": True,
                    "session_gen": self.session_gen,
                    "takeover_gen": self.takeover_gen,
                    "takeover": self.takeover,
                    "card_sent": True if (isinstance(body, dict) and body.get("ensure_card")) else None,
                },
            )
        if parsed.path in ("/internal/sync/stop", "/internal/sync/toast", "/internal/sync/clipboard"):
            return _MockHTTPResponse(200, {"ok": True})
        return _MockHTTPResponse(404, {"ok": False})


_REAL_LIVE_BROWSER_CLIENT_CLS = ctl.LiveBrowserClient


def _make_mock_client(sess: _RecordingHubSession, *, bot: str | None = "main") -> ctl.LiveBrowserClient:
    cli = _REAL_LIVE_BROWSER_CLIENT_CLS.__new__(_REAL_LIVE_BROWSER_CLIENT_CLS)
    cli.base_url = "http://127.0.0.1:18795"
    cli.token = LOCAL_TOKEN
    cli.bot = bot
    cli._owner_kind = None
    cli._env = None
    cli._explicit_user_id = None
    cli._explicit_chat_id = None
    cli.session = sess  # type: ignore[assignment]
    return cli


class _RealLiveBrowserHubHTTPServer:
    """Pure-stdlib loopback HTTP wrapper invoking the REAL `live_browser_server.py` async handlers.

    Works identically under both system `python3` (no `aiohttp` required) and `camoufox-env/bin/python3`,
    never launching any real browser or making external Telegram API calls.
    """

    def __init__(
        self,
        *,
        token: str,
        browser_hub_cfg: dict | None,
        auth_ctx: tuple | None = None,
    ) -> None:
        self.token = token
        self.browser_hub_cfg = dict(browser_hub_cfg) if isinstance(browser_hub_cfg, dict) else None
        self.loop = asyncio.new_event_loop()
        self.loop_thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.loop_thread.start()

        self.hub = srv.LiveBrowserHub({"host": "127.0.0.1", "port": 0, "public_url": "https://live.example.com"}, token)
        self.card_calls: list[tuple[str, int | None]] = []

        async def _fake_ensure_card(bot_key: str, force_new: bool = False, preferred_user_id: int | None = None):
            self.card_calls.append((bot_key, preferred_user_id))
            if not self.hub._has_verified_session_owner():
                self.hub.tg.last_card_error = "会话未绑定管理员私聊归属，无法发送 Telegram 实况卡片"
                return None
            chat_id = srv._resolve_private_chat_id(bot_key, preferred_user_id=preferred_user_id)
            if not chat_id or chat_id <= 0 or srv._check_live_user_role(bot_key, chat_id) != "admin":
                self.hub.tg.last_card_error = "未找到已授权的管理员私聊目标"
                return None
            if not self.hub.tg._matches_session_owner(bot_key, chat_id):
                self.hub.tg.last_card_error = "目标私聊与当前会话归属者不匹配"
                return None
            self.hub.tg.cards[(bot_key, chat_id)] = {
                "message_id": 9001,
                "session_gen": self.hub.session_gen,
                "ts": time.time(),
            }
            return 9001

        async def _fake_retire_cards(*_a: object, **_kw: object) -> None:
            return None

        self.hub.tg.ensure_card = _fake_ensure_card  # type: ignore[method-assign]
        self.hub.tg.retire_cards = _fake_retire_cards  # type: ignore[method-assign]

        self._auth_ctx = auth_ctx if auth_ctx is not None else _make_multi_bot_multi_admin_auth_ctx()
        self._fake_web = types.SimpleNamespace(
            json_response=lambda data, status=200: types.SimpleNamespace(
                status=status,
                body=json.dumps(data, ensure_ascii=False).encode("utf-8"),
            ),
            HTTPForbidden=lambda text="Forbidden": PermissionError(text),
            HTTPUnauthorized=lambda text="Unauthorized": PermissionError(text),
        )
        self._stack = contextlib.ExitStack()
        self._stack.enter_context(mock.patch.object(srv, "web", self._fake_web))
        self._stack.enter_context(mock.patch.object(srv, "_load_auth_context", return_value=self._auth_ctx))
        self._stack.enter_context(
            mock.patch.object(
                srv,
                "load_browser_hub_config",
                side_effect=lambda *_a, **_kw: (
                    dict(self.browser_hub_cfg) if isinstance(self.browser_hub_cfg, dict) else None
                ),
            )
        )

        outer = self

        class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt: str, *_args: object) -> None:
                return None

            def _dispatch(self, method: str) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                path = parsed.path
                query = {
                    k: v[-1] for k, v in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
                }
                cl = int(self.headers.get("Content-Length") or "0")
                raw_body = self.rfile.read(cl) if cl > 0 else b""

                if method == "GET" and path == "/healthz":
                    payload = json.dumps({"ok": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                async def _read_bytes() -> bytes:
                    return raw_body

                async def _read_json() -> object:
                    return json.loads(raw_body.decode("utf-8")) if raw_body else {}

                req_headers = {k: v for k, v in self.headers.items()}
                fake_req = types.SimpleNamespace(
                    app={"hub": outer.hub},
                    headers=req_headers,
                    remote="127.0.0.1",
                    query=query,
                    read=_read_bytes,
                    json=_read_json,
                    content_length=len(raw_body),
                )

                route_map = {
                    ("GET", "/internal/status"): srv.internal_status,
                    ("POST", "/internal/sync/start"): srv.internal_sync_start,
                    ("POST", "/internal/sync/push"): srv.internal_sync_push,
                    ("POST", "/internal/sync/stop"): srv.internal_sync_stop,
                    ("POST", "/internal/sync/toast"): srv.internal_sync_toast,
                    ("POST", "/internal/sync/clipboard"): srv.internal_sync_clipboard,
                    ("POST", "/internal/config"): srv.internal_config,
                    ("POST", "/internal/wait-human"): srv.internal_wait_human,
                    ("POST", "/internal/takeover"): srv.internal_takeover,
                }
                handler_fn = route_map.get((method, path))
                if handler_fn is None:
                    payload = json.dumps({"ok": False, "error": f"Not found: {method} {path}"}).encode("utf-8")
                    self.send_response(404)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return

                fut = asyncio.run_coroutine_threadsafe(handler_fn(fake_req), outer.loop)  # type: ignore[arg-type]
                try:
                    resp = fut.result(timeout=30.0)
                    status = int(getattr(resp, "status", 200))
                    body_bytes = getattr(resp, "body", b"{}")
                except PermissionError as exc:
                    status = 403
                    body_bytes = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
                except Exception as exc:
                    status = 500
                    body_bytes = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")

                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body_bytes)))
                self.end_headers()
                self.wfile.write(body_bytes)

            def do_GET(self) -> None:
                self._dispatch("GET")

            def do_POST(self) -> None:
                self._dispatch("POST")

        self.httpd = _ThreadedHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = int(self.httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.http_thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.http_thread.start()

    def close(self) -> None:
        try:
            self.httpd.shutdown()
            self.httpd.server_close()
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.loop_thread.join(timeout=3.0)
            self.loop.close()
            self._stack.close()


class TestAttachCdpExternalHarnessContract(unittest.TestCase):
    """Comprehensive Prod-Release tests mapping directly to Shift-Left QA contract C1-C7."""

    def test_c1_external_harness_t2_anti_spoofing_fail_closed(self) -> None:
        """C1: --owner-kind external_harness rejects --bot, --user-id, or any non-empty AGY_TG_* / ambient TG env
        at pre-flight with non-zero rc, 0 re-exec, 0 HTTP, 0 CDP calls, and zero secret echo."""
        cdp_url = "ws://127.0.0.1:19222/devtools/browser/c1-test"
        clean_env = _make_clean_env()

        # 1. Explicit --bot (including --bot auto / --bot "" / --bot sg / --bot main) & --user-id
        bad_cli_cases = [
            ["--bot", "sg", "attach-cdp", "--cdp-url", cdp_url, "--watch", "--owner-kind", "external_harness", "--json"],
            ["--bot", "main", "attach-cdp", "--cdp-url", cdp_url, "--watch", "--owner-kind", "external_harness", "--json"],
            ["--bot", "auto", "attach-cdp", "--cdp-url", cdp_url, "--watch", "--owner-kind", "external_harness", "--json"],
            ["--bot", "", "attach-cdp", "--cdp-url", cdp_url, "--watch", "--owner-kind", "external_harness", "--json"],
            [
                "--user-id",
                str(ADMIN_UID_A),
                "attach-cdp",
                "--cdp-url",
                cdp_url,
                "--watch",
                "--owner-kind",
                "external_harness",
                "--json",
            ],
        ]
        for argv in bad_cli_cases:
            with self.subTest(argv=argv):
                reexec_calls: list[object] = []
                bridge_calls: list[object] = []
                stdout_buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, clean_env, clear=True),
                    mock.patch.object(
                        cdp_bridge,
                        "maybe_reexec_into_playwright_python",
                        side_effect=lambda *a, **kw: reexec_calls.append((a, kw)),
                    ),
                    mock.patch.object(
                        cdp_bridge,
                        "run_cdp_live_bridge",
                        side_effect=lambda *a, **kw: bridge_calls.append((a, kw)),
                    ),
                    contextlib.redirect_stdout(stdout_buf),
                ):
                    rc = ctl.main(argv)
                self.assertNotEqual(0, rc)
                self.assertEqual([], reexec_calls, "Must fail before re-exec")
                self.assertEqual([], bridge_calls, "Must fail before HTTP/CDP bridge")
                parsed = json.loads(stdout_buf.getvalue())
                self.assertFalse(parsed["ok"])
                self.assertIn("Anti-Spoofing", parsed["error"])

        # 2. Any non-empty AGY_TG_* or ambient TG identity env var -> fail closed with 0 re-exec / 0 HTTP / 0 CDP
        tg_env_cases = [
            ("AGY_TG_BOT_TOKEN", SYNTH_BOT_TOKEN),
            ("AGY_TG_ENV_FILE", "/etc/example/.env.sg"),
            ("AGY_TG_ALLOWED_CHATS", str(ADMIN_UID_A)),
            ("AGY_TG_CHAT_ID", str(ADMIN_UID_A)),
            ("AGY_TG_USER_ID", str(ADMIN_UID_A)),
            ("AGY_TG_BOT", "sg"),
            ("AGY_TG_BOT_KEY", "main"),
            ("AGY_TG_CHAT_SCOPE", "private"),
            ("AGY_TG_CUSTOM_FLAG", "1"),
            ("AGY_LIVE_USER_ID", str(ADMIN_UID_A)),
            ("AGY_BOT_CHAT_ID", str(ADMIN_UID_A)),
            ("AGY_BOT_HANDLE", "test_bot"),
            ("AGY_BOT_CHAT_SCOPE", "group"),
            ("AGY_CHAT_SCOPE", "private"),
        ]
        for env_k, env_v in tg_env_cases:
            with self.subTest(env_key=env_k):
                polluted_env = {**clean_env, env_k: env_v}
                reexec_calls = []
                connect_calls: list[object] = []
                http_calls: list[object] = []
                stdout_buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, polluted_env, clear=True),
                    mock.patch.object(
                        cdp_bridge,
                        "maybe_reexec_into_playwright_python",
                        side_effect=lambda *a, **kw: reexec_calls.append((a, kw)),
                    ),
                    mock.patch.object(
                        cdp_bridge,
                        "run_cdp_live_bridge",
                        side_effect=lambda *a, **kw: connect_calls.append((a, kw)),
                    ),
                    mock.patch.object(
                        ctl.requests.Session,
                        "request",
                        side_effect=lambda *a, **kw: http_calls.append((a, kw)),
                    ),
                    contextlib.redirect_stdout(stdout_buf),
                ):
                    rc = ctl.main(
                        [
                            "attach-cdp",
                            "--cdp-url",
                            cdp_url,
                            "--watch",
                            "--owner-kind",
                            "external_harness",
                            "--owner-id",
                            "pi-agent",
                            "--json",
                        ]
                    )
                self.assertNotEqual(0, rc)
                self.assertEqual([], reexec_calls)
                self.assertEqual([], connect_calls)
                self.assertEqual([], http_calls)
                parsed = json.loads(stdout_buf.getvalue())
                self.assertFalse(parsed["ok"])
                self.assertIn(env_k, parsed["error"])
                if env_k == "AGY_TG_BOT_TOKEN":
                    self.assertNotIn(SYNTH_BOT_TOKEN, parsed["error"], "Must never echo token value")

                # Direct programmatic run_cdp_live_bridge & SyncLiveBridge also fail closed with 0 HTTP / 0 CDP
                with self.assertRaises(ValueError):
                    cdp_bridge.run_cdp_live_bridge(
                        cdp_url,
                        mode="watch",
                        owner_kind="external_harness",
                        connect_fn=lambda *a: connect_calls.append(a),  # type: ignore[arg-type,return-value]
                        env=polluted_env,
                    )
                with self.assertRaises(ValueError):
                    ctl.SyncLiveBridge(_MockCDPContext([_MockCDPPage()]), owner_kind="external_harness", env=polluted_env)
                self.assertEqual([], connect_calls)

        # 3. Whitespace-only AGY_TG_* env var is ignored (matching `k.startswith("AGY_TG_") and str(v).strip()`)
        ws_env = {**clean_env, "AGY_TG_UNUSED": "   "}
        self.assertIsNone(
            ctl.validate_owner_identity_preflight(owner_kind="external_harness", env=ws_env)
        )

    def test_c2_external_harness_payload_purity_across_all_endpoints(self) -> None:
        """C2: Clean external_harness session NEVER carries default 'bot' or any TG spoof field across
        /internal/sync/start, /internal/sync/push (query+body), /internal/config, /internal/sync/toast,
        /internal/sync/clipboard, and /internal/sync/stop, and forwards owner_kind/owner_id/takeover_notify_channel."""
        clean_env = _make_clean_env()

        # Part A: --watch with --owner-kind external_harness --owner-id pi-agent --notify-channel telegram
        sess_watch = _RecordingHubSession()
        page = _MockCDPPage("https://example.com/app", "App")
        ctx = _MockCDPContext([page])
        browser = _MockCDPBrowser([ctx])
        pw = _MockPlaywright()
        now_t = [0.0]

        def _adv(dt: float) -> None:
            now_t[0] += max(dt, 1.0)

        # Even if LiveBrowserClient is mocked with legacy default bot="main", SyncLiveBridge MUST sanitize it!
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(ctl, "LiveBrowserClient", side_effect=lambda *_a, **_kw: _make_mock_client(sess_watch, bot="main")),
        ):
            res = cdp_bridge.run_cdp_live_bridge(
                "ws://127.0.0.1:19222/devtools/browser/c2-watch",
                mode="watch",
                timeout=0.5,
                owner_kind="external_harness",
                owner_id="pi-agent",
                notify_channel="telegram",
                connect_fn=lambda _u, _t: (pw, browser),
                clock_fn=lambda: now_t[0],
                sleep_fn=_adv,
                install_signals=False,
                env=clean_env,
            )
        self.assertTrue(res["ok"], f"Expected ok watch exit, got {res}")

        start_recs = [r for r in sess_watch.records if r["path"] == "/internal/sync/start"]
        push_recs = [r for r in sess_watch.records if r["path"] == "/internal/sync/push"]
        stop_recs = [r for r in sess_watch.records if r["path"] == "/internal/sync/stop"]
        self.assertEqual(1, len(start_recs))
        self.assertGreaterEqual(len(push_recs), 1)
        self.assertEqual(1, len(stop_recs))

        start_body = start_recs[0]["json"]
        self.assertEqual("external_harness", start_body.get("owner_kind"))
        self.assertEqual("pi-agent", start_body.get("owner_id"))
        self.assertEqual("telegram", start_body.get("takeover_notify_channel"))
        self.assertFalse(srv._has_external_harness_spoof_fields(start_body))

        for rec in sess_watch.records:
            for key in FORBIDDEN_HARNESS_KEYS:
                self.assertNotIn(key, rec["query"], f"Forbidden query param {key!r} on {rec['path']}")
                if isinstance(rec["json"], dict):
                    self.assertNotIn(key, rec["json"], f"Forbidden JSON field {key!r} on {rec['path']}")

        # Part B: --wait-human (triggers /internal/config takeover=True and teardown takeover=False)
        #         plus /internal/sync/toast and /internal/sync/clipboard
        sess_tk = _RecordingHubSession()
        sess_tk.release_takeover_on_push = None  # Force timeout so teardown calls /internal/config(takeover=False)
        now_t2 = [0.0]

        def _adv2(dt: float) -> None:
            now_t2[0] += max(dt, 2.0)

        created_bridges: list[ctl.SyncLiveBridge] = []

        def _capture_bridge(*args: object, **kwargs: object) -> ctl.SyncLiveBridge:
            br = ctl.SyncLiveBridge(*args, **kwargs)  # type: ignore[arg-type]
            created_bridges.append(br)
            return br

        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(ctl, "LiveBrowserClient", side_effect=lambda *_a, **_kw: _make_mock_client(sess_tk, bot="main")),
        ):
            res_tk = cdp_bridge.run_cdp_live_bridge(
                "ws://127.0.0.1:19222/devtools/browser/c2-tk",
                mode="wait_human",
                timeout=1.0,
                owner_kind="external_harness",
                owner_id="pi-agent",
                notify_channel="webui",
                connect_fn=lambda _u, _t: (_MockPlaywright(), _MockCDPBrowser([_MockCDPContext([_MockCDPPage()])])),
                bridge_factory=_capture_bridge,
                clock_fn=lambda: now_t2[0],
                sleep_fn=_adv2,
                install_signals=False,
                env=clean_env,
            )
            # Also exercise toast & clipboard helpers on a fresh harness bridge
            br_aux = ctl.SyncLiveBridge(
                _MockCDPContext([_MockCDPPage()]),
                owner_kind="external_harness",
                owner_id="pi-agent",
                notify_channel="webui",
                env=clean_env,
            )
            br_aux._last_takeover = True
            br_aux._enqueue_nav_toast(
                "test nav toast",
                session_gen=br_aux._sync_session_gen,
                takeover_gen=br_aux.last_takeover_gen,
            )
            br_aux._flush_pending_toasts()
            br_aux._push_clip({"text": "copied text", "source": "网页复制按钮 / Ctrl+C"})
            br_aux.close(skip_final_checkpoint=True)

        self.assertEqual("timeout", res_tk["reason"])
        paths_seen = {r["path"] for r in sess_tk.records}
        for expected_path in (
            "/internal/sync/start",
            "/internal/sync/push",
            "/internal/config",
            "/internal/sync/toast",
            "/internal/sync/clipboard",
            "/internal/sync/stop",
        ):
            self.assertIn(expected_path, paths_seen, f"Expected {expected_path} to be exercised")

        cfg_recs = [r for r in sess_tk.records if r["path"] == "/internal/config"]
        self.assertGreaterEqual(len(cfg_recs), 2, "Expected both takeover=True and teardown takeover=False /internal/config calls")
        self.assertIs(True, cfg_recs[0]["json"]["takeover"])
        self.assertIs(False, cfg_recs[0]["json"]["ensure_card"])
        self.assertIs(False, cfg_recs[-1]["json"]["takeover"])

        for rec in sess_tk.records:
            for key in FORBIDDEN_HARNESS_KEYS:
                self.assertNotIn(key, rec["query"], f"Forbidden query param {key!r} on {rec['path']}")
                if isinstance(rec["json"], dict):
                    self.assertNotIn(key, rec["json"], f"Forbidden JSON field {key!r} on {rec['path']}")

        # Part C: Real LiveBrowserClient(owner_kind="external_harness") sets bot=None and rejects spoof kwargs
        with mock.patch.dict(os.environ, clean_env, clear=True):
            real_cli = ctl.LiveBrowserClient(owner_kind="external_harness", env=clean_env)
            self.assertIsNone(real_cli.bot)
            self.assertEqual({}, real_cli._identity_payload())
            with self.assertRaises(ValueError):
                real_cli.update_config(takeover=True, bot="main")
            with self.assertRaises(ValueError):
                real_cli.update_config(takeover=True, source="tg_cmd")
            with self.assertRaises(ValueError):
                real_cli.create_profile("bad-prof", bot="sg")
            with self.assertRaises(ValueError):
                real_cli.create_profile("bad-prof", user_id=ADMIN_UID_A)

    def test_c3_strict_preflight_validation_and_owner_kind_boundaries(self) -> None:
        """C3: Strict pre-flight validation of --owner-kind, --owner-id, --notify-channel BEFORE re-exec/HTTP/CDP,
        plus explicit agy_bot and human boundary behavior."""
        cdp_url = "ws://127.0.0.1:19222/devtools/browser/c3-test"
        clean_env = _make_clean_env()

        invalid_flag_cases = [
            # owner-kind
            ["--owner-kind", "EXTERNAL_HARNESS"],
            ["--owner-kind", " external_harness "],
            ["--owner-kind", "external_harness\n"],
            ["--owner-kind", ""],
            ["--owner-kind", "admin"],
            ["--owner-kind", "cli"],
            ["--owner-kind", "AGY_BOT"],
            ["--owner-kind", "Human"],
            # owner-id
            ["--owner-id", "Pi-Agent"],
            ["--owner-id", ".leading-dot"],
            ["--owner-id=-leading-dash"],
            ["--owner-id", "_leading-under"],
            ["--owner-id", "pi:agent"],
            ["--owner-id", "pi@agent"],
            ["--owner-id", "a" * 33],
            ["--owner-id", "pi-agent\n"],
            ["--owner-id", " pi-agent"],
            ["--owner-id", "pi agent"],
            ["--owner-id", ""],
            # notify-channel
            ["--notify-channel", "TELEGRAM"],
            ["--notify-channel", " webui "],
            ["--notify-channel", "webui\n"],
            ["--notify-channel", "slack"],
            ["--notify-channel", ""],
        ]

        for extra_flags in invalid_flag_cases:
            with self.subTest(flags=extra_flags):
                reexec_calls: list[object] = []
                bridge_calls: list[object] = []
                stdout_buf = io.StringIO()
                with (
                    mock.patch.dict(os.environ, clean_env, clear=True),
                    mock.patch.object(
                        cdp_bridge,
                        "maybe_reexec_into_playwright_python",
                        side_effect=lambda *a, **kw: reexec_calls.append((a, kw)),
                    ),
                    mock.patch.object(
                        cdp_bridge,
                        "run_cdp_live_bridge",
                        side_effect=lambda *a, **kw: bridge_calls.append((a, kw)),
                    ),
                    contextlib.redirect_stdout(stdout_buf),
                ):
                    rc = ctl.main(["attach-cdp", "--cdp-url", cdp_url, "--watch", *extra_flags, "--json"])
                self.assertNotEqual(0, rc)
                self.assertEqual([], reexec_calls, f"Must reject {extra_flags} before re-exec")
                self.assertEqual([], bridge_calls, f"Must reject {extra_flags} before HTTP/CDP")
                parsed = json.loads(stdout_buf.getvalue())
                self.assertFalse(parsed["ok"])

        # Valid owner-id boundary lengths: 1 char & 32 chars
        self.assertEqual("a", ctl.validate_owner_id("a"))
        max_32 = "a" + ("b0._-" * 6) + "z"
        self.assertEqual(32, len(max_32))
        self.assertEqual(max_32, ctl.validate_owner_id(max_32))

        # Boundary: --owner-kind agy_bot inside a TG turn enforces existing cross-bot isolation & TG identity
        tg_env = {
            **clean_env,
            "AGY_TG_ENV_FILE": "/etc/example/.env.sgcli",
            "AGY_BOT_CHAT_ID": str(ADMIN_UID_A),
        }
        with self.assertRaises(ValueError):
            ctl.validate_owner_identity_preflight(owner_kind="agy_bot", explicit_bot="main", env=tg_env)
        sess_agy = _RecordingHubSession()
        with (
            mock.patch.dict(os.environ, tg_env, clear=True),
            mock.patch.object(ctl, "LiveBrowserClient", side_effect=lambda *_a, **_kw: _make_mock_client(sess_agy, bot="sgcli")),
        ):
            br_agy = ctl.SyncLiveBridge(
                _MockCDPContext([_MockCDPPage()]),
                owner_kind="agy_bot",
                owner_id="sgcli-bot",
                env=tg_env,
            )
            br_agy.close(skip_final_checkpoint=True)
        agy_start = [r for r in sess_agy.records if r["path"] == "/internal/sync/start"][0]["json"]
        self.assertEqual("agy_bot", agy_start["owner_kind"])
        self.assertEqual("sgcli", agy_start["bot"])
        self.assertEqual("sgcli-bot", agy_start["owner_id"])
        self.assertEqual("tg_cmd", agy_start["source"])
        self.assertEqual(ADMIN_UID_A, agy_start["user_id"])

        # Boundary: --owner-kind human in clean standalone env omits fabricated "bot"; in TG env validates & forwards
        sess_human_clean = _RecordingHubSession()
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(
                ctl,
                "LiveBrowserClient",
                side_effect=lambda *_a, **_kw: _make_mock_client(sess_human_clean, bot="main"),
            ),
        ):
            br_h = ctl.SyncLiveBridge(
                _MockCDPContext([_MockCDPPage()]),
                owner_kind="human",
                owner_id="local-human",
                notify_channel="webui",
                env=clean_env,
            )
            br_h.sync_checkpoint(ai_status="human-check", allow_takeover_loop=False)
            br_h.close(skip_final_checkpoint=True)
        h_start = [r for r in sess_human_clean.records if r["path"] == "/internal/sync/start"][0]["json"]
        h_push = [r for r in sess_human_clean.records if r["path"] == "/internal/sync/push"][0]["query"]
        self.assertEqual("human", h_start["owner_kind"])
        self.assertEqual("local-human", h_start["owner_id"])
        self.assertEqual("webui", h_start["takeover_notify_channel"])
        self.assertNotIn("bot", h_start, "Standalone human session must not fabricate default 'bot'")
        self.assertNotIn("bot", h_push, "Standalone human push must not carry 'bot'")

        # Human with explicit TG turn enforces cross-bot isolation
        with self.assertRaises(ValueError):
            ctl.validate_owner_identity_preflight(owner_kind="human", explicit_bot="otherbot", env=tg_env)

    def test_c4_notify_channel_and_no_notify_interaction_semantics(self) -> None:
        """C4: Verify --notify-channel none / webui suppress TG Live Card & forward channel;
        --notify-channel telegram + --no-notify fails closed at pre-flight."""
        cdp_url = "ws://127.0.0.1:19222/devtools/browser/c4-test"
        clean_env = _make_clean_env()

        # ① --notify-channel none (without --no-notify) -> notify=False, start passes takeover_notify_channel="none"
        # ② --notify-channel webui (without --no-notify) -> notify=False, start passes takeover_notify_channel="webui"
        for ch in ("none", "webui"):
            with self.subTest(notify_channel=ch):
                sess = _RecordingHubSession()
                sess.release_takeover_on_push = 2
                with (
                    mock.patch.dict(os.environ, clean_env, clear=True),
                    mock.patch.object(ctl, "LiveBrowserClient", side_effect=lambda *_a, **_kw: _make_mock_client(sess)),
                ):
                    res = cdp_bridge.run_cdp_live_bridge(
                        cdp_url,
                        mode="wait_human",
                        timeout=10.0,
                        owner_kind="external_harness",
                        owner_id="pi-agent",
                        notify_channel=ch,
                        connect_fn=lambda _u, _t: (_MockPlaywright(), _MockCDPBrowser([_MockCDPContext([_MockCDPPage()])])),
                        sleep_fn=lambda _s: None,
                        install_signals=False,
                        env=clean_env,
                    )
                self.assertTrue(res["ok"], f"Expected handback ok for channel={ch}, got {res}")
                start_body = [r for r in sess.records if r["path"] == "/internal/sync/start"][0]["json"]
                cfg_body = [r for r in sess.records if r["path"] == "/internal/config"][0]["json"]
                self.assertEqual(ch, start_body["takeover_notify_channel"])
                self.assertIs(False, cfg_body["ensure_card"], f"Channel {ch} must suppress TG Live Card")

        # ③ --notify-channel telegram + --no-notify -> pre-flight fail-closed (0 re-exec, 0 HTTP, 0 CDP)
        reexec_calls: list[object] = []
        bridge_calls: list[object] = []
        stdout_buf = io.StringIO()
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(
                cdp_bridge,
                "maybe_reexec_into_playwright_python",
                side_effect=lambda *a, **kw: reexec_calls.append((a, kw)),
            ),
            mock.patch.object(
                cdp_bridge,
                "run_cdp_live_bridge",
                side_effect=lambda *a, **kw: bridge_calls.append((a, kw)),
            ),
            contextlib.redirect_stdout(stdout_buf),
        ):
            rc = ctl.main(
                [
                    "attach-cdp",
                    "--cdp-url",
                    cdp_url,
                    "--watch",
                    "--notify-channel",
                    "telegram",
                    "--no-notify",
                    "--json",
                ]
            )
        self.assertNotEqual(0, rc)
        self.assertEqual([], reexec_calls)
        self.assertEqual([], bridge_calls)
        parsed = json.loads(stdout_buf.getvalue())
        self.assertFalse(parsed["ok"])
        self.assertIn("Conflicting", parsed["error"])

        # Programmatic conflict check too
        with self.assertRaises(ValueError):
            cdp_bridge.run_cdp_live_bridge(
                cdp_url,
                mode="watch",
                notify_channel="telegram",
                notify=False,
                env=clean_env,
            )

    def test_c5_json_output_boundary_and_reexec_arg_preservation(self) -> None:
        """C5: attach-cdp declares --json (store_true), preserves all 4 flags across re-exec,
        and guarantees single-JSON stdout purity on normal exit and all error paths."""
        cdp_url = "ws://127.0.0.1:19222/devtools/browser/c5-test"
        clean_env = _make_clean_env()

        # ① Parser attributes & re-exec argv preservation
        args = ctl.build_parser().parse_args(
            [
                "attach-cdp",
                "--cdp-url",
                cdp_url,
                "--watch",
                "--owner-kind",
                "external_harness",
                "--owner-id",
                "pi-agent",
                "--notify-channel",
                "telegram",
                "--json",
            ]
        )
        self.assertEqual("external_harness", args.owner_kind)
        self.assertEqual("pi-agent", args.owner_id)
        self.assertEqual("telegram", args.notify_channel)
        self.assertIs(True, args.json)

        forwarded_argvs: list[list[str]] = []
        raw_cli_argv = [
            "attach-cdp",
            "--cdp-url",
            cdp_url,
            "--watch",
            "--owner-kind",
            "external_harness",
            "--owner-id",
            "pi-agent",
            "--notify-channel",
            "telegram",
            "--json",
        ]
        stdout_ok = io.StringIO()
        stderr_ok = io.StringIO()
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(
                cdp_bridge,
                "maybe_reexec_into_playwright_python",
                side_effect=lambda argv_list: (forwarded_argvs.append(list(argv_list)), False)[1],
            ),
            mock.patch.object(
                cdp_bridge,
                "run_cdp_live_bridge",
                return_value={"ok": True, "mode": "watch", "reason": "signal", "frames_pushed": 2},
            ),
            contextlib.redirect_stdout(stdout_ok),
            contextlib.redirect_stderr(stderr_ok),
        ):
            rc_ok = ctl.main(raw_cli_argv)
        self.assertEqual(0, rc_ok)
        self.assertEqual(1, len(forwarded_argvs))
        self.assertEqual(raw_cli_argv, forwarded_argvs[0][1:])
        parsed_ok = json.loads(stdout_ok.getvalue())
        self.assertTrue(parsed_ok["ok"])
        self.assertEqual("", stderr_ok.getvalue())

        # Also verify actual os.execv argv via maybe_reexec_into_playwright_python with a valid venv symlink
        with tempfile.TemporaryDirectory(prefix="c5_reexec_") as td_str:
            td = Path(td_str)
            os.chmod(td, 0o700)
            py_bin = td / "python3"
            py_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            os.chmod(py_bin, 0o755)
            execv_calls: list[tuple[str, list[str]]] = []
            reexec_env = {**clean_env, cdp_bridge.PYTHON_OVERRIDE_ENV: str(py_bin)}
            did_exec = cdp_bridge.maybe_reexec_into_playwright_python(
                [str((LIVE_SCRIPTS_DIR / "live_browser_ctl.py").resolve()), *raw_cli_argv],
                env=reexec_env,
                execv_fn=lambda p, a: execv_calls.append((p, a)),
                find_spec_fn=lambda _name: None,
                current_executable="/usr/bin/python3",
            )
            self.assertTrue(did_exec)
            self.assertEqual(1, len(execv_calls))
            for tok in ("--owner-kind", "external_harness", "--owner-id", "pi-agent", "--notify-channel", "telegram", "--json"):
                self.assertIn(tok, execv_calls[0][1])

        # ② Error paths under --json: connection error, unexpected exception, pre-flight error -> single valid JSON on stdout, rc != 0
        for exc_obj in (
            OSError("connection refused"),
            RuntimeError("cdp handshake failed"),
            Exception("unexpected playwright crash"),
        ):
            with self.subTest(exc_type=type(exc_obj).__name__):
                stdout_err = io.StringIO()
                with (
                    mock.patch.dict(os.environ, clean_env, clear=True),
                    mock.patch.object(cdp_bridge, "maybe_reexec_into_playwright_python", return_value=False),
                    mock.patch.object(cdp_bridge, "run_cdp_live_bridge", side_effect=exc_obj),
                    contextlib.redirect_stdout(stdout_err),
                ):
                    rc_err = ctl.main(raw_cli_argv)
                self.assertEqual(1, rc_err)
                raw_out = stdout_err.getvalue()
                parsed_err = json.loads(raw_out)
                self.assertFalse(parsed_err["ok"])
                self.assertIn(str(exc_obj), parsed_err["error"])

        # Argparse usage failure under --json -> empty stdout, error on stderr, non-zero SystemExit
        stdout_ap = io.StringIO()
        stderr_ap = io.StringIO()
        with contextlib.redirect_stdout(stdout_ap), contextlib.redirect_stderr(stderr_ap):
            with self.assertRaises(SystemExit) as cm:
                ctl.main(["attach-cdp", "--json"])  # missing required --cdp-url
        self.assertNotEqual(0, cm.exception.code)
        self.assertEqual("", stdout_ap.getvalue(), "Argparse error must not pollute stdout")
        self.assertIn("--cdp-url", stderr_ap.getvalue())

    def test_c6_e2e_external_chromium_watch_to_real_hub_takeover_and_release(self) -> None:
        """C6: End-to-end ExternalChromiumAdapter.spawn_live_watch -> attach-cdp --watch --owner-kind external_harness
        --owner-id pi-agent --notify-channel telegram --json -> REAL live_browser_server.py handlers ->
        /internal/status + CamoufoxAdapter.wait_human (/internal/wait-human) + release_takeover (/internal/takeover)."""
        with tempfile.TemporaryDirectory(prefix="c6_e2e_harness_") as td_str:
            td = Path(td_str)
            os.chmod(td, 0o700)

            hub_cfg_dir = td / "live-browser-cfg"
            hub_cfg_dir.mkdir(mode=0o700)
            tok_file = hub_cfg_dir / "local.token"
            tok_file.write_text(LOCAL_TOKEN + "\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)

            bh_cfg = {
                "hub_url": "http://127.0.0.1:0",
                "default_chat_id": ADMIN_UID_A,
                "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
                "bot_key": "sg",
                "takeover_notify_channel": "telegram",
            }
            real_hub = _RealLiveBrowserHubHTTPServer(
                token=LOCAL_TOKEN,
                browser_hub_cfg=bh_cfg,
                auth_ctx=_make_multi_bot_multi_admin_auth_ctx(),
            )
            try:
                (hub_cfg_dir / "config.json").write_text(
                    json.dumps({"host": "127.0.0.1", "port": real_hub.port}),
                    encoding="utf-8",
                )

                # Fake external Chromium CLI wrapper mimicking the external browser wrapper:
                # - `status --json` reports running container
                # - `live --watch --owner-kind ... --owner-id ... --notify-channel ... --json`
                #   forwards the exact flags into `live_browser_ctl.py attach-cdp` with a mock CDP connector (NO real browser).
                fake_cli = td / "fake-external-chromium.sh"
                fake_cli.write_text(
                    "\n".join(
                        [
                            f"#!{sys.executable}",
                            "import json, os, sys",
                            "from pathlib import Path",
                            "from unittest import mock",
                            f"sys.path.insert(0, {str(LIVE_SCRIPTS_DIR)!r})",
                            "import live_browser_ctl as ctl",
                            "import cdp_live_bridge as cdp",
                            "",
                            "args = sys.argv[1:]",
                            "prof = 'default'",
                            "if len(args) >= 2 and args[0] == '--profile':",
                            "    prof = args[1]",
                            "    args = args[2:]",
                            "cmd = args[0] if args else ''",
                            "if cmd == 'status':",
                            "    print(json.dumps({'ok': True, 'running': True, 'profile': prof, 'cdp_url': 'ws://127.0.0.1:19222/devtools/browser/e2e'}))",
                            "    sys.exit(0)",
                            "if cmd == 'live':",
                            "    rest = args[1:]",
                            "    attach_argv = ['attach-cdp', '--cdp-url', 'ws://127.0.0.1:19222/devtools/browser/e2e', '--profile', prof, *rest]",
                            f"    ctl.CONFIG_DIR = Path({str(hub_cfg_dir)!r})",
                            "    ctl.CONFIG_FILE = ctl.CONFIG_DIR / 'config.json'",
                            "    ctl.LOCAL_TOKEN_FILE = ctl.CONFIG_DIR / 'local.token'",
                            "    class _P:",
                            "        url = 'https://example.com/login'",
                            "        viewport_size = {'width': 1280, 'height': 800}",
                            "        def is_closed(self): return False",
                            "        def title(self): return 'Login Example'",
                            "        def screenshot(self, **kw): return b'\\xff\\xd8\\xff\\xe0E2E\\xff\\xd9'",
                            "    class _Ctx:",
                            "        pages = [_P()]",
                            "    class _Br:",
                            "        contexts = [_Ctx()]",
                            "        def is_connected(self): return True",
                            "        def close(self): pass",
                            "    class _Pw:",
                            "        def stop(self): pass",
                            "    with mock.patch.object(cdp, 'maybe_reexec_into_playwright_python', return_value=False), \\",
                            "         mock.patch.object(cdp, '_default_connect_over_cdp', return_value=(_Pw(), _Br())):",
                            "        rc = ctl.main(attach_argv)",
                            "    sys.exit(rc)",
                            "sys.exit(2)",
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )
                os.chmod(fake_cli, stat.S_IRWXU)

                cfg = BrowserHubConfig(
                    hub_url=real_hub.base_url,
                    local_token_file=str(tok_file),
                    external_chromium_cli=str(fake_cli),
                    owner_id="pi-agent",
                    notify_channel="telegram",
                    screenshot_dir=td / "shots",
                    home_dir=td,
                )
                cam = CamoufoxAdapter(cfg)
                ext = ExternalChromiumAdapter(
                    cfg,
                    attach_timeout=8.0,
                    attach_poll_interval=0.05,
                    shutdown_grace_sec=1.5,
                )

                # Background releaser: waits until Hub enters sync_external + takeover=True, verifies /internal/status,
                # then releases takeover via CamoufoxAdapter.release_takeover (/internal/takeover) with handback note.
                observed_status: dict = {}
                release_result: dict = {}
                release_error: list[Exception] = []

                def _release_when_taken_over() -> None:
                    try:
                        deadline = time.monotonic() + 8.0
                        while time.monotonic() < deadline:
                            st = cam.takeover_status()
                            if st.get("running") and st.get("engine_mode") == "sync_external" and st.get("takeover"):
                                observed_status.update(st)
                                rel = cam.release_takeover(
                                    expected_takeover_gen=int(st["takeover_gen"]),
                                    reason="E2E human finished login",
                                    instruction="Login verified on example.com",
                                )
                                release_result.update(rel)
                                return
                            time.sleep(0.05)
                        raise TimeoutError("Hub never entered active takeover state during E2E test")
                    except Exception as exc:
                        release_error.append(exc)

                rel_thread = threading.Thread(target=_release_when_taken_over, daemon=True)
                rel_thread.start()
                try:
                    wait_res = ext.wait_human(
                        profile="work-pi",
                        hub_status_fn=cam.raw_status,
                        hub_wait_human_fn=cam.wait_human,
                        reason="Complete login on example.com",
                        timeout_sec=10.0,
                        owner_id="pi-agent",
                        notify_channel="telegram",
                    )
                finally:
                    rel_thread.join(timeout=5.0)
                    closed = ext.close_live("work-pi")

                self.assertEqual([], release_error, f"Background release failed: {release_error}")
                self.assertTrue(closed)

                # Verify /internal/status recorded exact external_harness ownership & channel
                self.assertEqual("sync_external", observed_status.get("engine_mode"))
                self.assertEqual("work-pi", observed_status.get("profile"))
                self.assertEqual("external_harness", observed_status.get("owner_kind"))
                self.assertEqual("pi-agent", observed_status.get("owner_id"))
                self.assertEqual("telegram", observed_status.get("takeover_notify_channel"))

                # Verify wait_human + /internal/takeover release loop succeeded with 0 403s & 0 LIVE_ATTACH_FAILED
                self.assertTrue(wait_res.get("ok"), f"Unexpected wait_human result: {wait_res}")
                self.assertEqual("handed_back", wait_res.get("status"))
                self.assertTrue(wait_res.get("resumed"))
                self.assertEqual("chromium", wait_res.get("engine"))
                self.assertEqual("work-pi", wait_res.get("profile"))
                self.assertIn("Login verified on example.com", str(wait_res.get("handback_note") or ""))
                self.assertTrue(release_result.get("ok"))
                self.assertGreaterEqual(len(real_hub.card_calls), 1, "Expected Telegram Live Card trigger")
                self.assertIn(("sg", ADMIN_UID_A), real_hub.card_calls)

                # Verify clean teardown returned Hub to idle and left 0 managed child processes
                self.assertEqual({}, ext.active_live_pgids())
                deadline_idle = time.monotonic() + 3.0
                final_st = cam.raw_status()
                while final_st.get("running") and time.monotonic() < deadline_idle:
                    time.sleep(0.05)
                    final_st = cam.raw_status()
                self.assertEqual("idle", final_st.get("engine_mode"))
            finally:
                real_hub.close()

    @staticmethod
    def _post_local_json(base_url: str, path: str, token: str, payload: dict) -> tuple[int, dict]:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            f"{base_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "X-Live-Token": token,
                "Content-Type": "application/json",
            },
            method="POST",
        )
        try:
            with opener.open(req, timeout=10.0) as resp:
                return int(resp.status), json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                return int(exc.code), json.loads(exc.read().decode("utf-8"))
            finally:
                exc.close()

    def _run_attach_cdp_wait_human_e2e(
        self,
        *,
        auth_ctx: tuple,
        bh_cfg: dict,
        expected_owner: tuple[str, int],
    ) -> None:
        clean_env = _make_clean_env()
        with tempfile.TemporaryDirectory(prefix="c6_wait_human_e2e_") as td_str:
            td = Path(td_str)
            os.chmod(td, 0o700)
            hub_cfg_dir = td / "live-browser-cfg"
            hub_cfg_dir.mkdir(mode=0o700)
            tok_file = hub_cfg_dir / "local.token"
            tok_file.write_text(LOCAL_TOKEN + "\n", encoding="utf-8")
            os.chmod(tok_file, 0o600)

            real_hub = _RealLiveBrowserHubHTTPServer(
                token=LOCAL_TOKEN,
                browser_hub_cfg=bh_cfg,
                auth_ctx=auth_ctx,
            )
            try:
                (hub_cfg_dir / "config.json").write_text(
                    json.dumps({"host": "127.0.0.1", "port": real_hub.port}),
                    encoding="utf-8",
                )
                observed: dict[str, object] = {}
                release_status: list[tuple[int, dict]] = []
                release_error: list[Exception] = []

                def _release_as_admin() -> None:
                    try:
                        deadline = time.monotonic() + 8.0
                        while time.monotonic() < deadline:
                            if (
                                real_hub.hub.engine_mode == "sync_external"
                                and real_hub.hub.takeover
                                and real_hub.card_calls
                            ):
                                observed["card_calls"] = list(real_hub.card_calls)
                                observed["session_owner"] = real_hub.hub.session_owner
                                observed["owner_kind"] = real_hub.hub.owner_kind
                                observed["owner_id"] = real_hub.hub.owner_id
                                observed["notify_channel"] = real_hub.hub.takeover_notify_channel
                                observed["takeover_gen"] = real_hub.hub.takeover_gen
                                observed["session_gen"] = real_hub.hub.session_gen
                                st_code, rel_body = self._post_local_json(
                                    real_hub.base_url,
                                    "/internal/takeover",
                                    LOCAL_TOKEN,
                                    {
                                        "active": False,
                                        "bot": expected_owner[0],
                                        "user_id": expected_owner[1],
                                        "chat_id": expected_owner[1],
                                        "source": "tg_cmd",
                                        "expected_session_gen": real_hub.hub.session_gen,
                                        "expected_takeover_gen": real_hub.hub.takeover_gen,
                                        "reason": "Admin verified login on example.com",
                                        "instruction": "Handed back cleanly",
                                    },
                                )
                                release_status.append((st_code, rel_body))
                                return
                            time.sleep(0.05)
                        raise TimeoutError("Hub never reached active sync_external takeover with Live Card")
                    except Exception as exc:
                        release_error.append(exc)

                rel_thread = threading.Thread(target=_release_as_admin, daemon=True)
                rel_thread.start()
                stdout_buf = io.StringIO()
                stderr_buf = io.StringIO()
                try:
                    with (
                        mock.patch.dict(os.environ, clean_env, clear=True),
                        mock.patch.object(ctl, "CONFIG_DIR", hub_cfg_dir),
                        mock.patch.object(ctl, "CONFIG_FILE", hub_cfg_dir / "config.json"),
                        mock.patch.object(ctl, "LOCAL_TOKEN_FILE", tok_file),
                        mock.patch.object(cdp_bridge, "maybe_reexec_into_playwright_python", return_value=False),
                        mock.patch.object(
                            cdp_bridge,
                            "_default_connect_over_cdp",
                            return_value=(_MockPlaywright(), _MockCDPBrowser([_MockCDPContext([_MockCDPPage()])])),
                        ),
                        contextlib.redirect_stdout(stdout_buf),
                        contextlib.redirect_stderr(stderr_buf),
                    ):
                        rc = ctl.main(
                            [
                                "attach-cdp",
                                "--cdp-url",
                                "ws://127.0.0.1:19222/devtools/browser/wait-human-e2e",
                                "--profile",
                                "work-pi",
                                "--wait-human",
                                "--owner-kind",
                                "external_harness",
                                "--owner-id",
                                "pi-agent",
                                "--notify-channel",
                                "telegram",
                                "--timeout",
                                "10",
                                "--json",
                            ]
                        )
                finally:
                    rel_thread.join(timeout=5.0)

                self.assertEqual([], release_error, f"Background admin release failed: {release_error}")
                self.assertEqual(0, rc, f"Expected rc=0, stdout={stdout_buf.getvalue()!r}, stderr={stderr_buf.getvalue()!r}")
                self.assertEqual("", stderr_buf.getvalue())
                parsed = json.loads(stdout_buf.getvalue())
                self.assertTrue(parsed.get("ok"), f"Unexpected wait-human payload: {parsed}")
                self.assertEqual("wait_human", parsed.get("mode"))
                self.assertEqual("handback", parsed.get("reason"))
                self.assertTrue(parsed.get("resumed"))

                self.assertEqual([expected_owner], observed.get("card_calls"))
                self.assertEqual(expected_owner, observed.get("session_owner"))
                self.assertEqual("external_harness", observed.get("owner_kind"))
                self.assertEqual("pi-agent", observed.get("owner_id"))
                self.assertEqual("telegram", observed.get("notify_channel"))

                self.assertEqual(1, len(release_status))
                rel_code, rel_body = release_status[0]
                self.assertEqual(200, rel_code, f"Admin release_takeover failed: {rel_body}")
                self.assertTrue(rel_body.get("ok"))
                self.assertFalse(rel_body.get("takeover"))
                self.assertEqual("idle", real_hub.hub.engine_mode)
            finally:
                real_hub.close()

    def test_c6b_attach_cdp_wait_human_multibot_multiadmin_e2e(self) -> None:
        """P0-BLOCK-1 E2E: Multi-bot (main + sg) + multi-admin attach-cdp --wait-human resolves 2A Notifier
        to ('sg', ADMIN_UID_A), binds hub.session_owner, sends card, and admin ('sg', ADMIN_UID_A) releases cleanly."""
        self._run_attach_cdp_wait_human_e2e(
            auth_ctx=_make_multi_bot_multi_admin_auth_ctx(),
            bh_cfg={
                "hub_url": "http://127.0.0.1:0",
                "bot_key": "sg",
                "default_chat_id": ADMIN_UID_A,
                "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
                "takeover_notify_channel": "telegram",
            },
            expected_owner=("sg", ADMIN_UID_A),
        )

    def test_c6c_attach_cdp_wait_human_singlebot_multiadmin_e2e(self) -> None:
        """P0-BLOCK-1 E2E: Single-bot (sg) + multi-admin attach-cdp --wait-human passes explicit
        preferred_user_id=ADMIN_UID_A (never None) and binds hub.session_owner == ('sg', ADMIN_UID_A)."""
        for label, bh_cfg in (
            (
                "implicit_single_bot",
                {
                    "hub_url": "http://127.0.0.1:0",
                    "default_chat_id": ADMIN_UID_A,
                    "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
                    "takeover_notify_channel": "telegram",
                },
            ),
            (
                "explicit_bot_key",
                {
                    "hub_url": "http://127.0.0.1:0",
                    "bot_key": "sg",
                    "default_chat_id": ADMIN_UID_A,
                    "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
                    "takeover_notify_channel": "telegram",
                },
            ),
        ):
            with self.subTest(case=label):
                self._run_attach_cdp_wait_human_e2e(
                    auth_ctx=_make_single_bot_multi_admin_auth_ctx(),
                    bh_cfg=bh_cfg,
                    expected_owner=("sg", ADMIN_UID_A),
                )

    def test_c6d_internal_config_external_harness_ensure_card_fail_closed(self) -> None:
        """P0-BLOCK-1 Fail-Closed negative suite against REAL internal_sync_start + internal_config handlers:
        1) notify_channel in ('none', 'webui') -> 0 ensure_card calls, card_sent=False, takeover rolled back;
        2) default_chat_id pointing to viewer / revoked / invalid ID -> 0 ensure_card calls, session_owner None, rollback;
        3) Multi-bot with missing hub_cfg or nonexistent bot_key (and single-bot with nonexistent explicit bot_key) ->
           0 ensure_card calls, card_sent=False, takeover rolled back;
        4) T2 anti-spoofing: external_harness session rejects bot field on internal_config without 2A fallback."""
        # 1. Notify channel = none / webui
        for ch in ("none", "webui"):
            with self.subTest(case=f"notify_channel_{ch}"):
                real_hub = _RealLiveBrowserHubHTTPServer(
                    token=LOCAL_TOKEN,
                    browser_hub_cfg={
                        "bot_key": "sg",
                        "default_chat_id": ADMIN_UID_A,
                        "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
                    },
                    auth_ctx=_make_multi_bot_multi_admin_auth_ctx(),
                )
                try:
                    sc_start, b_start = self._post_local_json(
                        real_hub.base_url,
                        "/internal/sync/start",
                        LOCAL_TOKEN,
                        {
                            "profile": "work-pi",
                            "owner_kind": "external_harness",
                            "owner_id": "pi-agent",
                            "takeover_notify_channel": ch,
                        },
                    )
                    self.assertEqual(200, sc_start, b_start)
                    sc_cfg, b_cfg = self._post_local_json(
                        real_hub.base_url,
                        "/internal/config",
                        LOCAL_TOKEN,
                        {"takeover": True, "ensure_card": True, "reason": "Need human"},
                    )
                    self.assertEqual(409, sc_cfg, b_cfg)
                    self.assertFalse(b_cfg.get("ok"))
                    self.assertIs(False, b_cfg.get("card_sent"))
                    self.assertEqual([], real_hub.card_calls)
                    self.assertIsNone(real_hub.hub.session_owner)
                    self.assertFalse(real_hub.hub.takeover, "Takeover must roll back on card failure")
                finally:
                    real_hub.close()

        # 2. default_chat_id pointing to viewer / revoked / invalid negative group ID
        for label, bad_uid in (
            ("viewer_role", VIEWER_UID),
            ("revoked_user", REVOKED_UID),
            ("negative_group_id", -(10**8 + 23456)),
            ("zero_id", 0),
            ("non_numeric", "not-a-uid"),
        ):
            with self.subTest(case=f"bad_default_chat_id_{label}"):
                real_hub = _RealLiveBrowserHubHTTPServer(
                    token=LOCAL_TOKEN,
                    browser_hub_cfg={
                        "bot_key": "sg",
                        "default_chat_id": bad_uid,
                        "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
                    },
                    auth_ctx=_make_multi_bot_multi_admin_auth_ctx(),
                )
                try:
                    sc_start, b_start = self._post_local_json(
                        real_hub.base_url,
                        "/internal/sync/start",
                        LOCAL_TOKEN,
                        {
                            "profile": "work-pi",
                            "owner_kind": "external_harness",
                            "owner_id": "pi-agent",
                            "takeover_notify_channel": "telegram",
                        },
                    )
                    self.assertEqual(200, sc_start, b_start)
                    sc_cfg, b_cfg = self._post_local_json(
                        real_hub.base_url,
                        "/internal/config",
                        LOCAL_TOKEN,
                        {"takeover": True, "ensure_card": True, "reason": "Need human"},
                    )
                    self.assertEqual(409, sc_cfg, b_cfg)
                    self.assertFalse(b_cfg.get("ok"))
                    self.assertIs(False, b_cfg.get("card_sent"))
                    self.assertEqual([], real_hub.card_calls)
                    self.assertIsNone(real_hub.hub.session_owner)
                    self.assertFalse(real_hub.hub.takeover, "Takeover must roll back for unauthorized target")
                finally:
                    real_hub.close()

        # 3. Missing hub_cfg / nonexistent bot_key (multi-bot and single-bot no-silent-misbind)
        for label, auth_ctx, bh_cfg in (
            ("multibot_no_cfg", _make_multi_bot_multi_admin_auth_ctx(), None),
            (
                "multibot_missing_bot_key",
                _make_multi_bot_multi_admin_auth_ctx(),
                {"default_chat_id": ADMIN_UID_A},
            ),
            (
                "multibot_nonexistent_bot_key",
                _make_multi_bot_multi_admin_auth_ctx(),
                {"bot_key": "ghost_bot", "default_chat_id": ADMIN_UID_A},
            ),
            (
                "singlebot_nonexistent_explicit_bot_key_no_misbind",
                _make_single_bot_multi_admin_auth_ctx(),
                {"bot_key": "ghost_bot", "default_chat_id": ADMIN_UID_A},
            ),
        ):
            with self.subTest(case=label):
                real_hub = _RealLiveBrowserHubHTTPServer(
                    token=LOCAL_TOKEN,
                    browser_hub_cfg=bh_cfg,
                    auth_ctx=auth_ctx,
                )
                try:
                    sc_start, b_start = self._post_local_json(
                        real_hub.base_url,
                        "/internal/sync/start",
                        LOCAL_TOKEN,
                        {
                            "profile": "work-pi",
                            "owner_kind": "external_harness",
                            "owner_id": "pi-agent",
                            "takeover_notify_channel": "telegram",
                        },
                    )
                    self.assertEqual(200, sc_start, b_start)
                    sc_cfg, b_cfg = self._post_local_json(
                        real_hub.base_url,
                        "/internal/config",
                        LOCAL_TOKEN,
                        {"takeover": True, "ensure_card": True, "reason": "Need human"},
                    )
                    self.assertEqual(409, sc_cfg, b_cfg)
                    self.assertFalse(b_cfg.get("ok"))
                    self.assertIs(False, b_cfg.get("card_sent"))
                    self.assertEqual([], real_hub.card_calls)
                    self.assertFalse(real_hub.hub._has_verified_session_owner())
                    self.assertFalse(real_hub.hub.takeover, "Takeover must roll back when bot cannot be resolved")
                finally:
                    real_hub.close()

        # 4. T2 anti-spoofing: active external_harness session must NOT fall back to 2A Notifier if body carries bot
        real_hub = _RealLiveBrowserHubHTTPServer(
            token=LOCAL_TOKEN,
            browser_hub_cfg={
                "bot_key": "sg",
                "default_chat_id": ADMIN_UID_A,
                "admin_user_ids": [ADMIN_UID_A, ADMIN_UID_B],
            },
            auth_ctx=_make_multi_bot_multi_admin_auth_ctx(),
        )
        try:
            sc_start, b_start = self._post_local_json(
                real_hub.base_url,
                "/internal/sync/start",
                LOCAL_TOKEN,
                {
                    "profile": "work-pi",
                    "owner_kind": "external_harness",
                    "owner_id": "pi-agent",
                    "takeover_notify_channel": "telegram",
                },
            )
            self.assertEqual(200, sc_start, b_start)
            sc_cfg, b_cfg = self._post_local_json(
                real_hub.base_url,
                "/internal/config",
                LOCAL_TOKEN,
                {"takeover": True, "ensure_card": True, "bot": "main", "reason": "Spoof attempt"},
            )
            self.assertEqual(409, sc_cfg, b_cfg)
            self.assertFalse(b_cfg.get("ok"))
            self.assertIs(False, b_cfg.get("card_sent"))
            self.assertEqual([], real_hub.card_calls)
            self.assertIsNone(real_hub.hub.session_owner)
            self.assertFalse(real_hub.hub.takeover)
        finally:
            real_hub.close()

    def test_c7_legacy_telegram_bot_and_cli_paths_backward_compatible(self) -> None:
        """C7: Omitting new flags preserves 100% legacy Telegram Bot and standalone CLI behavior."""
        clean_env = _make_clean_env()

        # 1. Active Telegram Bot turn without new flags -> auto-binds bot + TG identity, omits new fields
        tg_env = {
            **clean_env,
            "AGY_TG_ENV_FILE": "/etc/example/.env.sgcli",
            "AGY_BOT_CHAT_ID": str(ADMIN_UID_A),
        }
        sess_tg = _RecordingHubSession()
        now_t = [0.0]

        def _adv(dt: float) -> None:
            now_t[0] += max(dt, 1.0)

        with (
            mock.patch.dict(os.environ, tg_env, clear=True),
            mock.patch.object(ctl, "LiveBrowserClient", side_effect=lambda *_a, **_kw: _make_mock_client(sess_tg, bot="sgcli")),
        ):
            res_tg = cdp_bridge.run_cdp_live_bridge(
                "ws://127.0.0.1:19222/devtools/browser/c7-tg",
                mode="watch",
                timeout=0.5,
                connect_fn=lambda _u, _t: (_MockPlaywright(), _MockCDPBrowser([_MockCDPContext([_MockCDPPage()])])),
                clock_fn=lambda: now_t[0],
                sleep_fn=_adv,
                install_signals=False,
                env=tg_env,
            )
        self.assertTrue(res_tg["ok"])
        tg_start = [r for r in sess_tg.records if r["path"] == "/internal/sync/start"][0]["json"]
        tg_push = [r for r in sess_tg.records if r["path"] == "/internal/sync/push"][0]["query"]
        self.assertEqual("sgcli", tg_start["bot"])
        self.assertEqual("tg_cmd", tg_start["source"])
        self.assertEqual(ADMIN_UID_A, tg_start["user_id"])
        self.assertNotIn("owner_kind", tg_start)
        self.assertNotIn("owner_id", tg_start)
        self.assertNotIn("takeover_notify_channel", tg_start)
        self.assertEqual("sgcli", tg_push["bot"])

        # 2. Standalone CLI with explicit --bot main without new flags
        sess_cli = _RecordingHubSession()
        now_t2 = [0.0]

        def _adv2(dt: float) -> None:
            now_t2[0] += max(dt, 1.0)

        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(ctl, "LiveBrowserClient", side_effect=lambda *_a, **_kw: _make_mock_client(sess_cli, bot="main")),
        ):
            res_cli = cdp_bridge.run_cdp_live_bridge(
                "ws://127.0.0.1:19222/devtools/browser/c7-cli",
                mode="watch",
                timeout=0.5,
                bot="main",
                connect_fn=lambda _u, _t: (_MockPlaywright(), _MockCDPBrowser([_MockCDPContext([_MockCDPPage()])])),
                clock_fn=lambda: now_t2[0],
                sleep_fn=_adv2,
                install_signals=False,
                env=clean_env,
            )
        self.assertTrue(res_cli["ok"])
        cli_start = [r for r in sess_cli.records if r["path"] == "/internal/sync/start"][0]["json"]
        self.assertEqual("main", cli_start["bot"])
        self.assertNotIn("owner_kind", cli_start)
        self.assertNotIn("owner_id", cli_start)
        self.assertNotIn("takeover_notify_channel", cli_start)


if __name__ == "__main__":
    unittest.main()

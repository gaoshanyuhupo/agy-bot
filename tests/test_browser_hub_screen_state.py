#!/usr/bin/env python3
"""Unit & adversarial tests for Wave 2 Item 3 Part B: ER5-ER7.

Covers:
- ER5: Redacted `screen_state_token` generation (no raw URL/query/fragment/cookie/token/path),
       strict input validation rejecting empty/whitespace/int/bool/dict/list/ctrl/oversized/`../`
       with HTTP 400 + code="INVALID_ARGUMENT" before any browser action.
- ER6: Atomic pre-interaction staleness check on click/type/press/scroll across URL/nav,
       tab switch, takeover_gen, session_gen, DOM/frame/prior-action changes, with 0 underlying
       Playwright calls and HTTP 409 + code="SCREEN_STATE_STALE" + current_screen_state.
       Backward compatibility when expected_screen_state is omitted.
- ER7: Dual-engine (CamoufoxAdapter + ExternalChromiumAdapter) + MCP server + CLI parity,
       preserving server error `code` and `current_screen_state` end-to-end.
"""

from __future__ import annotations

import asyncio
import http.server
import importlib.util
import io
import json
import os
from pathlib import Path
import socketserver
import stat
import sys
import tempfile
import threading
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from browser_hub.adapters.camoufox import CamoufoxAdapter, CamoufoxError  # noqa: E402
from browser_hub.adapters.external_chromium import ExternalChromiumAdapter, ExternalChromiumError  # noqa: E402
from browser_hub.cli import main as cli_main  # noqa: E402
from browser_hub.config import load_config  # noqa: E402
from browser_hub.mcp_server import BrowserHubMCPServer  # noqa: E402

_LBS_PATH = REPO_ROOT / ".agents" / "skills" / "live-browser" / "scripts" / "live_browser_server.py"


def _load_live_browser_server():
    spec = importlib.util.spec_from_file_location("live_browser_server_ss_test", _LBS_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_private_file(path: Path, content: str, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, mode)
    return path


class _FakeMouse:
    def __init__(self, calls: list[str]) -> None:
        self._calls = calls

    async def click(self, x: float, y: float) -> None:
        self._calls.append(f"mouse.click({x},{y})")

    async def move(self, x: float, y: float) -> None:
        self._calls.append(f"mouse.move({x},{y})")

    async def wheel(self, dx: float, dy: float) -> None:
        self._calls.append(f"mouse.wheel({dx},{dy})")


class _FakeKeyboard:
    def __init__(self, calls: list[str]) -> None:
        self._calls = calls

    async def type(self, text: str, delay: int = 20) -> None:
        self._calls.append(f"keyboard.type({text})")

    async def press(self, key: str) -> None:
        self._calls.append(f"keyboard.press({key})")


class _FakeLocator:
    def __init__(self, calls: list[str], selector: str, page: "_FakePage") -> None:
        self._calls = calls
        self._selector = selector
        self._page = page

    @property
    def first(self) -> "_FakeLocator":
        return self

    async def bounding_box(self, timeout: int = 15000) -> dict[str, float]:
        self._calls.append(f"locator.box({self._selector})")
        return {"x": 10.0, "y": 20.0, "width": 40.0, "height": 20.0}

    async def click(self, timeout: int = 15000) -> None:
        self._calls.append(f"locator.click({self._selector})")

    async def fill(self, text: str, timeout: int = 15000) -> None:
        self._calls.append(f"locator.fill({self._selector},{text})")

    async def inner_text(self, timeout: int = 10000) -> str:
        self._calls.append(f"locator.inner_text({self._selector})")
        return self._page.body_text


class _FakePage:
    def __init__(self, url: str = "https://example.invalid/app?token=SECRET_TOK#frag", body_text: str = "hello") -> None:
        self.url = url
        self.body_text = body_text
        self.viewport_size = {"width": 1280, "height": 800}
        self.calls: list[str] = []
        self.mouse = _FakeMouse(self.calls)
        self.keyboard = _FakeKeyboard(self.calls)

    def locator(self, selector: str) -> _FakeLocator:
        return _FakeLocator(self.calls, selector, self)

    async def goto(self, url: str, wait_until: str = "domcontentloaded", timeout: int = 45000) -> None:
        self.calls.append(f"goto({url})")
        self.url = url


class _FakeTG:
    def has_card_for_bot(self, _bot_key: str) -> bool:
        return True

    async def tick_updates(self, force: bool = False) -> None:
        return None


def _make_hub(lbs, page: _FakePage):
    hub = object.__new__(lbs.LiveBrowserHub)
    hub.engine_mode = "async_hosted"
    hub.active_engine = "camoufox"
    hub.session_gen = 1
    hub.takeover_gen = 0
    hub.active_tab_index = 0
    hub._tab_select_rev = 0
    hub._frame_broadcast_seq = 1
    hub._screen_nav_rev = 0
    hub._screen_dom_rev = 0
    hub._screen_action_rev = 0
    hub._last_screen_url_digest = ""
    hub._last_screen_dom_digest = ""
    hub.latest_jpeg = b"\xff\xd8fakejpeg"
    hub.url = page.url
    hub.title = "Secret Page Title"
    hub.vw = 1280
    hub.vh = 800
    hub.tabs = [{"index": 0, "active": True, "url": page.url, "title": "Secret Page Title"}]
    hub._rendered_tab_cmd_ids = {}
    hub.cursor = {"x": 0, "y": 0}
    hub.quality_preset = "balanced"
    hub.config = {}
    hub.viewers = set()
    hub.active_profile = "test-prof"
    hub.active_pinned = False
    hub.active_allow_google = False
    hub.active_egress = "direct"
    hub.active_os = "windows"
    hub.active_fingerprint = {}
    hub.active_owner_bot = None
    hub.preferred_owner_bot = None
    hub.active_owner_bot_id = None
    hub.preferred_owner_bot_id = None
    hub.owner_kind = "external_harness"
    hub.owner_id = "test-owner"
    hub.takeover_notify_channel = "none"
    hub._takeover_event_seq = 0
    hub._last_handback = None
    hub.manual_launch = False
    hub.takeover = False
    hub.takeover_reason = ""
    hub.ai_status = "idle"
    hub.ai_busy_count = 0
    hub.local_token = "unit-test-local-token"
    hub.ai_allowed_event = asyncio.Event()
    hub.ai_allowed_event.set()
    hub._exec_lock = asyncio.Lock()
    hub.tg = _FakeTG()
    hub.mark_active = lambda **_kw: None
    hub._current_page = lambda: page
    hub._is_active_pinned_verified = lambda: False
    hub._is_active_dedicated_google_verified = lambda: False
    hub._is_active_external_google_verified = lambda: False
    hub._track_bg_task = lambda coro_or_task: None
    hub._schedule_settle_recapture = lambda *_a, **_kw: None

    async def _noop_async(*_a, **_kw):
        return None

    hub.broadcast_state = _noop_async
    hub._capture_once = _noop_async
    hub.wait_until_ai_allowed = _noop_async
    return hub


class TestLiveBrowserScreenStateER5ER6(unittest.TestCase):
    def setUp(self) -> None:
        self.lbs = _load_live_browser_server()

    def test_token_is_redacted_and_invalid_inputs_rejected_400(self) -> None:
        page = _FakePage(url="https://example.invalid/checkout?session=TOP_SECRET_123&cookie=abc#frag")
        hub = _make_hub(self.lbs, page)
        st = hub.state_dict(include_profiles=False)
        tok = st["screen_state_token"]
        self.assertIsInstance(tok, str)
        self.assertTrue(tok.startswith("ss1_"))
        for leak in ("example.invalid", "TOP_SECRET_123", "cookie", "frag", "/home/", "checkout"):
            self.assertNotIn(leak, tok)

        auth_ctx = {"is_tg": False, "allow_bound_owner_bot": False}
        bad_tokens = [
            "",
            "   ",
            " ss1_abc ",
            123,
            True,
            False,
            {},
            [],
            "ss1_abc\n123",
            "ss1_abc\r123",
            "ss1_abc\x00123",
            "a" * 512,
            "../secret/token",
            "..\\secret\\token",
            None,
        ]
        for bad in bad_tokens:
            res = asyncio.run(
                hub.execute_ai_action(
                    {"action": "click", "target": "#submit", "expected_screen_state": bad},
                    auth_ctx=auth_ctx,
                )
            )
            self.assertFalse(res["ok"], f"bad={bad!r}")
            self.assertEqual("INVALID_ARGUMENT", res["code"], f"bad={bad!r}")
            self.assertEqual([], page.calls, f"bad={bad!r} triggered playwright call!")

    def test_stale_detection_across_all_dimensions_and_backward_compat(self) -> None:
        page = _FakePage()
        hub = _make_hub(self.lbs, page)
        auth_ctx = {"is_tg": False, "allow_bound_owner_bot": False}

        # Backward compat: omitting expected_screen_state still works and returns screen_state_token
        ok_res = asyncio.run(hub.execute_ai_action({"action": "click", "target": "#a"}, auth_ctx=auth_ctx))
        self.assertTrue(ok_res["ok"])
        self.assertTrue(ok_res["screen_state_token"].startswith("ss1_"))
        tok0 = ok_res["screen_state_token"]
        page.calls.clear()

        # Prior mutating action invalidates older token
        hub._screen_action_rev += 1
        stale_res = asyncio.run(
            hub.execute_ai_action(
                {"action": "click", "target": "#b", "expected_screen_state": tok0},
                auth_ctx=auth_ctx,
            )
        )
        self.assertFalse(stale_res["ok"])
        self.assertEqual("SCREEN_STATE_STALE", stale_res["code"])
        self.assertEqual([], page.calls)
        tok = stale_res["current_screen_state"]
        self.assertNotEqual(tok0, tok)

        # Each state mutation invalidates token with 0 Playwright calls
        mutators = [
            lambda: setattr(page, "url", "https://example.invalid/changed"),
            lambda: setattr(hub, "active_tab_index", hub.active_tab_index + 1),
            lambda: setattr(hub, "_tab_select_rev", hub._tab_select_rev + 1),
            lambda: setattr(hub, "takeover_gen", hub.takeover_gen + 1),
            lambda: setattr(hub, "session_gen", hub.session_gen + 1),
            lambda: setattr(hub, "_frame_broadcast_seq", hub._frame_broadcast_seq + 1),
            lambda: setattr(hub, "_screen_dom_rev", hub._screen_dom_rev + 1),
        ]
        for idx, mutate in enumerate(mutators):
            mutate()
            for act_payload in (
                {"action": "click", "target": "#btn"},
                {"action": "type", "text": "secret"},
                {"action": "press", "key": "Enter"},
                {"action": "scroll", "dx": 0, "dy": 200},
            ):
                page.calls.clear()
                res = asyncio.run(
                    hub.execute_ai_action(
                        {**act_payload, "expected_screen_state": tok},
                        auth_ctx=auth_ctx,
                    )
                )
                self.assertFalse(res["ok"], f"mutator={idx} action={act_payload['action']}")
                self.assertEqual("SCREEN_STATE_STALE", res["code"])
                self.assertTrue(res["current_screen_state"].startswith("ss1_"))
                self.assertEqual([], page.calls)
            tok = hub._compute_screen_state_token(page_url=page.url)

        # Fresh matching token succeeds
        ok_fresh = asyncio.run(
            hub.execute_ai_action(
                {"action": "click", "target": "#ok", "expected_screen_state": tok},
                auth_ctx=auth_ctx,
            )
        )
        self.assertTrue(ok_fresh["ok"])
        self.assertNotEqual(tok, ok_fresh["screen_state_token"])
        self.assertTrue(any("locator.click(#ok)" in c for c in page.calls))

    def test_internal_action_http_status_mapping(self) -> None:
        from aiohttp import web

        page = _FakePage()
        hub = _make_hub(self.lbs, page)

        class _FakeReq:
            def __init__(self, body: dict) -> None:
                self.app = {"hub": hub}
                self.remote = "127.0.0.1"
                self.headers = {"X-Live-Token": hub.local_token}
                self._body = body

            async def json(self):
                return self._body

        resp_400 = asyncio.run(
            self.lbs.internal_action(_FakeReq({"action": "click", "target": "#x", "expected_screen_state": "   "}))
        )
        self.assertIsInstance(resp_400, web.Response)
        self.assertEqual(400, resp_400.status)
        body_400 = json.loads(resp_400.text)
        self.assertEqual("INVALID_ARGUMENT", body_400["code"])

        resp_409 = asyncio.run(
            self.lbs.internal_action(_FakeReq({"action": "click", "target": "#x", "expected_screen_state": "ss1_" + "0" * 32}))
        )
        self.assertEqual(409, resp_409.status)
        body_409 = json.loads(resp_409.text)
        self.assertEqual("SCREEN_STATE_STALE", body_409["code"])
        self.assertTrue(body_409["current_screen_state"].startswith("ss1_"))
        self.assertEqual([], page.calls)


class _StubHubServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True


class TestDualEngineMCPAndCLIParityER7(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(prefix="er7_bh_")
        self.root = Path(self.tmp.name)
        self.tok_file = _make_private_file(self.root / "local.token", "tok-er7-test\n")
        self.shot_dir = self.root / "shots"
        self.shot_dir.mkdir(mode=0o700)
        self.cli_log = self.root / "cli_calls.jsonl"
        self.fake_cli = self.root / "fake_ext_cli.py"
        self.fake_cli.write_text(
            "#!/usr/bin/env python3\n"
            "import json, sys, pathlib\n"
            f"log = pathlib.Path({str(self.cli_log)!r})\n"
            "args = sys.argv[1:]\n"
            "with log.open('a', encoding='utf-8') as f:\n"
            "    f.write(json.dumps(args) + '\\n')\n"
            "if 'status' in args:\n"
            "    print(json.dumps({'profile': 'ext1', 'running': True, 'cdp_port': 9222, 'cdp_bound': True}))\n"
            "elif 'cmd' in args and 'snapshot' in args:\n"
            "    print('snapshot content')\n"
            "elif 'cmd' in args and 'get' in args and 'url' in args:\n"
            "    print('https://example.invalid/ext?secret=XYZ')\n"
            "elif 'cmd' in args and 'get' in args and 'title' in args:\n"
            "    print('Ext Title')\n"
            "elif 'cmd' in args and 'tab' in args:\n"
            "    print('[0] Ext Title')\n"
            "else:\n"
            "    print('ok')\n",
            encoding="utf-8",
        )
        os.chmod(self.fake_cli, stat.S_IRWXU)

        self.hub_token = "ss1_" + "a" * 32
        self.hub_fresh_token = "ss1_" + "b" * 32
        self.hub_requests: list[tuple[str, dict]] = []
        test_case = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def _send(self, status: int, obj: dict):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/internal/status":
                    self._send(
                        200,
                        {
                            "ok": True,
                            "running": True,
                            "engine_mode": "async_hosted",
                            "engine": "camoufox",
                            "profile": "p1",
                            "session_gen": 1,
                            "takeover": False,
                            "takeover_gen": 0,
                            "url": "https://example.invalid/p1",
                            "title": "P1",
                            "tabs": [{"index": 0, "active": True, "url": "https://example.invalid/p1", "title": "P1"}],
                            "screen_state_token": test_case.hub_token,
                        },
                    )
                    return
                self._send(404, {"ok": False, "error": "not found"})

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(ln).decode("utf-8")) if ln else {}
                test_case.hub_requests.append((self.path, body))
                ess = body.get("expected_screen_state")
                if body.get("action") in ("click", "fill", "type", "press", "scroll") and ess is not None:
                    if ess != test_case.hub_token:
                        self._send(
                            409,
                            {
                                "ok": False,
                                "code": "SCREEN_STATE_STALE",
                                "error": "stale",
                                "current_screen_state": test_case.hub_fresh_token,
                            },
                        )
                        return
                self._send(
                    200,
                    {
                        "ok": True,
                        "url": "https://example.invalid/p1",
                        "title": "P1",
                        "text": "hello",
                        "screen_state_token": test_case.hub_fresh_token,
                    },
                )

        self.srv = _StubHubServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

        cfg_path = _make_private_file(
            self.root / "config.json",
            json.dumps(
                {
                    "hub_url": f"http://127.0.0.1:{self.port}",
                    "local_token_file": str(self.tok_file),
                    "screenshot_dir": str(self.shot_dir),
                    "external_chromium_cli": str(self.fake_cli),
                    "default_profile": "ext1",
                }
            ),
        )
        self.cfg = load_config(env={"BROWSER_HUB_CONFIG_FILE": str(cfg_path), "HOME": str(self.root)})

    def tearDown(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def test_camoufox_adapter_preserves_codes_and_tokens(self) -> None:
        ad = CamoufoxAdapter(self.cfg)
        st = ad.status()
        self.assertEqual(self.hub_token, st["screen_state_token"])
        self.assertEqual(self.hub_token, ad.tabs()["screen_state_token"])
        self.assertEqual(self.hub_fresh_token, ad.open("https://example.invalid/p1")["screen_state_token"])
        self.assertEqual(self.hub_fresh_token, ad.snapshot()["screen_state_token"])

        # Client-side invalid token rejected before HTTP
        before = len(self.hub_requests)
        with self.assertRaises(CamoufoxError) as ctx_inv:
            ad.click("#btn", expected_screen_state="../bad")
        self.assertEqual("INVALID_ARGUMENT", ctx_inv.exception.code)
        self.assertEqual(400, ctx_inv.exception.status_code)
        self.assertEqual(before, len(self.hub_requests))

        # Server 409 SCREEN_STATE_STALE code & current_screen_state preserved
        with self.assertRaises(CamoufoxError) as ctx_stale:
            ad.click("#btn", expected_screen_state="ss1_" + "f" * 32)
        self.assertEqual("SCREEN_STATE_STALE", ctx_stale.exception.code)
        self.assertEqual(409, ctx_stale.exception.status_code)
        self.assertEqual(self.hub_fresh_token, ctx_stale.exception.data.get("current_screen_state"))

    def test_external_chromium_screen_state_blocks_subprocess_mutations(self) -> None:
        ext = ExternalChromiumAdapter(self.cfg)
        st = ext.status(profile="ext1")
        self.assertTrue(st["screen_state_token"].startswith("ss1_"))
        snap = ext.snapshot(profile="ext1")
        tok = snap["screen_state_token"]
        self.assertNotIn("XYZ", tok)
        self.assertNotIn("example.invalid", tok)

        # Navigate -> old token must fail with 0 cmd click/fill/keyboard/press/scroll invocations
        nav = ext.open("https://example.invalid/next", profile="ext1")
        self.assertNotEqual(tok, nav["screen_state_token"])
        self.cli_log.write_text("", encoding="utf-8")

        for fn in (
            lambda: ext.click("#go", profile="ext1", expected_screen_state=tok),
            lambda: ext.type_text("hi", profile="ext1", selector="#in", expected_screen_state=tok),
            lambda: ext.press("Enter", profile="ext1", expected_screen_state=tok),
            lambda: ext.scroll(dy=100, profile="ext1", expected_screen_state=tok),
        ):
            with self.assertRaises(ExternalChromiumError) as ctx:
                fn()
            self.assertEqual("SCREEN_STATE_STALE", ctx.exception.code)
            self.assertEqual(409, ctx.exception.status_code)
            self.assertEqual(nav["screen_state_token"], ctx.exception.current_screen_state)

        with self.assertRaises(ExternalChromiumError) as ctx_bad:
            ext.click("#go", profile="ext1", expected_screen_state="bad\x00tok")
        self.assertEqual("INVALID_ARGUMENT", ctx_bad.exception.code)
        self.assertEqual("", self.cli_log.read_text(encoding="utf-8"))

        # Fresh token works and rotates token
        clicked = ext.click("#go", profile="ext1", expected_screen_state=nav["screen_state_token"])
        self.assertTrue(clicked["ok"])
        self.assertNotEqual(nav["screen_state_token"], clicked["screen_state_token"])

    def test_mcp_and_cli_schema_and_error_propagation(self) -> None:
        mcp = BrowserHubMCPServer(self.cfg)
        try:
            # additionalProperties: false stays strict
            bad_resp = mcp.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_click",
                        "arguments": {"target": "#a", "unexpected_extra": True},
                    },
                }
            )
            self.assertTrue(bad_resp["result"]["isError"])

            # Stale error through MCP preserves code + current_screen_state
            stale_resp = mcp.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "browser_click",
                        "arguments": {
                            "target": "#a",
                            "engine": "camoufox",
                            "expected_screen_state": "ss1_" + "9" * 32,
                        },
                    },
                }
            )
            self.assertTrue(stale_resp["result"]["isError"])
            sc = stale_resp["result"]["structuredContent"]
            self.assertEqual("SCREEN_STATE_STALE", sc["code"])
            self.assertEqual(self.hub_fresh_token, sc["current_screen_state"])

            # CLI --expected-screen-state JSON error preserves code + current_screen_state
            buf = io.StringIO()
            with mock.patch.object(sys, "stdout", buf):
                rc = cli_main(
                    [
                        "click",
                        "#a",
                        "--engine",
                        "camoufox",
                        "--expected-screen-state",
                        "ss1_" + "8" * 32,
                        "--json",
                    ],
                    config=self.cfg,
                    server=mcp,
                )
            self.assertEqual(1, rc)
            cli_err = json.loads(buf.getvalue())
            self.assertEqual("SCREEN_STATE_STALE", cli_err["code"])
            self.assertEqual(self.hub_fresh_token, cli_err["current_screen_state"])
        finally:
            mcp.close()


if __name__ == "__main__":
    unittest.main()

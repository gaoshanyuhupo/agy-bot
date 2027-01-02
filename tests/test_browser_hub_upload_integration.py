#!/usr/bin/env python3
"""Cross-layer upload schema, transport and redaction regression tests (no browser)."""
from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from browser_hub.adapters.camoufox import CamoufoxAdapter, CamoufoxError  # noqa: E402
from browser_hub.adapters.external_chromium import ExternalChromiumAdapter  # noqa: E402
from browser_hub.cli import main as cli_main  # noqa: E402
from browser_hub.config import BrowserHubConfig  # noqa: E402
from browser_hub.mcp_server import BrowserHubMCPServer  # noqa: E402
from browser_hub.upload_policy import UploadError  # noqa: E402


class UploadIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.media = self.root / "hidden.mp4"
        self.media.write_bytes(b"synthetic media")
        self.cfg = BrowserHubConfig()
        self.env = mock.patch.dict(os.environ, {"BROWSER_HUB_UPLOAD_ROOTS": str(self.root)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def request(self, **extras):
        return {"files": [str(self.media)], "session_gen": 3, "selector": 'input[type="file"]', **extras}

    def test_mcp_tools_list_call_both_engines(self):
        cam, chromium = mock.Mock(), mock.Mock()
        srv = BrowserHubMCPServer(self.cfg, camoufox=cam, chromium=chromium)
        self.addCleanup(srv.close)
        for engine, adapter in (("camoufox", cam), ("chromium", chromium), ("external_chromium", chromium)):
            with self.subTest(engine=engine):
                adapter.set_input_files.return_value = {"ok": True, "data": {"cookie": "synthetic-session", "path": "/srv/private/media.mp4"}}
                result = srv.call_tool("browser_set_input_files", self.request(engine=engine))
                adapter.set_input_files.assert_called_with([str(self.media)], session_gen=3, selector='input[type="file"]')
                self.assertTrue(result["ok"])
                self.assertNotIn("synthetic-session", json.dumps(result))
                self.assertNotIn("/srv/private", json.dumps(result))
        incoming = io.BytesIO((json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}) + "\n").encode())
        outgoing = io.BytesIO()
        self.assertEqual(srv.serve_stdio(stdin=incoming, stdout=outgoing, install_signals=False), 0)
        tools = json.loads(outgoing.getvalue())["result"]["tools"]
        self.assertIn("browser_set_input_files", {tool["name"] for tool in tools})

    def test_mcp_runtime_not_only_schema(self):
        cam = mock.Mock()
        srv = BrowserHubMCPServer(self.cfg, camoufox=cam, chromium=mock.Mock())
        self.addCleanup(srv.close)
        invalid = [
            {"files": [], "session_gen": 3, "selector": "input"},
            {"files": [str(self.media)], "session_gen": 3},
            self.request(chooser_id="other"), self.request(trigger_selector="button"),
            self.request(session_gen=True), self.request(session_gen=0),
            self.request(files="not-list"), self.request(files=[42]),
            self.request(files=["\x00"]), self.request(selector="javascript:alert(1)"),
            self.request(selector="--unsafe"), self.request(timeout_ms=30001),
        ]
        for request in invalid:
            with self.subTest(request=request), self.assertRaises(ValueError):
                srv.call_tool("browser_set_input_files", request)
        cam.set_input_files.assert_not_called()

    def test_adapter_never_follows_redirects(self):
        import urllib.request

        adapter = CamoufoxAdapter(self.cfg)
        handlers = [handler for handler in adapter._opener.handlers
                    if isinstance(handler, urllib.request.HTTPRedirectHandler)]
        self.assertEqual(len(handlers), 1)
        request = urllib.request.Request("http://127.0.0.1:8765/internal/upload",
                                         data=b"synthetic", method="POST")
        for code in (301, 302, 303, 307, 308):
            self.assertIsNone(handlers[0].redirect_request(
                request, None, code, "redirect", {}, "https://example.invalid/upload"))

    def test_adapter_config_upload_roots_fallback_without_env(self):
        cfg = BrowserHubConfig(
            upload_roots=(str(self.root),),
            max_upload_mb=1024,
            max_upload_total_mb=1024,
        )
        adapter = CamoufoxAdapter(cfg)
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(adapter, "_request", return_value={"ok": True, "count": 1}) as network:
                result = adapter.set_input_files([str(self.media)], session_gen=3, selector="input")
                self.assertTrue(result["ok"])
                network.assert_called_once()
            with mock.patch.object(adapter, "_request") as network:
                with self.assertRaises(UploadError) as caught:
                    adapter.set_input_files(["/etc/passwd"], session_gen=3, selector="input")
                self.assertEqual(caught.exception.code, "UPLOAD_PATH_DENIED")
                network.assert_not_called()
        with mock.patch.dict(os.environ, {"BROWSER_HUB_UPLOAD_ROOTS": ""}, clear=True):
            with mock.patch.object(adapter, "_request") as network:
                with self.assertRaises(UploadError) as caught:
                    adapter.set_input_files([str(self.media)], session_gen=3, selector="input")
                self.assertEqual(caught.exception.code, "UPLOAD_DISABLED")
                network.assert_not_called()

    def test_external_chromium_adapter_upload_config_roots_and_empty_env_disable(self):
        cfg = BrowserHubConfig(
            default_profile="work",
            upload_roots=(str(self.root),),
            max_upload_mb=1024,
            max_upload_total_mb=1024,
        )
        ext = ExternalChromiumAdapter(cfg)
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(CamoufoxAdapter, "_request", return_value={"ok": True, "count": 1}) as network:
                result = ext.upload([str(self.media)], session_gen=3, selector="input", profile="work")
                self.assertTrue(result["ok"])
                self.assertEqual(result["count"], 1)
                network.assert_called_once()
            with mock.patch.object(CamoufoxAdapter, "_request") as network:
                with self.assertRaises(UploadError) as caught:
                    ext.upload(["/etc/passwd"], session_gen=3, selector="input", profile="work")
                self.assertEqual(caught.exception.code, "UPLOAD_PATH_DENIED")
                network.assert_not_called()
        for empty_key in ("BROWSER_HUB_UPLOAD_ROOTS", "AGY_LIVE_BROWSER_UPLOAD_ROOTS"):
            with self.subTest(empty_key=empty_key), mock.patch.dict(os.environ, {empty_key: ""}, clear=True):
                with mock.patch.object(CamoufoxAdapter, "_request") as network:
                    with self.assertRaises(UploadError) as caught:
                        ext.upload([str(self.media)], session_gen=3, selector="input", profile="work")
                    self.assertEqual(caught.exception.code, "UPLOAD_DISABLED")
                    network.assert_not_called()

    def test_adapter_preflight_denials_no_network(self):
        adapter = CamoufoxAdapter(self.cfg)
        with mock.patch.object(adapter, "_request") as network:
            for path in (str(self.root / "missing.mp4"), "/etc/passwd", str(self.root / ".env")):
                with self.subTest(path=path), self.assertRaises(UploadError):
                    adapter.set_input_files([path], session_gen=3, selector="input")
            network.assert_not_called()

    def test_adapter_remote_hub_denied_no_file_or_network(self):
        cfg = BrowserHubConfig(hub_url="https://example.invalid:443", allow_remote_hub=True)
        adapter = CamoufoxAdapter(cfg)
        with mock.patch("browser_hub.adapters.camoufox.UploadPolicy") as policy, mock.patch.object(adapter, "_request") as network:
            with self.assertRaises(UploadError):
                adapter.set_input_files([str(self.media)], session_gen=3, selector="input")
            policy.assert_not_called()
            network.assert_not_called()

    def test_adapter_success_and_exception_recursive_redaction(self):
        adapter = CamoufoxAdapter(self.cfg)
        fake_token = "ghp_" + "SyntheticToken1234567890"
        fake_header = " ".join(("Bearer", "synthetic12345678"))
        with mock.patch.object(adapter, "_request", return_value={"ok": True, "data": {"stderr": fake_token, "basename": fake_token + ".mp4", "nested": [{"Authorization": fake_header}]}}):
            result = adapter.set_input_files([str(self.media)], session_gen=3, selector="input")
            self.assertNotIn(fake_token, json.dumps(result))
            self.assertNotIn("synthetic12345678", json.dumps(result))
        exc = CamoufoxError("private failure", data={"stderr": fake_token, "nested": {"token": "synthetic-secret"}})
        with mock.patch.object(adapter, "_request", side_effect=exc):
            with self.assertRaises(CamoufoxError) as caught:
                adapter.set_input_files([str(self.media)], session_gen=3, selector="input")
            self.assertEqual(str(caught.exception), "Upload request failed")
            self.assertEqual(caught.exception.data, {})

    def test_cli_success_and_runtime_failure(self):
        cam = mock.Mock()
        cam.set_input_files.return_value = {"ok": True, "count": 1}
        srv = BrowserHubMCPServer(self.cfg, camoufox=cam, chromium=mock.Mock())
        self.addCleanup(srv.close)
        args = ["set-input-files", "--selector", 'input[type="file"]', "--session-gen", "3", "--json", "--", str(self.media)]
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            rc = cli_main(args, config=self.cfg, server=srv)
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(output.getvalue())["ok"])
        args[args.index("3")] = "0"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli_main(args, config=self.cfg, server=srv), 1)

    def test_public_export_and_gate_coverage(self):
        # Private exporter is intentionally absent from public clones.
        exporter = ROOT / "scripts" / "export_public.py"
        if exporter.is_file():
            import importlib.util
            spec = importlib.util.spec_from_file_location("upload_test_exporter", exporter)
            module = importlib.util.module_from_spec(spec)
            with mock.patch.dict(sys.modules, {spec.name: module}):
                spec.loader.exec_module(module)
            for name in ("policy", "execution", "external", "integration"):
                self.assertIn(f"tests/test_browser_hub_upload_{name}.py", module.CORE_SYNC_EXACT)
            self.assertIn("browser_hub/", module.CORE_SYNC_PREFIXES)
        gate = (ROOT / "scripts" / "verify_gate.py").read_text()
        self.assertIn('"test_browser_hub*.py"', gate)
        self.assertIn('"browser_hub"', gate)


if __name__ == "__main__":
    unittest.main()

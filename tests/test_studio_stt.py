#!/usr/bin/env python3
"""Offline STT security acceptance tests (W2-C1–C4/C8)."""

from __future__ import annotations

import ast
import asyncio
import json
import io
from pathlib import Path
import socket
import stat
import tempfile
import unittest
from unittest import mock

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from studio import stt_service as stt
from studio.gateway_service import GatewayService, _PinnedResolver

ROOT = Path(__file__).resolve().parents[1]
SENTINEL = "EXAMPLE_" + "STT_SENTINEL_891734"
ORIGIN = "https://studio.example.test"
WEBM = b"\x1a\x45\xdf\xa3" + b"synthetic-audio"


def multipart(audio=WEBM, mime="audio/webm", *, count=1):
    boundary = "STT_TEST_BOUNDARY"
    body = bytearray()
    for i in range(count):
        body.extend(
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
                f'filename="test{i}.webm"\r\nContent-Type: {mime}\r\n\r\n'
            ).encode()
        )
        body.extend(audio)
        body.extend(b"\r\n")
    body.extend(f"--{boundary}--\r\n".encode())
    return bytes(body), f"multipart/form-data; boundary={boundary}"


class STTHTTPTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "config" / "studio_stt.json"
        self.audit = mock.Mock()
        self.auth = mock.Mock()
        self.auth.extract_client_ip.return_value = "127.0.0.1"
        self.auth.check_same_origin.side_effect = lambda req, **kw: (
            req.headers.get("Origin") == ORIGIN,
            "origin denied",
        )
        self.auth.check_csrf.side_effect = lambda req, sess: (
            req.headers.get("X-Studio-CSRF") == "test-csrf",
            "csrf denied",
        )
        self.role = "admin"
        self.authenticated = True
        self.must_change = False

        async def authenticate(req):
            if not self.authenticated:
                return False, None, "revoked", 401
            if self.must_change:
                return False, None, "password change required", 403
            return True, {"role": self.role, "user_id": 123, "must_change_password": False}, "", 200

        self.auth.authenticate_request = mock.AsyncMock(side_effect=authenticate)
        self.secrets = mock.Mock()
        self.backend = self.secrets.secret_store.openbao
        self.backend.is_available.return_value = True
        self.backend.put_secret = mock.AsyncMock(
            return_value={"backend": "openbao", "mount": "test", "path": "stt/example", "field": "api_key"}
        )
        self.backend.get_secret = mock.AsyncMock(return_value=SENTINEL)
        self.secrets.secret_store.resolve_gateway_secret = mock.AsyncMock(return_value=SENTINEL)
        self.gateway = GatewayService(self.auth, self.secrets, self.audit)
        self.service = stt.STTService(self.auth, self.secrets, self.audit, self.gateway, config_path=self.path)
        self.transcribe = mock.AsyncMock(return_value={"text": "synthetic transcript"})
        self.service._transcribe = self.transcribe
        app = web.Application(client_max_size=stt.MAX_MULTIPART_BYTES)
        app.router.add_get("/api/stt/config", self.service.handle_get_config)
        app.router.add_put("/api/stt/config", self.service.handle_put_config)
        app.router.add_post("/api/stt/transcribe", self.service.handle_transcribe)
        self.client = TestClient(TestServer(app))
        await self.client.start_server()
        self.addAsyncCleanup(self.client.close)
        self.addAsyncCleanup(self.service.close_all)

    def headers(self, content_type="application/json"):
        return {
            "Origin": ORIGIN,
            "Sec-Fetch-Site": "same-origin",
            "X-Studio-CSRF": "test-csrf",
            "Content-Type": content_type,
        }

    def config(self, **changes):
        result = {
            "mode": "server",
            "language": "auto",
            "provider_type": "custom",
            "gateway_id": "",
            "base_url": "http://127.0.0.1:8000/v1",
            "model": "whisper-1",
        }
        result.update(changes)
        return result

    async def save(self, **changes):
        return await self.client.put("/api/stt/config", json=self.config(**changes), headers=self.headers())

    async def audio(self, audio=WEBM, mime="audio/webm", *, count=1, headers=None):
        body, ct = multipart(audio, mime, count=count)
        return await self.client.post("/api/stt/transcribe", data=io.BytesIO(body), headers=headers or self.headers(ct))

    async def test_c1_four_layer_gate_matrix_and_live_revocation(self):
        cases = [
            ("origin", 403),
            ("fetch", 403),
            ("type", 415),
            ("anonymous", 401),
            ("readonly", 403),
            ("csrf", 403),
            ("must_change", 403),
        ]
        for route in ("config", "transcribe"):
            for case, expected in cases:
                with self.subTest(route=route, case=case):
                    self.role, self.authenticated, self.must_change = "admin", True, False
                    raw, ct = (
                        (json.dumps(self.config()).encode(), "application/json") if route == "config" else multipart()
                    )
                    headers = self.headers(ct)
                    if case == "origin":
                        headers["Origin"] = "https://evil.example.test"
                    if case == "fetch":
                        headers["Sec-Fetch-Site"] = "cross-site"
                    if case == "type":
                        headers["Content-Type"] = "text/plain"
                    if case == "csrf":
                        headers.pop("X-Studio-CSRF")
                    if case == "anonymous":
                        self.authenticated = False
                    if case == "readonly":
                        self.role = "readonly"
                    if case == "must_change":
                        self.must_change = True
                    method = self.client.put if route == "config" else self.client.post
                    with mock.patch.object(self.service, "_read_audio", new_callable=mock.AsyncMock) as read_audio:
                        response = await method(f"/api/stt/{route}", data=raw, headers=headers)
                        self.assertEqual(response.status, expected, await response.text())
                        read_audio.assert_not_called()
                    self.assertFalse(self.path.exists())
                    self.backend.put_secret.assert_not_called()
                    self.transcribe.assert_not_called()
        self.authenticated, self.must_change, self.role = True, False, "admin"
        self.assertEqual((await self.save()).status, 200)
        self.role = "readonly"
        self.assertEqual((await self.audio()).status, 403)
        self.authenticated = False
        self.assertEqual((await self.client.get("/api/stt/config")).status, 401)

    async def test_c2_dangerous_fields_rejected_at_every_depth(self):
        for key in ("api_key_cmd", "api_key_file", "secret_ref", "unknown"):
            for value in ("echo forbidden", {"nested": {key: "forbidden"}}):
                payload = self.config(**{key: value})
                response = await self.client.put("/api/stt/config", json=payload, headers=self.headers())
                self.assertEqual(response.status, 400, await response.text())
        self.backend.put_secret.assert_not_called()
        self.assertFalse(self.path.exists())

    async def test_c2_provider_switch_clears_custom_secret_and_rejects_gateway_key(self):
        response = await self.save(api_key=SENTINEL)
        self.assertEqual(response.status, 200, await response.text())
        gateway = self.config(provider_type="gateway", gateway_id="demo")
        response = await self.client.put("/api/stt/config", json=gateway, headers=self.headers())
        self.assertEqual(response.status, 200, await response.text())
        data = await response.json()
        self.assertFalse(data["has_api_key"])
        persisted = json.loads(self.path.read_text())
        self.assertNotIn("secret_ref", persisted)

        custom = self.config(provider_type="custom", gateway_id="", base_url="http://127.0.0.1:8000/v1")
        response = await self.client.put("/api/stt/config", json=custom, headers=self.headers())
        self.assertEqual(response.status, 200, await response.text())
        self.assertFalse((await response.json())["has_api_key"])
        self.assertNotIn("secret_ref", json.loads(self.path.read_text()))

        self.backend.put_secret.reset_mock()
        response = await self.client.put(
            "/api/stt/config", json=self.config(provider_type="gateway", api_key=SENTINEL), headers=self.headers()
        )
        self.assertEqual(response.status, 400, await response.text())
        self.backend.put_secret.assert_not_called()

    async def test_c3_openbao_unavailable_preserves_old_config_no_fallback(self):
        self.assertEqual((await self.save()).status, 200)
        before = self.path.read_bytes()
        self.backend.is_available.return_value = False
        response = await self.save(api_key=SENTINEL)
        self.assertIn(response.status, (400, 503), await response.text())
        self.assertEqual(self.path.read_bytes(), before)
        self.secrets.secret_store.local_0600.put_secret.assert_not_called()
        self.backend.put_secret.assert_not_called()

    async def test_c3_secret_redaction_permissions_mask_and_origin_change(self):
        response = await self.save(api_key=SENTINEL)
        self.assertEqual(response.status, 200, await response.text())
        self.assertNotIn(SENTINEL, self.path.read_text())
        self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.path.parent.stat().st_mode), 0o700)
        original_ref = json.loads(self.path.read_text())["secret_ref"]
        for role in ("admin", "readonly"):
            self.role = role
            response = await self.client.get("/api/stt/config")
            self.assertEqual(response.status, 200)
            data = await response.json()
            text = json.dumps(data)
            self.assertNotIn(SENTINEL, text)
            self.assertNotIn(str(self.path), text)
            self.assertNotIn("Authorization", text)
            self.assertTrue(data["has_api_key"])
        self.role = "admin"
        self.backend.put_secret.reset_mock()
        response = await self.save(api_key="********")
        self.assertEqual(response.status, 200, await response.text())
        self.assertEqual(json.loads(self.path.read_text())["secret_ref"], original_ref)
        self.backend.put_secret.assert_not_called()
        response = await self.save(base_url="http://127.0.0.1:8001/v1")
        self.assertEqual(response.status, 200, await response.text())
        self.assertFalse(json.loads(self.path.read_text()).get("secret_ref"))
        self.assertNotIn(SENTINEL, str(self.audit.mock_calls))

    async def test_c2_ssrf_matrix_mixed_dns_and_loopback(self):
        metadata = ".".join(("169", "254", "169", "254"))
        blocked = [
            "file:///etc/passwd",
            "ftp://api.example.test",
            "https://" + "user:pass" + chr(64) + "api.example.test",
            "http://" + metadata,
            "http://[fe80::1]",
            "http://[::ffff:" + metadata + "]",
            "http://" + ".".join(("10", "0", "0", "1")) + "/v1",
            "http://" + ".".join(("192", "168", "1", "2")) + "/v1",
            "http://[::]/v1",
        ]
        for url in blocked:
            with self.subTest(url=url), self.assertRaises(ValueError):
                await self.service._checked_target(url)
        for url in ("http://127.0.0.1:8000/v1", "http://localhost:8000/v1", "http://[::1]:8000/v1"):
            norm, records = await self.service._checked_target(url)
            self.assertEqual(norm, url)
            self.assertTrue(records)
        loop = asyncio.get_running_loop()
        answers = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (".".join(("93", "184", "216", "34")), 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (metadata, 443)),
        ]
        with mock.patch.object(loop, "getaddrinfo", new=mock.AsyncMock(return_value=answers)):
            with self.assertRaises(ValueError):
                await self.service._checked_target("https://api.example.test/v1")

    async def test_c2_c3_c4_upstream_redirect_timeout_cap_redaction_no_audio_writes(self):
        config = self.config(base_url="https://api.example.test/v1")
        config["secret_ref"] = {"backend": "openbao", "path": "example"}
        records = [
            {
                "hostname": "api.example.test",
                "host": ".".join(("93", "184", "216", "34")),
                "port": 443,
                "family": socket.AF_INET,
                "proto": 6,
                "flags": 0,
            }
        ]
        self.service._checked_target = mock.AsyncMock(return_value=(config["base_url"], records))
        # All HTTP is mocked; the real transport is never constructed or opened.
        response = mock.MagicMock()
        response.__aenter__.return_value = response
        client = mock.MagicMock()
        client.__aenter__.return_value = client
        client.post.return_value = response
        method = stt.STTService._transcribe.__get__(self.service)
        for status, raw in [
            (200, b'{"text":"hello"}'),
            (301, b"redirect"),
            (302, b"redirect"),
            (307, b"redirect"),
            (308, b"redirect"),
            (500, SENTINEL.encode()),
            (200, b"x" * (stt.MAX_RESPONSE_BYTES + 1)),
        ]:
            with self.subTest(status=status, length=len(raw)):
                response.status = status
                response.content.read = mock.AsyncMock(side_effect=[raw, b""])

                async def chunks(size):
                    for offset in range(0, len(raw), size):
                        yield raw[offset : offset + size]

                response.content.iter_chunked = chunks
                with (
                    mock.patch.object(stt.aiohttp, "ClientSession", return_value=client) as session,
                    mock.patch.object(stt.aiohttp, "TCPConnector"),
                    mock.patch("builtins.open", side_effect=AssertionError("audio disk write")),
                    mock.patch("os.open", side_effect=AssertionError("audio disk write")),
                ):
                    if status == 200 and len(raw) < stt.MAX_RESPONSE_BYTES:
                        self.assertEqual(await method(config, WEBM, "audio/webm"), {"text": "hello"})
                    else:
                        with self.assertLogs("studio.stt_service", "WARNING") as logs:
                            with self.assertRaises((RuntimeError, ValueError)):
                                await method(config, WEBM, "audio/webm")
                        self.assertNotIn(SENTINEL, "\n".join(logs.output))
                    self.assertFalse(client.post.call_args.kwargs["allow_redirects"])
                    self.assertEqual(session.call_args.kwargs["timeout"].total, 30.0)
                    self.assertEqual(session.call_args.kwargs["timeout"].connect, 5.0)
        client.post.side_effect = asyncio.TimeoutError(SENTINEL)
        with (
            mock.patch.object(stt.aiohttp, "ClientSession", return_value=client),
            mock.patch.object(stt.aiohttp, "TCPConnector"),
            self.assertLogs("studio.stt_service", "WARNING") as logs,
        ):
            with self.assertRaises(RuntimeError):
                await method(config, WEBM, "audio/webm")
        self.assertNotIn(SENTINEL, "\n".join(logs.output))

    async def test_c4_direct_handler_cancellation_releases_slot(self):
        started = asyncio.Event()

        async def blocked(*args):
            started.set()
            await asyncio.Event().wait()

        self.transcribe.side_effect = blocked
        request = mock.Mock()
        request.headers = self.headers("multipart/form-data")
        with mock.patch.object(self.service, "_read_audio", new=mock.AsyncMock(return_value=(WEBM, "audio/webm"))):
            task = asyncio.create_task(self.service.handle_transcribe(request))
            await asyncio.wait_for(started.wait(), 2.0)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        self.assertEqual(self.service._semaphore._value, stt.MAX_CONCURRENT_TRANSCRIBES)

    async def test_c2_nested_command_and_gateway_command_never_execute(self):
        response = await self.client.put(
            "/api/stt/config", json=self.config(model={"api_key_cmd": "never execute"}), headers=self.headers()
        )
        self.assertEqual(response.status, 400)
        self.gateway._read_raw_entries = mock.Mock(
            return_value=[{"id": "command", "base_url": "http://127.0.0.1/v1", "api_key_cmd": "never execute"}]
        )
        config = self.config(provider_type="gateway", gateway_id="command")
        with mock.patch.object(stt.aiohttp, "ClientSession") as session:
            with self.assertRaises(ValueError):
                await stt.STTService._transcribe(self.service, config, WEBM, "audio/webm")
            session.assert_not_called()
        self.backend.get_secret.assert_not_called()

    async def test_c4_bounded_configuration_body(self):
        self.assertEqual((await self.save()).status, 200)
        before = self.path.read_bytes()
        response = await self.client.put(
            "/api/stt/config", data=b" " * (stt.MAX_CONFIG_BYTES + 1), headers=self.headers()
        )
        self.assertEqual(response.status, 413)
        self.assertEqual(self.path.read_bytes(), before)
        self.backend.put_secret.assert_not_called()

    async def test_c3_openbao_write_failure_preserves_config(self):
        self.assertEqual((await self.save()).status, 200)
        before = self.path.read_bytes()
        self.backend.put_secret.side_effect = OSError(SENTINEL)
        response = await self.save(api_key=SENTINEL)
        self.assertEqual(response.status, 503)
        self.assertNotIn(SENTINEL, await response.text())
        self.assertEqual(self.path.read_bytes(), before)
        self.secrets.secret_store.local_0600.put_secret.assert_not_called()

    async def test_c4_fragmented_json_and_bounded_upstream_read(self):
        payload = json.dumps(self.config()).encode()

        async def fragments():
            for offset in range(0, len(payload), 3):
                yield payload[offset : offset + 3]
                await asyncio.sleep(0)

        response = await self.client.put("/api/stt/config", data=fragments(), headers=self.headers())
        self.assertEqual(response.status, 200, await response.text())
        stream = mock.Mock()
        stream.read = mock.AsyncMock(side_effect=[b'{"text":', b'"fragmented"}', b""])
        raw = await stt._bounded_read(stream, stt.MAX_RESPONSE_BYTES)
        self.assertEqual(json.loads(raw), {"text": "fragmented"})

    async def test_c4_chunked_multipart_overhead_limit(self):
        # Count wire overhead, not only file bytes: a large non-file field must abort too.
        boundary = "STT_OVERHEAD_TEST"
        raw = (
            f'--{boundary}\r\nContent-Disposition: form-data; name="padding"\r\n\r\n'.encode()
            + b"p" * (stt.MAX_MULTIPART_BYTES + 1)
            + f"\r\n--{boundary}--\r\n".encode()
        )

        async def chunks():
            for offset in range(0, len(raw), 65536):
                yield raw[offset : offset + 65536]

        response = await self.client.post(
            "/api/stt/transcribe", data=chunks(), headers=self.headers(f"multipart/form-data; boundary={boundary}")
        )
        self.assertEqual(response.status, 413, await response.text())
        self.transcribe.assert_not_called()
        self.backend.get_secret.assert_not_called()

    async def test_c4_mime_magic_empty_multiple_malformed(self):
        self.assertEqual((await self.save()).status, 200)
        for body, mime, count, expected in [
            (b"", "audio/webm", 1, 400),
            (WEBM, "text/plain", 1, 415),
            (b"not-a-container", "audio/webm", 1, 415),
            (WEBM, "audio/webm", 2, 400),
            (WEBM, "audio/webm;codecs=opus", 1, 200),
            (b"OggSsynthetic", "audio/ogg", 1, 200),
            (b"RIFF0000WAVEsynthetic", "audio/wav", 1, 200),
            (b"ID3synthetic", "audio/mpeg", 1, 200),
            (b"\x00\x00\x00\x18ftypsynthetic", "audio/mp4", 1, 200),
            (b"fLaCsynthetic", "audio/flac", 1, 200),
        ]:
            with self.subTest(mime=mime, count=count, body=body[:16]):
                response = await self.audio(body, mime, count=count)
                self.assertEqual(response.status, expected, await response.text())
        self.assertEqual(self.transcribe.call_args_list[0].args[-1], "audio/webm")
        response = await self.client.post(
            "/api/stt/transcribe",
            data=b"invalid multipart",
            headers=self.headers("multipart/form-data; boundary=missing"),
        )
        self.assertEqual(response.status, 400, await response.text())

    async def test_c4_audio_exact_limit_and_chunked_overflow(self):
        self.assertEqual((await self.save()).status, 200)
        audio = WEBM[:4] + b"x" * (stt.MAX_AUDIO_BYTES - 4)
        self.assertEqual((await self.audio(audio)).status, 200)
        self.transcribe.reset_mock()
        self.assertEqual((await self.audio(audio + b"x")).status, 413)
        raw, ct = multipart(audio + b"x" * 65536)

        async def chunks():
            for offset in range(0, len(raw), 65536):
                yield raw[offset : offset + 65536]

        response = await self.client.post("/api/stt/transcribe", data=chunks(), headers=self.headers(ct))
        self.assertEqual(response.status, 413, await response.text())
        self.transcribe.assert_not_called()

    async def test_c4_queue_timeout_and_cancellation_release(self):
        self.assertEqual((await self.save()).status, 200)
        started = asyncio.Event()
        release = asyncio.Event()

        async def blocked(*args):
            started.set()
            await release.wait()
            return {"text": "done"}

        self.transcribe.side_effect = blocked
        with mock.patch.object(stt, "QUEUE_WAIT_TIMEOUT_SEC", 0.02):
            tasks = [asyncio.create_task(self.audio()) for _ in range(stt.MAX_CONCURRENT_TRANSCRIBES)]
            await asyncio.wait_for(started.wait(), 2.0)
            try:
                response = await self.audio()
                self.assertEqual(response.status, 429, await response.text())
            finally:
                release.set()
                await asyncio.gather(*tasks)
        self.assertEqual(self.service._semaphore._value, stt.MAX_CONCURRENT_TRANSCRIBES)


class STTStaticAndDNS(unittest.IsolatedAsyncioTestCase):
    def test_c4_frozen_limits_and_zero_shell_or_audio_disk(self):
        for name, expected in {
            "MAX_AUDIO_BYTES": 10 * 1024 * 1024,
            "MAX_MULTIPART_BYTES": 10 * 1024 * 1024 + 128 * 1024,
            "MAX_CONCURRENT_TRANSCRIBES": 4,
            "QUEUE_WAIT_TIMEOUT_SEC": 2.0,
            "CONNECT_TIMEOUT_SEC": 5.0,
            "TOTAL_TIMEOUT_SEC": 30.0,
            "MAX_RESPONSE_BYTES": 512 * 1024,
            "MAX_CONFIG_BYTES": 32 * 1024,
        }.items():
            self.assertEqual(getattr(stt, name), expected, name)
        tree = ast.parse(Path(stt.__file__).read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                self.assertFalse(any(n.name in ("subprocess", "tempfile") for n in node.names))
            if isinstance(node, ast.ImportFrom):
                self.assertNotIn(node.module, ("subprocess", "tempfile"))
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, ("system", "popen", "Popen", "create_subprocess_shell"))

    async def test_c2_pinned_resolver_never_reresolves(self):
        records = [
            {
                "hostname": "api.example.test",
                "host": ".".join(("93", "184", "216", "34")),
                "port": 443,
                "family": socket.AF_INET,
                "proto": socket.IPPROTO_TCP,
                "flags": 0,
            }
        ]
        resolver = _PinnedResolver("api.example.test", 443, records)
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("DNS rebinding")):
            resolved = await resolver.resolve("api.example.test", 443)
        self.assertEqual(resolved[0]["host"], ".".join(("93", "184", "216", "34")))
        await resolver.close()

    async def test_c8_registration_deployment_public_export(self):
        from studio import server

        self.assertTrue(hasattr(server, "STT_SERVICE_KEY"))
        from studio.auth import StudioAuthManager
        from studio.data_sources import StudioDataSources

        with tempfile.TemporaryDirectory() as directory, mock.patch.dict("os.environ", {}, clear=True):
            root = Path(directory)
            with mock.patch("pathlib.Path.home", return_value=root):
                auth = StudioAuthManager(config_dir=root / "auth", bridge_dir=root / "bridge", auth_mode="password")
                sources = StudioDataSources(
                    bus_dir=root / "bus",
                    projects_dir=root / "projects",
                    brain_root=root / "brain",
                    live_browser_config_dir=root / "browser",
                )
                app = server.create_app(auth_mgr=auth, data_sources=sources, audit_log_path=root / "audit.jsonl")
                routes = {(route.method, route.resource.canonical) for route in app.router.routes()}
                self.assertTrue(
                    {("GET", "/api/stt/config"), ("PUT", "/api/stt/config"), ("POST", "/api/stt/transcribe")} <= routes
                )
                self.assertIsInstance(app[server.STT_SERVICE_KEY], stt.STTService)
                async with TestClient(TestServer(app)) as client:
                    resp = await client.get("/api/auth/me")
                    self.assertEqual(
                        resp.headers.get("Permissions-Policy"),
                        "camera=(), microphone=(self), geolocation=()",
                    )
                self.assertTrue(app[server.STT_SERVICE_KEY]._closed)
        source = (ROOT / "studio/server.py").read_text()
        for route in ("/api/stt/config", "/api/stt/transcribe"):
            self.assertIn(route, source)
        self.assertIn("close_all", source)
        self.assertTrue((ROOT / "studio/stt_service.py").is_file())
        sync_live_path = ROOT / "scripts/sync_live.py"
        if sync_live_path.is_file():
            self.assertIn("studio/stt_service.py", sync_live_path.read_text())
        export_public_path = ROOT / "scripts/export_public.py"
        if export_public_path.is_file():
            export = export_public_path.read_text()
            self.assertTrue('"studio/"' in export or "'studio/'" in export or "studio/stt_service.py" in export)


if __name__ == "__main__":
    unittest.main()

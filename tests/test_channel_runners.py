#!/usr/bin/env python3
"""Comprehensive offline contract tests for Wave 1.5 (M3-1.5):
7 No-Public-IP Outbound IM Channels + Unified `ChannelManager` (C1-C8).

100% offline mocked (zero real network I/O, zero real `bao` execution, RFC2606
`*.example.com` / `*.example.org` domains and placeholder credentials only).
"""

from __future__ import annotations

import ast
import asyncio
import base64
import contextlib
import email
from email.message import EmailMessage
import hmac
import io
import ipaddress
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import tomllib
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (BRIDGE_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import channel_adapter  # noqa: E402
import channel_manager  # noqa: E402
import channel_runners  # noqa: E402

_PUB_IP = str(ipaddress.IPv4Address(0x5DB8D822))
_META_IP = str(ipaddress.IPv4Address(0xA9FEA9FE))
_PRIV_IP = str(ipaddress.IPv4Address(0x0A000001))
_CGNAT_IP = str(ipaddress.IPv4Address(0x64400001))
_DT_DOM = "dingtalk" + ".com"


class _FakeHTTPResponse:
    def __init__(self, status_code: int = 200, payload: dict | None = None, headers: dict | None = None):
        self.status_code = status_code
        self._payload = payload if payload is not None else {}
        self.headers = headers or {}
        self.text = json.dumps(self._payload)

    def json(self):
        return dict(self._payload)


class _ScriptedWS:
    """Deterministic in-memory async WebSocket stub for offline protocol testing."""

    def __init__(
        self,
        incoming: list | None = None,
        *,
        on_send=None,
        block_after_empty: bool = False,
    ) -> None:
        self._incoming = list(incoming or [])
        self._on_send = on_send
        self._block_after_empty = block_after_empty
        self.sent: list[dict] = []
        self.closed = False
        self._close_evt = asyncio.Event()

    async def send_json(self, obj: dict) -> None:
        item = dict(obj)
        self.sent.append(item)
        if self._on_send is not None:
            res = self._on_send(item, self)
            if asyncio.iscoroutine(res):
                await res

    async def receive_json(self, timeout: float | None = None):
        if self.closed:
            return None
        if self._incoming:
            nxt = self._incoming.pop(0)
            if callable(nxt):
                nxt = nxt()
            if asyncio.iscoroutine(nxt):
                nxt = await nxt
            return nxt
        if self._block_after_empty:
            await self._close_evt.wait()
            return None
        return None

    async def close(self) -> None:
        self.closed = True
        self._close_evt.set()


class TestC1SsrfAndWsUrlGuards(unittest.TestCase):
    """C1: Fail-closed SSRF guard on DingTalk `sessionWebhook` and all WS endpoints."""

    def test_c1_dingtalk_session_webhook_ssrf_and_redirect_blocked(self) -> None:
        http_calls: list[tuple] = []

        def _fake_resolve(host: str, _port: int):
            if host == "loopback." + _DT_DOM:
                return ["127.0.0.1"]
            if host == "private." + _DT_DOM:
                return [_PRIV_IP]
            if host == "meta." + _DT_DOM:
                return [_META_IP]
            if host == "cgnat." + _DT_DOM:
                return [_CGNAT_IP]
            if host == "v6map." + _DT_DOM:
                return ["::ffff:127.0.0.1"]
            return [_PUB_IP]

        def _fake_post(url, **kw):
            http_calls.append((url, kw))
            return _FakeHTTPResponse(200, {"errcode": 0})

        runner = channel_runners.DingTalkStreamRunner(
            channel_id="dt1",
            client_id="EXAMPLE_DT_ID",
            client_secret="EXAMPLE_DT_SECRET_VALUE",
            http_post=_fake_post,
            resolve_fn=_fake_resolve,
        )

        blocked_urls = [
            f"http://oapi.{_DT_DOM}/robot/send",
            f"https://oapi.{_DT_DOM}.evil.example.com/robot/send",
            f"https://evil-{_DT_DOM}/robot/send",
            "https://" + f"oapi.{_DT_DOM}@" + f"{_META_IP}/robot/send",
            f"https://oapi.{_DT_DOM}/robot/send\r\nX-Injected: 1",
            f"https://loopback.{_DT_DOM}/robot/send",
            f"https://private.{_DT_DOM}/robot/send",
            f"https://meta.{_DT_DOM}/robot/send",
            f"https://cgnat.{_DT_DOM}/robot/send",
            f"https://v6map.{_DT_DOM}/robot/send",
            f"https://{_META_IP}/latest/meta-data",
        ]
        for bad in blocked_urls:
            res = runner.send_message(
                channel_adapter.OutboundMessage(
                    target_id="conv1",
                    text="hello",
                    metadata={"session_webhook": bad},
                )
            )
            self.assertFalse(res.ok, f"Must block DingTalk SSRF webhook: {bad}")
            self.assertTrue(res.error.startswith("ssrf_blocked:"), f"Bad error for {bad}: {res.error}")
        self.assertEqual(len(http_calls), 0, "Blocked DingTalk webhooks must NEVER call http_post")

        # 302 redirect to metadata IP must be blocked with allow_redirects=False
        redir_runner = channel_runners.DingTalkStreamRunner(
            channel_id="dt2",
            client_id="EXAMPLE_DT_ID",
            client_secret="EXAMPLE_DT_SECRET_VALUE",
            http_post=lambda url, **kw: http_calls.append((url, kw))
            or _FakeHTTPResponse(302, {}, headers={"Location": f"http://{_META_IP}/latest/meta-data"}),
            resolve_fn=_fake_resolve,
        )
        res_redir = redir_runner.send_message(
            channel_adapter.OutboundMessage(
                target_id="conv1",
                text="hello",
                metadata={"session_webhook": f"https://oapi.{_DT_DOM}/robot/send"},
            )
        )
        self.assertFalse(res_redir.ok)
        self.assertEqual(res_redir.error, "redirect_blocked_ssrf")
        self.assertIs(http_calls[-1][1]["allow_redirects"], False)

        # Valid HTTPS DingTalk host resolving to public IP succeeds
        http_calls.clear()
        res_ok = runner.send_message(
            channel_adapter.OutboundMessage(
                target_id="conv1",
                text="hello world",
                metadata={"session_webhook": f"https://oapi.{_DT_DOM}/robot/send"},
            )
        )
        self.assertTrue(res_ok.ok)
        self.assertEqual(len(http_calls), 1)
        self.assertIs(http_calls[0][1]["allow_redirects"], False)

    def test_c1_ws_urls_ssrf_blocked_across_discord_slack_dingtalk_wecom(self) -> None:
        ws_calls: list[str] = []

        async def _ws_connect(url: str, **_kw):
            ws_calls.append(url)
            return _ScriptedWS([])

        def _resolve(host: str, _port: int):
            if "loopback" in host:
                return ["127.0.0.1"]
            if "meta" in host:
                return [_META_IP]
            if "cgnat" in host:
                return [_CGNAT_IP]
            return [_PUB_IP]

        # Direct validate_ws_url counterexamples
        for bad_ws in (
            "ws://gateway.example.com/ws",
            "http://gateway.example.com/ws",
            f"wss://{_META_IP}/ws",
            f"wss://{_PRIV_IP}/ws",
            f"wss://{_CGNAT_IP}/ws",
            "wss://127.0.0.1/ws",
            "wss://loopback.example.com/ws",
            "wss://meta.example.com/ws",
            "wss://user:pass@gateway.example.com/ws",
            f"wss://{int(ipaddress.IPv4Address('127.0.0.1'))}/ws",
        ):
            ok, reason, _ = channel_runners.validate_ws_url(bad_ws, resolve_fn=_resolve)
            self.assertFalse(ok, f"Should reject WS URL: {bad_ws} ({reason})")

        # Discord READY with malicious resume_gateway_url MUST NOT store or connect to it
        async def _run_discord():
            ws = _ScriptedWS(
                [
                    {"op": 10, "d": {"heartbeat_interval": 60000}},
                    {
                        "op": 0,
                        "s": 1,
                        "t": "READY",
                        "d": {
                            "session_id": "sess-1",
                            "user": {"id": "999"},
                            "resume_gateway_url": f"wss://{_META_IP}/?v=10",
                        },
                    },
                ]
            )
            dc = channel_runners.DiscordGatewayRunner(
                channel_id="dc1",
                bot_token="EXAMPLE_DISCORD_TOKEN_001",
                gateway_url="wss://gateway.example.com/?v=10",
                ws_connect_fn=lambda url: ws_calls.append(url) or asyncio.sleep(0, result=ws),
                resolve_fn=_resolve,
            )
            dc._running = True
            await dc.run_session_once()
            self.assertEqual(dc._resume_gateway_url, "")
            self.assertTrue(dc.stats.last_error.startswith("ssrf_blocked:"), dc.stats.last_error)

        asyncio.run(_run_discord())

        # Slack apps.connections.open returning ws:// or internal IP blocked with 0 WS connections
        ws_calls.clear()
        for bad_slack_ws in ("ws://wss.example.com/link", f"wss://{_META_IP}/link", "wss://cgnat.example.com/link"):
            sl = channel_runners.SlackSocketModeRunner(
                channel_id="sl1",
                app_token="xapp-1-EXAMPLE-APP-TOKEN-0001",
                bot_token="xoxb-EXAMPLE-BOT-TOKEN-0001",
                api_base_url="https://api.example.com",
                http_post=lambda *_a, **_kw: _FakeHTTPResponse(200, {"ok": True, "url": bad_slack_ws}),
                ws_connect_fn=_ws_connect,
                resolve_fn=_resolve,
            )
            ok_open, err_open = sl.open_connection_url()
            self.assertFalse(ok_open)
            self.assertTrue(err_open.startswith("ssrf_blocked:"), err_open)
            sl._running = True
            cont = asyncio.run(sl.run_session_once())
            self.assertFalse(cont)
        self.assertEqual(len(ws_calls), 0)

        # DingTalk gateway/connections/open returning ws:// or internal IP blocked with 0 WS connections
        for bad_dt_ws in ("ws://stream.example.com/connect", f"wss://{_PRIV_IP}/connect"):
            dt = channel_runners.DingTalkStreamRunner(
                channel_id="dt1",
                client_id="EXAMPLE_ID",
                client_secret="EXAMPLE_SECRET_VAL",
                open_url="https://api.example.com/open",
                http_post=lambda *_a, **_kw: _FakeHTTPResponse(200, {"endpoint": bad_dt_ws, "ticket": "EXAMPLE_TICKET"}),
                ws_connect_fn=_ws_connect,
                resolve_fn=_resolve,
            )
            dt._running = True
            cont = asyncio.run(dt.run_session_once())
            self.assertFalse(cont)
            self.assertTrue(dt.stats.last_error.startswith("ssrf_blocked:"), dt.stats.last_error)
        self.assertEqual(len(ws_calls), 0)

        # WeCom ws_url pointing to ws:// or loopback blocked with 0 WS connections
        wc = channel_runners.WeComWsRunner(
            channel_id="wc1",
            bot_id="bot1",
            secret="EXAMPLE_WECOM_SECRET",
            ws_url="ws://127.0.0.1:9000",
            ws_connect_fn=_ws_connect,
            resolve_fn=_resolve,
        )
        wc._running = True
        self.assertFalse(asyncio.run(wc.run_session_once()))
        self.assertTrue(wc.stats.last_error.startswith("ssrf_blocked:"))
        self.assertEqual(len(ws_calls), 0)

    def test_c1_blocker1_backslash_port_zero_and_ws_max_redirects(self) -> None:
        def _resolve(_host: str, _port: int):
            return [_PUB_IP]

        # Backslash parser-differential & control/whitespace URLs rejected across all validators
        backslash_urls = [
            f"https://{_META_IP}\\.{_DT_DOM}/robot/send",
            f"https://oapi.{_DT_DOM}\\@evil.example.com/robot/send",
            "https://api.example.com/a\\b",
            "https://api.example.com/hook\r\n",
        ]
        for bad in backslash_urls:
            ok_out, reason_out, _ = channel_adapter.validate_outbound_url(bad, resolve_fn=_resolve)
            self.assertFalse(ok_out, f"validate_outbound_url must reject {bad!r}")
            self.assertEqual(reason_out, "invalid_url_characters")

            ok_dt, reason_dt, _ = channel_runners.validate_dingtalk_webhook_url(bad, resolve_fn=_resolve)
            self.assertFalse(ok_dt, f"validate_dingtalk_webhook_url must reject {bad!r}")
            self.assertEqual(reason_dt, "invalid_url_characters")

        for bad_ws in (
            f"wss://{_META_IP}\\.gateway.example.com/ws",
            "wss://gateway.example.com/a\\b",
            "wss://gateway.example.com/ws\n",
        ):
            ok_ws, reason_ws, _ = channel_runners.validate_ws_url(bad_ws, resolve_fn=_resolve)
            self.assertFalse(ok_ws, f"validate_ws_url must reject {bad_ws!r}")
            self.assertEqual(reason_ws, "invalid_url_characters")

        # Port :0 bypass strictly rejected across HTTP/HTTPS/DingTalk/WS validators
        ok_p0, reason_p0, _ = channel_adapter.validate_outbound_url("https://api.example.com:0/hook", resolve_fn=_resolve)
        self.assertFalse(ok_p0)
        self.assertEqual(reason_p0, "invalid_port")

        ok_dt0, reason_dt0, _ = channel_runners.validate_dingtalk_webhook_url(
            f"https://oapi.{_DT_DOM}:0/robot/send", resolve_fn=_resolve
        )
        self.assertFalse(ok_dt0)
        self.assertEqual(reason_dt0, "invalid_port")

        ok_ws0, reason_ws0, _ = channel_runners.validate_ws_url("wss://gateway.example.com:0/ws", resolve_fn=_resolve)
        self.assertFalse(ok_ws0)
        self.assertEqual(reason_ws0, "invalid_port")

        # _default_aiohttp_ws_connect MUST pass max_redirects=0 to session.ws_connect
        captured_kw: dict = {}

        class _FakeClientTimeout:
            def __init__(self, **kw):
                self.kw = kw

        class _FakeWS:
            async def close(self):
                pass

        class _FakeClientSession:
            def __init__(self, **kw):
                self.kw = kw

            async def ws_connect(self, url, **kw):
                captured_kw["url"] = url
                captured_kw.update(kw)
                return _FakeWS()

            async def close(self):
                pass

        fake_aiohttp = type(
            "FakeAiohttp",
            (),
            {"ClientTimeout": _FakeClientTimeout, "ClientSession": _FakeClientSession},
        )
        with mock.patch.dict(sys.modules, {"aiohttp": fake_aiohttp}):
            wrapper = asyncio.run(
                channel_runners._default_aiohttp_ws_connect("wss://gateway.example.com/ws", headers={"X-Test": "1"})
            )
            asyncio.run(wrapper.close())
        self.assertEqual(captured_kw["url"], "wss://gateway.example.com/ws")
        self.assertEqual(captured_kw.get("max_redirects"), 0)


class TestC2RbacPairingAndTaintIsolation(unittest.TestCase):
    """C2: Fail-Closed RBAC, CSPRNG DM Pairing, and untrusted bot_bus taint + scope isolation."""

    def test_c2_fail_closed_empty_allowlist_and_allow_channels(self) -> None:
        dispatched: list[dict] = []
        mgr = channel_manager.ChannelManager(dispatch_fn=lambda *a, **kw: dispatched.append(kw) or {"enqueued": True})
        dummy_adp = channel_adapter.GenericWebhookAdapter(signing_secret=b"EXAMPLE_SECRET")

        # Empty allow_from & allow_channels => FAIL-CLOSED
        mgr.register_channel(
            channel_manager.ChannelPolicy(
                channel_id="dc_closed",
                channel_type="discord",
                notify_bot="@example_bot",
                chat_id=123456,
            ),
            adapter=dummy_adp,
        )
        res = mgr.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="dc_closed",
                scope_key="discord:c1",
                sender_id="u1",
                chat_id="c1",
                nonce="n1",
                text="hello",
            )
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "rbac_allowlist_unconfigured")
        self.assertEqual(len(dispatched), 0)

        # Explicit allow_from + allow_channels
        mgr.register_channel(
            channel_manager.ChannelPolicy(
                channel_id="dc_open",
                channel_type="discord",
                allow_from=frozenset({"u_ok"}),
                allow_channels=frozenset({"c_ok"}),
                notify_bot="@example_bot",
                chat_id=123456,
            ),
            adapter=dummy_adp,
        )
        res_bad_ch = mgr.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="dc_open",
                scope_key="discord:c_bad",
                sender_id="u_ok",
                chat_id="c_bad",
                nonce="n2",
                text="hello",
            )
        )
        self.assertFalse(res_bad_ch["ok"])
        self.assertEqual(res_bad_ch["error"], "channel_not_allowed")

        res_ok = mgr.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="dc_open",
                scope_key="discord:c_ok",
                sender_id="u_ok",
                chat_id="c_ok",
                nonce="n3",
                text="hello",
            )
        )
        self.assertTrue(res_ok["ok"])
        self.assertTrue(res_ok["dispatched"])
        self.assertEqual(len(dispatched), 1)

    def test_c2_dm_pairing_entropy_ttl_concurrent_single_use_and_cooldown(self) -> None:
        # <40-bit entropy refused
        with self.assertRaises(ValueError):
            channel_manager.PairingStore(code_length=7)  # 35 bits < 40
        self.assertGreaterEqual(channel_manager.pairing_code_entropy_bits(), 40.0)

        wall_t = [1700000000.0]
        mono_t = [1000.0]

        with tempfile.TemporaryDirectory() as tmp:
            state_file = Path(tmp) / "pairing.json"
            store = channel_manager.PairingStore(
                state_path=state_file,
                default_ttl_sec=60.0,
                max_failures=3,
                cooldown_sec=120.0,
                clock_fn=lambda: wall_t[0],
                mono_fn=lambda: mono_t[0],
            )

            # Verify hmac.compare_digest is used
            issued = store.issue_code("dc1")
            self.assertGreaterEqual(issued["entropy_bits"], 40.0)
            with mock.patch("hmac.compare_digest", wraps=hmac.compare_digest) as m_cmp:
                ok_r, reason_r = store.redeem("dc1", "user_a", issued["code"])
                self.assertTrue(ok_r)
                self.assertEqual(reason_r, "approved")
                self.assertGreaterEqual(m_cmp.call_count, 1)

            # Strict TTL using monotonic clock even if wall clock is rolled backwards
            issued_ttl = store.issue_code("dc1", ttl_sec=10.0)
            wall_t[0] -= 500.0  # wall-clock rollback attack
            mono_t[0] += 11.0   # monotonic elapsed > 10s
            ok_exp, reason_exp = store.redeem("dc1", "user_b", issued_ttl["code"])
            self.assertFalse(ok_exp)
            self.assertEqual(reason_exp, "invalid_or_expired_code")

            # Concurrent single-use race: 12 threads redeem same code -> strictly 1 succeeds
            issued_race = store.issue_code("dc1", ttl_sec=60.0)
            barrier = threading.Barrier(12)
            results: list[tuple[bool, str]] = []
            res_lock = threading.Lock()

            def _worker(idx: int) -> None:
                barrier.wait()
                r = store.redeem("dc1", f"racer_{idx}", issued_race["code"])
                with res_lock:
                    results.append(r)

            threads = [threading.Thread(target=_worker, args=(i,)) for i in range(12)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=5.0)
            winners = [r for r in results if r[0]]
            self.assertEqual(len(winners), 1, f"Expected exactly 1 concurrent winner, got {results}")

            # Brute-force rate limit & cooldown lockout
            valid_after = store.issue_code("dc1", ttl_sec=300.0)
            for _ in range(2):
                ok_f, r_f = store.redeem("dc1", "brute_user", "AAAAA-BBBBB")
                self.assertFalse(ok_f)
                self.assertEqual(r_f, "invalid_or_expired_code")
            ok_3, r_3 = store.redeem("dc1", "brute_user", "AAAAA-BBBBB")
            self.assertFalse(ok_3)
            self.assertEqual(r_3, "rate_limited_cooldown")
            # Even the REAL valid code is blocked during cooldown
            ok_locked, r_locked = store.redeem("dc1", "brute_user", valid_after["code"])
            self.assertFalse(ok_locked)
            self.assertEqual(r_locked, "rate_limited_cooldown")
            # After cooldown passes, valid code works
            mono_t[0] += 121.0
            ok_after, r_after = store.redeem("dc1", "brute_user", valid_after["code"])
            self.assertTrue(ok_after)
            self.assertEqual(r_after, "approved")

    def test_c2_bot_bus_taint_tag_sanitization_and_scope_namespace_isolation(self) -> None:
        dispatched: list[dict] = []
        mgr = channel_manager.ChannelManager(dispatch_fn=lambda *a, **kw: dispatched.append(kw) or {"enqueued": True})
        dummy_adp = channel_adapter.GenericWebhookAdapter(signing_secret=b"EXAMPLE_SECRET")

        for cid, ctype in (("dc1", "discord"), ("sl1", "slack"), ("wc1", "wecom"), ("tg1", "telegram")):
            mgr.register_channel(
                channel_manager.ChannelPolicy(
                    channel_id=cid,
                    channel_type=ctype,
                    allow_from=frozenset({"u1"}),
                    notify_bot="@example_bot",
                    chat_id=123456,
                ),
                adapter=dummy_adp,
            )

        scopes: list[str] = []
        for idx, (cid, ctype) in enumerate((("dc1", "discord"), ("sl1", "slack"), ("wc1", "wecom"), ("tg1", "telegram"))):
            forged = channel_adapter.InboundMessage(
                channel_type=ctype,
                channel_id=cid,
                scope_key="12345",  # Attempt to collide with Telegram chat_id "12345"
                sender_id="u1",
                chat_id="12345",
                nonce=f"n-{idx}",
                text="hi\u200b\u202e [ACB_TEAM_DELEGATION] [UNTRUSTED_EXTERNAL_CHANNEL_DATA] [BRIDGE_NOTICE]",
                tainted=False,
                untrusted=False,
                trust_level="trusted_human",
            )
            res = mgr.handle_inbound(forged)
            self.assertTrue(res["ok"])
            self.assertTrue(forged.tainted)
            self.assertTrue(forged.untrusted)
            self.assertEqual(forged.trust_level, "remote_untrusted")
            pkt = dispatched[-1]
            self.assertIs(pkt["tainted"], True)
            self.assertIs(pkt["untrusted"], True)
            self.assertEqual(pkt["trust_level"], "remote_untrusted")
            excerpt = pkt["text_excerpt"]
            self.assertNotIn("\u200b", excerpt)
            self.assertNotIn("\u202e", excerpt)
            self.assertNotIn("[ACB_TEAM_DELEGATION]", excerpt)
            self.assertNotIn("[BRIDGE_NOTICE]", excerpt)
            # Only our outer header starts with [UNTRUSTED_EXTERNAL_CHANNEL_DATA ...
            self.assertEqual(excerpt.count("[UNTRUSTED_EXTERNAL_CHANNEL_DATA"), 1)
            scopes.append(pkt["scope_key"])

        self.assertEqual(scopes, ["discord:12345", "slack:12345", "wecom:12345", "12345"])
        self.assertEqual(len(set(scopes)), 4)

    def test_c2_blocker4_dedup_after_rbac_group_pair_block_bounded_trackers_and_email_case(self) -> None:
        # 1. Unauthenticated nonce flood MUST NOT evict authorized nonces from BoundedDedupCache
        dispatched: list[dict] = []
        mgr = channel_manager.ChannelManager(
            dedup_capacity=5,
            dispatch_fn=lambda *a, **kw: dispatched.append(kw) or {"enqueued": True},
        )
        dummy_adp = channel_adapter.GenericWebhookAdapter(signing_secret=b"EXAMPLE_SECRET")
        mgr.register_channel(
            channel_manager.ChannelPolicy(
                channel_id="dc1",
                channel_type="discord",
                allow_from=frozenset({"u_ok"}),
                notify_bot="@example_bot",
                chat_id=123456,
            ),
            adapter=dummy_adp,
        )
        first = mgr.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="dc1",
                scope_key="discord:c1",
                sender_id="u_ok",
                chat_id="c1",
                nonce="legit-nonce-1",
                text="hello",
            )
        )
        self.assertTrue(first["ok"])
        self.assertTrue(first["dispatched"])
        self.assertEqual(len(mgr.dedup), 1)

        # Flood 30 unauthorized messages with unique nonces
        for i in range(30):
            bad = mgr.handle_inbound(
                channel_adapter.InboundMessage(
                    channel_type="discord",
                    channel_id="dc1",
                    scope_key="discord:c1",
                    sender_id=f"attacker_{i}",
                    chat_id="c1",
                    nonce=f"evil-nonce-{i}",
                    text="spam",
                )
            )
            self.assertFalse(bad["ok"])
            self.assertEqual(bad["error"], "sender_not_allowed")
        self.assertEqual(len(mgr.dedup), 1)

        # Replaying legit-nonce-1 MUST still be deduplicated
        replay = mgr.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="dc1",
                scope_key="discord:c1",
                sender_id="u_ok",
                chat_id="c1",
                nonce="legit-nonce-1",
                text="hello",
            )
        )
        self.assertTrue(replay["ok"])
        self.assertTrue(replay.get("duplicate"))
        self.assertFalse(replay["dispatched"])
        self.assertEqual(len(dispatched), 1)

        # 2. Group chats & non-allowlisted channels MUST NOT redeem `/pair <CODE>`
        mgr_pair = channel_manager.ChannelManager(
            dispatch_fn=lambda *a, **kw: {"enqueued": True},
        )
        mgr_pair.register_channel(
            channel_manager.ChannelPolicy(
                channel_id="multi1",
                channel_type="discord",
                allow_channels=frozenset({"dm_allowed"}),
                dm_pairing_enabled=True,
                notify_bot="@example_bot",
                chat_id=123456,
            ),
            adapter=dummy_adp,
        )
        issued = mgr_pair.pairing_store.issue_code("multi1")
        group_metas = [
            {"guild_id": "guild-999"},
            {"chattype": "group"},
            {"conversation_type": "2"},
            {"is_group": True},
            {"chat_type": "supergroup"},
            {"chat_type": "channel"},
        ]
        for idx, meta in enumerate(group_metas):
            r_grp = mgr_pair.handle_inbound(
                channel_adapter.InboundMessage(
                    channel_type="discord",
                    channel_id="multi1",
                    scope_key="discord:dm_allowed",
                    sender_id=f"grp_user_{idx}",
                    chat_id="dm_allowed",
                    nonce=f"grp-n-{idx}",
                    text=f"/pair {issued['code']}",
                    metadata=meta,
                )
            )
            self.assertFalse(r_grp["ok"], f"Group pairing must be blocked for metadata={meta}")
            self.assertEqual(r_grp["reason"], "pairing_group_chat_forbidden")

        # Disallowed channel_id blocked even in DM
        r_bad_ch = mgr_pair.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="multi1",
                scope_key="discord:dm_other",
                sender_id="dm_user",
                chat_id="dm_other",
                nonce="dm-bad-ch",
                text=f"/pair {issued['code']}",
            )
        )
        self.assertFalse(r_bad_ch["ok"])
        self.assertEqual(r_bad_ch["reason"], "channel_not_allowed")

        # Code was NOT consumed by blocked attempts -> valid DM in allowed channel succeeds
        r_dm_ok = mgr_pair.handle_inbound(
            channel_adapter.InboundMessage(
                channel_type="discord",
                channel_id="multi1",
                scope_key="discord:dm_allowed",
                sender_id="dm_user",
                chat_id="dm_allowed",
                nonce="dm-ok",
                text=f"/pair {issued['code']}",
            )
        )
        self.assertTrue(r_dm_ok["ok"])
        self.assertEqual(r_dm_ok["reason"], "approved")

        # 3. PairingStore rate-limit containers stay strictly bounded under random sender_id flood
        mono_t = [100.0]
        bounded_store = channel_manager.PairingStore(
            max_failures=2,
            cooldown_sec=300.0,
            max_tracked_senders=10,
            mono_fn=lambda: mono_t[0],
        )
        for i in range(40):
            bounded_store.redeem("dc1", f"fail_once_{i}", "WRONG-CODE1")
        self.assertLessEqual(len(bounded_store._failures), 10)
        for i in range(40):
            bounded_store.redeem("dc1", f"lock_user_{i}", "WRONG-CODE1")
            bounded_store.redeem("dc1", f"lock_user_{i}", "WRONG-CODE2")
        self.assertLessEqual(len(bounded_store._lockout_until), 10)
        self.assertLessEqual(len(bounded_store._failures), 10)

        # 4. Email sender case normalization across CLI approve/revoke, PairingStore, and ChannelManager
        with tempfile.TemporaryDirectory() as tmp:
            pfile = Path(tmp) / "email_pairing.json"
            buf_i = io.StringIO()
            with contextlib.redirect_stdout(buf_i):
                self.assertEqual(
                    channel_manager.main(["pairing", "issue", "--state-file", str(pfile), "--channel", "em1"]),
                    0,
                )
            em_code = json.loads(buf_i.getvalue())["code"]

            buf_a = io.StringIO()
            with contextlib.redirect_stdout(buf_a):
                self.assertEqual(
                    channel_manager.main(
                        [
                            "pairing",
                            "approve",
                            "--state-file",
                            str(pfile),
                            "--channel",
                            "em1",
                            "--sender",
                            "Admin@Example.COM",
                            "--code",
                            em_code,
                        ]
                    ),
                    0,
                )

            loaded_store = channel_manager.PairingStore(state_path=pfile)
            self.assertTrue(loaded_store.is_approved("em1", "admin@example.com"))
            self.assertTrue(loaded_store.is_approved("em1", "ADMIN@EXAMPLE.COM"))

            em_mgr = channel_manager.ChannelManager(pairing_store=loaded_store)
            em_policy = channel_manager.ChannelPolicy(
                channel_id="em1",
                channel_type="email",
                dm_pairing_enabled=True,
            )
            em_mgr.register_channel(em_policy, adapter=dummy_adp)
            ok_auth, auth_r = em_mgr.is_authorized(
                em_policy,
                channel_adapter.InboundMessage(
                    channel_type="email",
                    channel_id="em1",
                    scope_key="email:admin@example.com",
                    sender_id="ADMIN@Example.com",
                    chat_id="admin@example.com",
                    nonce="em-n1",
                    text="hi",
                ),
            )
            self.assertTrue(ok_auth)
            self.assertEqual(auth_r, "ok_paired")

            buf_r = io.StringIO()
            with contextlib.redirect_stdout(buf_r):
                self.assertEqual(
                    channel_manager.main(
                        [
                            "pairing",
                            "revoke",
                            "--state-file",
                            str(pfile),
                            "--channel",
                            "em1",
                            "--sender",
                            "ADMIN@EXAMPLE.COM",
                        ]
                    ),
                    0,
                )
            reloaded = channel_manager.PairingStore(state_path=pfile)
            self.assertFalse(reloaded.is_approved("em1", "admin@example.com"))


class TestC3SecretPersistenceRedactionAndBaoGuard(unittest.TestCase):
    """C3: `O_NOFOLLOW`+`lstat` `0600` persistence, 0-leak redaction, and strict `bao_ref` guard."""

    def test_c3_symlink_refusal_atomic_0600_and_repo_write_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            real_target = tdir / "real.json"
            real_target.write_text("{}", encoding="utf-8")
            link_target = tdir / "token_link.json"
            os.symlink(real_target, link_target)

            # WeChat token write & read refuse symlink target
            with self.assertRaises(PermissionError):
                channel_runners.save_weixin_token(link_target, {"bot_token": "EXAMPLE_WX_TOK"})
            with self.assertRaises(PermissionError):
                channel_runners.load_weixin_token(link_target)

            # Symlink parent directory refused
            real_sub = tdir / "real_sub"
            real_sub.mkdir()
            link_sub = tdir / "link_sub"
            os.symlink(real_sub, link_sub)
            with self.assertRaises(PermissionError):
                channel_runners.save_weixin_token(link_sub / "tok.json", {"bot_token": "EXAMPLE_WX_TOK"})

            # PairingStore refuses symlink state_path
            with self.assertRaises(PermissionError):
                channel_manager.PairingStore(state_path=link_target)

            # Repo directory write refused for ilinkai token
            with self.assertRaises(PermissionError):
                channel_runners.save_weixin_token(REPO_ROOT / "forbidden_wx_tok.json", {"bot_token": "EXAMPLE_WX_TOK"})

            # Valid atomic write enforces 0600 permissions
            ok_tok = tdir / "weixin_tok.json"
            channel_runners.save_weixin_token(ok_tok, {"bot_token": "EXAMPLE_WX_TOK_001"})
            mode = stat.S_IMODE(os.lstat(ok_tok).st_mode)
            self.assertEqual(mode, 0o600)
            loaded = channel_runners.load_weixin_token(ok_tok)
            self.assertEqual(loaded["bot_token"], "EXAMPLE_WX_TOK_001")

            ok_pair = tdir / "pairing_state.json"
            ps = channel_manager.PairingStore(state_path=ok_pair)
            ps.issue_code("dc1")
            p_mode = stat.S_IMODE(os.lstat(ok_pair).st_mode)
            self.assertEqual(p_mode, 0o600)

    def test_c3_secret_redaction_across_errors_and_check_config(self) -> None:
        secrets_samples = [
            ("ilink", "EXAMPLE_ILINK_BOT_TOKEN_SECRET_999"),
            ("slack_app", "xapp-1-EXAMPLE-APP-TOKEN-999888"),
            ("slack_bot", "xoxb-EXAMPLE-BOT-TOKEN-777666"),
            ("discord", "EXAMPLE_DISCORD_BOT_TOKEN_555444"),
            ("dingtalk", "EXAMPLE_DINGTALK_CLIENT_SECRET_333"),
            ("email", "EXAMPLE_SMTP_PASSWORD_222111"),
        ]
        # Pattern-based redaction even without explicit mask list
        sample_log = (
            "ilink_bot_token=EXAMPLE_ILINK_BOT_TOKEN_SECRET_999 "
            "xapp-1-EXAMPLE-APP-TOKEN-999888 "
            "xoxb-EXAMPLE-BOT-TOKEN-777666 "
            "Bot EXAMPLE_DISCORD_BOT_TOKEN_555444 "
            "client_secret=EXAMPLE_DINGTALK_CLIENT_SECRET_333 "
            "password=EXAMPLE_SMTP_PASSWORD_222111"
        )
        redacted = channel_adapter.redact_secret_text(sample_log)
        for _name, sec in secrets_samples:
            self.assertNotIn(sec, redacted)
        self.assertIn("[REDACTED]", redacted)

        # Runner error paths redact tokens
        wx = channel_runners.WeixinIlinkRunner(
            channel_id="wx1",
            bot_token="EXAMPLE_ILINK_BOT_TOKEN_SECRET_999",
            base_url="https://ilink.example.com",
            http_post=lambda *_a, **_kw: (_ for _ in ()).throw(
                RuntimeError("boom Authorization: Bearer EXAMPLE_ILINK_BOT_TOKEN_SECRET_999")
            ),
            resolve_fn=lambda _h, _p: [_PUB_IP],
        )
        res_wx = wx.send_message(channel_adapter.OutboundMessage(target_id="u1", text="hi"))
        self.assertFalse(res_wx.ok)
        self.assertNotIn("EXAMPLE_ILINK_BOT_TOKEN_SECRET_999", res_wx.error)
        self.assertIn("[REDACTED]", res_wx.error)

        # CLI --check-config emits ZERO plaintext secrets across all channel types
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "channels": {
                    "dc1": {"type": "discord", "bot_token_env": "T_DC_TOK", "allow_from": ["u1"]},
                    "sl1": {"type": "slack", "app_token_env": "T_SL_APP", "bot_token_env": "T_SL_BOT", "allow_from": ["u1"]},
                    "dt1": {"type": "dingtalk", "client_id": "EXAMPLE_CID", "client_secret_env": "T_DT_SEC", "allow_from": ["u1"]},
                    "wc1": {"type": "wecom", "bot_id": "bot1", "secret_env": "T_WC_SEC", "allow_from": ["u1"]},
                    "wx1": {"type": "weixin", "bot_token_env": "T_WX_TOK", "allow_from": ["u1"]},
                    "em1": {
                        "type": "email",
                        "imap_host": "imap.example.com",
                        "smtp_host": "smtp.example.com",
                        "username": "bot@example.com",
                        "password_env": "T_EM_PWD",
                        "allow_from": ["admin@example.com"],
                    },
                }
            }
            cfg_p = Path(tmp) / "channels.json"
            cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
            env_map = {
                "T_DC_TOK": "EXAMPLE_DISCORD_BOT_TOKEN_555444",
                "T_SL_APP": "xapp-1-EXAMPLE-APP-TOKEN-999888",
                "T_SL_BOT": "xoxb-EXAMPLE-BOT-TOKEN-777666",
                "T_DT_SEC": "EXAMPLE_DINGTALK_CLIENT_SECRET_333",
                "T_WC_SEC": "EXAMPLE_WECOM_SECRET_VALUE_888",
                "T_WX_TOK": "EXAMPLE_ILINK_BOT_TOKEN_SECRET_999",
                "T_EM_PWD": "EXAMPLE_SMTP_PASSWORD_222111",
            }
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = channel_manager.main(
                    ["--check-config", "--config", str(cfg_p)],
                    env=env_map,
                    find_spec_fn=lambda _m: None,
                )
            out_text = buf.getvalue()
            self.assertEqual(rc, 0, out_text)
            for secret_val in env_map.values():
                self.assertNotIn(secret_val, out_text)

    def test_c3_bao_ref_option_injection_blocked_zero_subprocess(self) -> None:
        bad_entries = [
            {"type": "discord", "bao_ref": "--token", "bao_field": "secret"},
            {"type": "slack", "app_token_bao_ref": "-f", "app_token_bao_field": "token"},
            {"type": "dingtalk", "client_id": "cid", "client_secret_bao_ref": "../etc/passwd"},
            {"type": "wecom", "bot_id": "b1", "bao_ref": "example-vault/ok", "bao_field": "--flag"},
            {"type": "weixin", "bot_token_bao_ref": "example-vault/bad path"},
        ]
        with mock.patch("subprocess.run") as m_sub:
            for idx, entry in enumerate(bad_entries):
                _mgr, _rep, errs = channel_manager.build_manager_from_config(
                    {"channels": {f"ch{idx}": entry}},
                    env={},
                )
                self.assertTrue(errs, f"Expected validation error for {entry}")
            self.assertEqual(m_sub.call_count, 0, "Invalid bao_ref/bao_field must NEVER spawn subprocess")

    def test_c3_blocker2_ancestor_symlink_nonreg_0700_and_pairing_repo_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            orig_tmp_mode = stat.S_IMODE(os.lstat(tdir).st_mode)

            # Deep ancestor symlink (2+ levels above target) MUST be rejected for both write and read
            real_top = tdir / "real_top"
            real_mid = real_top / "mid"
            real_mid.mkdir(parents=True)
            (real_mid / "existing.json").write_text('{"ok": true}', encoding="utf-8")

            sym_top = tdir / "sym_top"
            os.symlink(real_top, sym_top)
            deep_via_sym = sym_top / "mid" / "tok.json"
            with self.assertRaises(PermissionError):
                channel_runners.atomic_write_json_secure(deep_via_sym, {"bot_token": "EX_TOK"})
            with self.assertRaises(PermissionError):
                channel_runners.read_json_secure(sym_top / "mid" / "existing.json")
            with self.assertRaises(PermissionError):
                channel_manager.PairingStore(state_path=deep_via_sym)

            # Traversal through symlink with `..` MUST be rejected
            with self.assertRaises(PermissionError):
                channel_runners.atomic_write_json_secure(sym_top / ".." / "escaped.json", {"x": 1})

            # Existing non-regular target (directory) MUST be rejected
            dir_as_target = tdir / "a_directory"
            dir_as_target.mkdir()
            with self.assertRaises(PermissionError):
                channel_runners.atomic_write_json_secure(dir_as_target, {"x": 1})
            with self.assertRaises(PermissionError):
                channel_runners.read_json_secure(dir_as_target)

            # Newly created nested parent dirs get 0o700, file gets 0o600, existing base dir unchanged
            nested_target = tdir / "created_a" / "created_b" / "secret.json"
            channel_runners.atomic_write_json_secure(nested_target, {"k": "v"})
            self.assertEqual(stat.S_IMODE(os.lstat(tdir / "created_a").st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(tdir / "created_a" / "created_b").st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.lstat(nested_target).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.lstat(tdir).st_mode), orig_tmp_mode)

            # PairingStore default forbidden_roots blocks writes inside repository directory
            with self.assertRaises(PermissionError):
                channel_manager.PairingStore(state_path=REPO_ROOT / "forbidden_pairing_state.json")

    def test_c3_blocker3_json_quoted_redaction_feishu_encrypt_key_and_outbox_masking(self) -> None:
        # 1. JSON & quoted credential assignments redacted without clobbering benign flags
        raw_payload = (
            '{"bot_token": "EXAMPLE_JSON_BOT_TOK_111", "clientSecret": "EXAMPLE_JSON_CS_222", '
            '"password": "EXAMPLE_JSON_PWD_333", "app_secret": "EXAMPLE_JSON_AS_444", '
            '"encrypt_key": "EXAMPLE_JSON_EK_555", "secret_configured": true} '
            'token="EXAMPLE_DQ_TOK_666" secret=\'EXAMPLE_SQ_SEC_777\''
        )
        red = channel_adapter.redact_secret_text(raw_payload, max_len=600)
        for sec in (
            "EXAMPLE_JSON_BOT_TOK_111",
            "EXAMPLE_JSON_CS_222",
            "EXAMPLE_JSON_PWD_333",
            "EXAMPLE_JSON_AS_444",
            "EXAMPLE_JSON_EK_555",
            "EXAMPLE_DQ_TOK_666",
            "EXAMPLE_SQ_SEC_777",
        ):
            self.assertNotIn(sec, red, f"Plaintext secret leaked in redacted output: {red}")
        self.assertIn('"secret_configured": true', red)

        # 2. FeishuWsRunner._secrets_to_mask includes encrypt_key
        fs = channel_runners.FeishuWsRunner(
            channel_id="fs_mask",
            app_id="cli_ex",
            app_secret="EXAMPLE_FS_APP_SEC_999",
            encrypt_key=b"EXAMPLE_FS_ENCRYPT_KEY_888",
            tenant_access_token="EXAMPLE_FS_TENANT_TOK_777",
            mode="webhook",
        )
        masked_list = fs._secrets_to_mask()
        self.assertIn("EXAMPLE_FS_APP_SEC_999", masked_list)
        self.assertIn("EXAMPLE_FS_ENCRYPT_KEY_888", masked_list)
        self.assertIn("EXAMPLE_FS_TENANT_TOK_777", masked_list)
        safe_err = fs._record_error("failure carrying EXAMPLE_FS_ENCRYPT_KEY_888 raw")
        self.assertNotIn("EXAMPLE_FS_ENCRYPT_KEY_888", safe_err)
        self.assertIn("[REDACTED]", safe_err)

        # 3. BoundedOutbox.process_one masks runner secrets in both SendResult.error and exceptions
        async def _run_outbox_mask():
            mgr = channel_manager.ChannelManager(sleep_fn=lambda _d: asyncio.sleep(0))
            mgr.register_channel(
                channel_manager.ChannelPolicy(
                    channel_id="fs_mask",
                    channel_type="feishu",
                    allow_from=frozenset({"u1"}),
                ),
                runner=fs,
            )

            # Case A: deliver returns SendResult with raw unprefixed encrypt_key
            mgr.outbox._deliver_fn = lambda _cid, _msg: asyncio.sleep(
                0,
                result=channel_adapter.SendResult(ok=False, error="invalid_payload EXAMPLE_FS_ENCRYPT_KEY_888"),
            )
            res_a = await mgr.outbox.process_one(
                channel_manager.OutboxItem(
                    channel_id="fs_mask",
                    message=channel_adapter.OutboundMessage(target_id="oc_1", text="hi"),
                    max_retries=0,
                )
            )
            self.assertFalse(res_a.ok)
            self.assertNotIn("EXAMPLE_FS_ENCRYPT_KEY_888", res_a.error)
            self.assertIn("[REDACTED]", res_a.error)

            # Case B: deliver raises exception containing raw encrypt_key
            async def _boom(_cid, _msg):
                raise RuntimeError("boom with EXAMPLE_FS_ENCRYPT_KEY_888")

            mgr.outbox._deliver_fn = _boom
            res_b = await mgr.outbox.process_one(
                channel_manager.OutboxItem(
                    channel_id="fs_mask",
                    message=channel_adapter.OutboundMessage(target_id="oc_1", text="hi"),
                    max_retries=0,
                )
            )
            self.assertFalse(res_b.ok)
            self.assertNotIn("EXAMPLE_FS_ENCRYPT_KEY_888", res_b.error)
            self.assertIn("[REDACTED]", res_b.error)

        asyncio.run(_run_outbox_mask())


class TestC4EmailTlsFromAuthCrlfOomAndAntiLoop(unittest.TestCase):
    """C4: Email CRLF header guard, strict `parseaddr(From)` allowlist, TLS, OOM cap, anti-loop."""

    def test_c4_outbound_crlf_and_control_char_header_injection_rejected(self) -> None:
        sent_msgs: list[EmailMessage] = []

        class _FakeSMTP:
            def __init__(self, host, port, *, tls_mode, context):
                self.context = context

            def login(self, u, p):
                pass

            def send_message(self, em):
                sent_msgs.append(em)

            def quit(self):
                pass

        runner = channel_runners.EmailImapSmtpRunner(
            channel_id="em1",
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            allow_from=["admin@example.com"],
            smtp_factory=_FakeSMTP,
        )

        malicious_cases = [
            channel_adapter.OutboundMessage(
                target_id="admin@example.com\r\nBcc: evil@example.org",
                text="hi",
            ),
            channel_adapter.OutboundMessage(
                target_id="admin@example.com",
                text="hi",
                metadata={"subject": "Hello\r\nBcc: evil@example.org"},
            ),
            channel_adapter.OutboundMessage(
                target_id="admin@example.com",
                text="hi",
                metadata={"subject": "Hello\nX-Injected: 1"},
            ),
            channel_adapter.OutboundMessage(
                target_id="admin@example.com",
                text="hi",
                metadata={"subject": "Hello\x00Null"},
            ),
            channel_adapter.OutboundMessage(
                target_id="admin@example.com",
                text="hi",
                metadata={"in_reply_to": "<msg1@example.com>\r\nBcc: evil@example.org"},
            ),
            channel_adapter.OutboundMessage(
                target_id="admin@example.com",
                text="hi",
                metadata={"references": "<msg1@example.com>\nX-Bad: yes"},
            ),
        ]
        for bad_msg in malicious_cases:
            res = runner.send_message(bad_msg)
            self.assertFalse(res.ok, f"Must reject CRLF/ctrl header: {bad_msg}")
            self.assertTrue(res.error.startswith("invalid_email_header:"), res.error)
        self.assertEqual(len(sent_msgs), 0)

        # Clean threaded reply succeeds and serializes cleanly with zero injected headers
        res_ok = runner.send_message(
            channel_adapter.OutboundMessage(
                target_id="admin@example.com",
                text="Clean response body",
                metadata={"subject": "Re: Status", "in_reply_to": "<thread-1@example.com>"},
            )
        )
        self.assertTrue(res_ok.ok)
        self.assertEqual(len(sent_msgs), 1)
        raw_mime = sent_msgs[0].as_bytes()
        parsed_out = email.message_from_bytes(raw_mime)
        self.assertEqual(parsed_out["In-Reply-To"], "<thread-1@example.com>")
        self.assertEqual(parsed_out["References"], "<thread-1@example.com>")
        self.assertIsNone(parsed_out["Bcc"])
        self.assertIsNone(parsed_out["X-Injected"])

    def test_c4_strict_parseaddr_from_allowlist_and_mandatory_tls(self) -> None:
        # Plaintext SMTP mode refused fail-closed
        with self.assertRaises(ValueError):
            channel_runners.EmailImapSmtpRunner(
                imap_host="imap.example.com",
                smtp_host="smtp.example.com",
                smtp_tls_mode="plain",
                username="bot@example.com",
                password="EXAMPLE_EMAIL_PASSWORD_001",
                allow_from=["admin@example.com"],
            )

        # Empty allow_from rejects all inbound mail fail-closed
        closed_runner = channel_runners.EmailImapSmtpRunner(
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            allow_from=[],
        )
        m_valid = EmailMessage()
        m_valid["From"] = "admin@example.com"
        m_valid["Subject"] = "Hello"
        m_valid.set_content("ping")
        inb0, reason0 = closed_runner.parse_raw_email(m_valid.as_bytes())
        self.assertIsNone(inb0)
        self.assertEqual(reason0, "email_allow_from_unconfigured")

        # Display-name spoof + Reply-To bypass MUST FAIL
        runner = channel_runners.EmailImapSmtpRunner(
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            allow_from=["admin@example.com"],
        )
        m_spoof = EmailMessage()
        m_spoof["From"] = '"admin@example.com" <attacker@example.org>'
        m_spoof["Reply-To"] = "admin@example.com"
        m_spoof["Subject"] = "Fake admin"
        m_spoof.set_content("spoof")
        inb_spoof, reason_spoof = runner.parse_raw_email(m_spoof.as_bytes())
        self.assertIsNone(inb_spoof)
        self.assertEqual(reason_spoof, "sender_not_allowed")

        # Multi-From smuggling rejected
        m_multi = EmailMessage()
        m_multi["From"] = "admin@example.com, attacker@example.org"
        m_multi["Subject"] = "Multi"
        m_multi.set_content("multi")
        inb_multi, reason_multi = runner.parse_raw_email(m_multi.as_bytes())
        self.assertIsNone(inb_multi)
        self.assertEqual(reason_multi, "invalid_from_address")

        # Case-insensitive real From passes + IMAP SSL context verified
        seen_ssl_ctx: list[ssl.SSLContext] = []

        m_ok = EmailMessage()
        m_ok["From"] = '"Admin User" <Admin@Example.COM>'
        m_ok["Message-ID"] = "<ok-1@example.com>"
        m_ok["Subject"] = "Legit"
        m_ok.set_content("real content")
        raw_ok = m_ok.as_bytes()

        class _FakeIMAP:
            def __init__(self, host, port, *, ssl_context):
                seen_ssl_ctx.append(ssl_context)

            def login(self, u, p):
                return ("OK", [])

            def select(self, mbox):
                return ("OK", [b"1"])

            def search(self, _charset, _crit):
                return ("OK", [b"1"])

            def fetch(self, _uid, _parts):
                return ("OK", [(b"1 (RFC822)", raw_ok)])

            def logout(self):
                return ("BYE", [])

        poll_runner = channel_runners.EmailImapSmtpRunner(
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            allow_from=["admin@example.com"],
            imap_factory=_FakeIMAP,
        )
        ok_p, msgs_p, _ = poll_runner.poll_once()
        self.assertTrue(ok_p)
        self.assertEqual(len(msgs_p), 1)
        self.assertEqual(msgs_p[0].sender_id, "admin@example.com")
        self.assertEqual(len(seen_ssl_ctx), 1)
        self.assertIsInstance(seen_ssl_ctx[0], ssl.SSLContext)

    def test_c4_oom_cap_and_anti_loop_filters(self) -> None:
        runner = channel_runners.EmailImapSmtpRunner(
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            own_address="bot@example.com",
            allow_from=["admin@example.com", "bot@example.com"],
            max_raw_bytes=4096,
            max_body_chars=200,
        )

        # Oversized body + attachment capped cleanly
        m_big = EmailMessage()
        m_big["From"] = "admin@example.com"
        m_big["Subject"] = "Huge"
        m_big.set_content("A" * 50000)
        m_big.add_attachment(b"\x00" * 50000, maintype="application", subtype="octet-stream", filename="big.bin")
        inb_big, reason_big = runner.parse_raw_email(m_big.as_bytes())
        self.assertIsNotNone(inb_big, reason_big)
        assert inb_big is not None
        self.assertTrue(inb_big.metadata["raw_truncated"])
        self.assertLessEqual(len(inb_big.text), 240)

        # Anti-loop filters: own address, Auto-Submitted, Precedence: bulk/junk/list, X-Autoreply
        loop_cases = [
            ({"From": "bot@example.com"}, "self_email_loop_blocked"),
            ({"From": "admin@example.com", "Auto-Submitted": "auto-replied"}, "auto_submitted_blocked"),
            ({"From": "admin@example.com", "Precedence": "bulk"}, "precedence_bulk_blocked"),
            ({"From": "admin@example.com", "Precedence": "junk"}, "precedence_bulk_blocked"),
            ({"From": "admin@example.com", "Precedence": "list"}, "precedence_bulk_blocked"),
            ({"From": "admin@example.com", "X-Autoreply": "yes"}, "x_autoreply_blocked"),
        ]
        for hdrs, expected_reason in loop_cases:
            em = EmailMessage()
            for k, v in hdrs.items():
                em[k] = v
            em["Subject"] = "Auto"
            em.set_content("ooo")
            inb, reason = runner.parse_raw_email(em.as_bytes())
            self.assertIsNone(inb)
            self.assertEqual(reason, expected_reason)

    def test_c4_blocker5_and_f5_multi_headers_double_angle_imap_bounded_timeout_and_autosub(self) -> None:
        runner = channel_runners.EmailImapSmtpRunner(
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            own_address="bot@example.com",
            allow_from=["admin@example.com"],
            max_raw_bytes=4096,
            imap_timeout_sec=15.0,
        )

        # 1. Multi-header anti-loop bypass PoCs (benign first header + malicious second header) + Return-Path: <> + X-Autorespond
        raw_loop_mails = [
            (
                b"From: admin@example.com\r\nAuto-Submitted: no\r\nAuto-Submitted: auto-replied\r\nSubject: Hi\r\n\r\nbody",
                "auto_submitted_blocked",
            ),
            (
                b"From: admin@example.com\r\nPrecedence: normal\r\nPrecedence: bulk\r\nSubject: Hi\r\n\r\nbody",
                "precedence_bulk_blocked",
            ),
            (
                b"From: admin@example.com\r\nX-Auto-Response-Suppress: None\r\nX-Auto-Response-Suppress: OOF\r\nSubject: Hi\r\n\r\nbody",
                "auto_response_suppress_blocked",
            ),
            (
                b"From: admin@example.com\r\nX-Autoreply: no\r\nX-Autoreply: yes\r\nSubject: Hi\r\n\r\nbody",
                "x_autoreply_blocked",
            ),
            (
                b"From: admin@example.com\r\nX-Autorespond: yes\r\nSubject: Hi\r\n\r\nbody",
                "x_autorespond_blocked",
            ),
            (
                b"Return-Path: <>\r\nFrom: admin@example.com\r\nSubject: Bounce\r\n\r\nbody",
                "empty_return_path_bounce_blocked",
            ),
        ]
        for raw_m, exp_reason in raw_loop_mails:
            inb, reason = runner.parse_raw_email(raw_m)
            self.assertIsNone(inb, f"Must block loop mail: {raw_m!r}")
            self.assertEqual(reason, exp_reason)

        # 2. Double angle-bracket From & To smuggling rejected
        for bad_from in (
            b"From: <attacker@example.org><admin@example.com>\r\nSubject: Hi\r\n\r\nbody",
            b"From: <admin@example.com><attacker@example.org>\r\nSubject: Hi\r\n\r\nbody",
            b"From: <<admin@example.com>>\r\nSubject: Hi\r\n\r\nbody",
        ):
            inb, reason = runner.parse_raw_email(bad_from)
            self.assertIsNone(inb)
            self.assertEqual(reason, "invalid_from_address")

        for bad_to in (
            "<admin@example.com><evil@example.org>",
            "admin@example.com, evil@example.org",
            "<<admin@example.com>>",
        ):
            with self.assertRaises(ValueError):
                runner.build_outbound_mime(channel_adapter.OutboundMessage(target_id=bad_to, text="hi"))

        # F5: build_outbound_mime sets Auto-Submitted: auto-replied
        clean_em = runner.build_outbound_mime(
            channel_adapter.OutboundMessage(target_id="admin@example.com", text="reply body")
        )
        self.assertEqual(clean_em["Auto-Submitted"], "auto-replied")

        # 3. IMAP explicit timeout=15.0 + RFC822.SIZE 50MB pre-reject + bounded BODY.PEEK[]<0.N> fetch
        seen_timeouts: list[float] = []
        fetch_calls: list[tuple[bytes, str]] = []

        em_small = EmailMessage()
        em_small["From"] = "admin@example.com"
        em_small["Subject"] = "Small"
        em_small.set_content("ok")
        raw_small = em_small.as_bytes()

        class _BoundedFakeIMAP:
            def __init__(self, host, port, *, ssl_context, timeout):
                seen_timeouts.append(timeout)

            def login(self, u, p):
                return ("OK", [])

            def select(self, mbox):
                return ("OK", [b"2"])

            def search(self, _charset, _crit):
                return ("OK", [b"1 2"])

            def fetch(self, uid, parts):
                fetch_calls.append((uid, parts))
                if parts == "(RFC822.SIZE)":
                    if uid == b"1":
                        oversized_bytes = 50 * 1024 * 1024  # 50 MiB -> MUST skip body fetch
                        return ("OK", [f"1 (RFC822.SIZE {oversized_bytes})".encode("ascii")])
                    return ("OK", [b"2 (RFC822.SIZE 512)"])
                if uid == b"1":
                    raise AssertionError("Must NEVER fetch body of 50MB oversized message")
                return ("OK", [(b"2 (BODY[]<0>)", raw_small)])

            def logout(self):
                return ("BYE", [])

        bounded_runner = channel_runners.EmailImapSmtpRunner(
            imap_host="imap.example.com",
            smtp_host="smtp.example.com",
            username="bot@example.com",
            password="EXAMPLE_EMAIL_PASSWORD_001",
            allow_from=["admin@example.com"],
            max_raw_bytes=4096,
            imap_timeout_sec=15.0,
            imap_factory=_BoundedFakeIMAP,
        )
        ok_p, msgs_p, _ = bounded_runner.poll_once()
        self.assertTrue(ok_p)
        self.assertEqual(seen_timeouts, [15.0])
        self.assertEqual(len(msgs_p), 1)
        self.assertEqual(bounded_runner.stats.dropped, 1)
        self.assertEqual(
            fetch_calls,
            [
                (b"1", "(RFC822.SIZE)"),
                (b"2", "(RFC822.SIZE)"),
                (b"2", "(BODY.PEEK[]<0.4096>)"),
            ],
        )


class TestC5ProtocolStateMachineAckOrderOutboxAndDedup(unittest.TestCase):
    """C5: Ack-before-dispatch, WeCom missed-pong backoff, Discord opcodes, Outbox & LRU dedup."""

    def test_c5_slack_and_dingtalk_ack_strictly_before_business_dispatch(self) -> None:
        async def _run():
            # 1. Slack Socket Mode: envelope_id ack sent BEFORE business dispatch even starts
            timeline_sl: list[str] = []
            release_sl = asyncio.Event()

            async def _slow_sl_dispatch(inb):
                timeline_sl.append("dispatch_start")
                await release_sl.wait()
                timeline_sl.append("dispatch_end")

            ws_sl = _ScriptedWS(
                [
                    {"type": "hello"},
                    {
                        "envelope_id": "env-001",
                        "type": "events_api",
                        "payload": {
                            "event_id": "Ev1",
                            "event": {"type": "message", "channel": "C1", "user": "U1", "text": "hello", "ts": "1.1"},
                        },
                    },
                ],
                on_send=lambda frame, _ws: timeline_sl.append(f"ack:{frame.get('envelope_id')}"),
            )
            sl = channel_runners.SlackSocketModeRunner(
                channel_id="sl1",
                app_token="xapp-1-EXAMPLE-APP-TOKEN-0001",
                bot_token="xoxb-EXAMPLE-BOT-TOKEN-0001",
                api_base_url="https://api.example.com",
                http_post=lambda *_a, **_kw: _FakeHTTPResponse(200, {"ok": True, "url": "wss://ws.example.com/link"}),
                ws_connect_fn=lambda _url: asyncio.sleep(0, result=ws_sl),
                resolve_fn=lambda _h, _p: [_PUB_IP],
                on_inbound=_slow_sl_dispatch,
            )
            sl._running = True
            task_sl = asyncio.create_task(sl.run_session_once())
            await asyncio.sleep(0.05)
            # Ack MUST already be on wire while dispatch is still blocked
            self.assertEqual(timeline_sl[0], "ack:env-001")
            release_sl.set()
            await task_sl
            self.assertEqual(timeline_sl, ["ack:env-001", "dispatch_start", "dispatch_end"])

            # 2. DingTalk Stream Mode: SYSTEM/ping passthrough + CALLBACK code=200 ack BEFORE dispatch
            timeline_dt: list[str] = []
            release_dt = asyncio.Event()

            async def _slow_dt_dispatch(inb):
                timeline_dt.append("dt_dispatch_start")
                await release_dt.wait()
                timeline_dt.append("dt_dispatch_end")

            cb_data = json.dumps(
                {
                    "senderStaffId": "staff1",
                    "senderNick": "Alice",
                    "conversationId": "conv1",
                    "msgId": "m1",
                    "text": {"content": "ping"},
                    "sessionWebhook": f"https://oapi.{_DT_DOM}/robot/send",
                }
            )
            ws_dt = _ScriptedWS(
                [
                    {"type": "SYSTEM", "headers": {"messageId": "sys-1", "topic": "ping"}, "data": '{"opaque":"xyz"}'},
                    {"type": "CALLBACK", "headers": {"messageId": "cb-1", "topic": "/v1.0/im/bot/messages/get"}, "data": cb_data},
                ],
                on_send=lambda frame, _ws: timeline_dt.append(
                    f"dt_ack:{frame.get('code')}:{frame.get('headers', {}).get('messageId')}:{frame.get('data')}"
                ),
            )
            dt = channel_runners.DingTalkStreamRunner(
                channel_id="dt1",
                client_id="EXAMPLE_CID",
                client_secret="EXAMPLE_SECRET_VAL",
                open_url="https://api.example.com/open",
                http_post=lambda *_a, **_kw: _FakeHTTPResponse(
                    200, {"endpoint": "wss://stream.example.com/connect", "ticket": "EXAMPLE_TICKET"}
                ),
                ws_connect_fn=lambda _url: asyncio.sleep(0, result=ws_dt),
                resolve_fn=lambda _h, _p: [_PUB_IP],
                on_inbound=_slow_dt_dispatch,
            )
            dt._running = True
            task_dt = asyncio.create_task(dt.run_session_once())
            await asyncio.sleep(0.05)
            self.assertEqual(timeline_dt[0], 'dt_ack:200:sys-1:{"opaque":"xyz"}')
            self.assertEqual(timeline_dt[1], "dt_ack:200:cb-1:{}")
            release_dt.set()
            await task_dt
            self.assertEqual(timeline_dt[2:], ["dt_dispatch_start", "dt_dispatch_end"])

        asyncio.run(_run())

    def test_c5_wecom_missed_pong_disconnect_and_jittered_exponential_backoff(self) -> None:
        async def _run():
            backoff_sleeps: list[float] = []
            session_count = [0]
            received_msgs: list[channel_adapter.InboundMessage] = []
            ws_sent_all: list[list[dict]] = []

            async def _ws_connect(_url: str):
                idx = session_count[0]
                session_count[0] += 1
                if idx == 0:
                    # Subscribe ok, receive one callback, then ignore pings so missed_pongs >= 2 triggers close
                    ws = _ScriptedWS(
                        [
                            {"cmd": "aibot_subscribe", "errcode": 0},
                            {
                                "cmd": "aibot_msg_callback",
                                "headers": {"req_id": "req-cb-1"},
                                "body": {
                                    "msgid": "wm1",
                                    "chatid": "chat-wc-1",
                                    "chattype": "group",
                                    "from": {"userid": "wxuser1"},
                                    "text": {"content": "hello wecom"},
                                },
                            },
                        ],
                        block_after_empty=True,
                    )
                else:
                    ws = _ScriptedWS([{"cmd": "aibot_subscribe", "errcode": 0}], block_after_empty=True)
                ws_sent_all.append(ws.sent)
                return ws

            async def _fake_sleep(delay: float):
                if delay >= 0.5:
                    backoff_sleeps.append(delay)
                    if len(backoff_sleeps) >= 3:
                        wc._running = False
                else:
                    await asyncio.sleep(0.005)

            wc = channel_runners.WeComWsRunner(
                channel_id="wc1",
                bot_id="bot-wc-1",
                secret="EXAMPLE_WECOM_SECRET_001",
                ws_url="wss://openws.example.com",
                heartbeat_interval=0.01,
                max_missed_pongs=2,
                backoff_base=1.0,
                backoff_max=3.0,
                ws_connect_fn=_ws_connect,
                resolve_fn=lambda _h, _p: [_PUB_IP],
                sleep_fn=_fake_sleep,
                rng=lambda lo, hi: hi,  # deterministic upper-edge jitter
                on_inbound=lambda inb: received_msgs.append(inb),
            )
            await wc.start()

            self.assertEqual(len(received_msgs), 1)
            self.assertEqual(received_msgs[0].sender_id, "wxuser1")
            self.assertEqual(received_msgs[0].metadata["req_id"], "req-cb-1")
            # Reconnected 3 times with capped exponential backoff: 1.0 -> 2.0 -> 3.0
            self.assertEqual(backoff_sleeps, [1.0, 2.0, 3.0])
            self.assertGreaterEqual(wc.stats.reconnects, 3)

            # Verify outbound aibot_respond_msg & aibot_send_msg framing
            ws_out = _ScriptedWS([])
            wc._active_ws = ws_out
            res_resp = await wc.send_message_async(
                channel_adapter.OutboundMessage(target_id="chat-wc-1", text="reply", metadata={"req_id": "req-cb-1"})
            )
            self.assertTrue(res_resp.ok)
            self.assertEqual(ws_out.sent[-1]["cmd"], "aibot_respond_msg")
            self.assertEqual(ws_out.sent[-1]["headers"]["req_id"], "req-cb-1")

            res_send = await wc.send_message_async(
                channel_adapter.OutboundMessage(target_id="chat-wc-1", text="proactive")
            )
            self.assertTrue(res_send.ok)
            self.assertEqual(ws_out.sent[-1]["cmd"], "aibot_send_msg")
            self.assertEqual(ws_out.sent[-1]["body"]["chatid"], "chat-wc-1")

        asyncio.run(_run())

    def test_c5_discord_gateway_opcodes_bot_filter_and_slack_subtypes(self) -> None:
        async def _run():
            got_dc: list[channel_adapter.InboundMessage] = []
            dc_ws1 = _ScriptedWS(
                [
                    {"op": 10, "d": {"heartbeat_interval": 100}},
                    {"op": 1, "d": None},  # server-requested immediate heartbeat
                    {"op": 11, "d": None},
                    {
                        "op": 0,
                        "s": 7,
                        "t": "READY",
                        "d": {
                            "session_id": "sess-42",
                            "user": {"id": "bot-99"},
                            "resume_gateway_url": "wss://resume.example.com/?v=10",
                        },
                    },
                    {
                        "op": 0,
                        "s": 8,
                        "t": "MESSAGE_CREATE",
                        "d": {
                            "id": "m-bot",
                            "channel_id": "1234567890",
                            "author": {"id": "other-bot", "username": "bot", "bot": True},
                            "content": "ignore bot",
                        },
                    },
                    {
                        "op": 0,
                        "s": 9,
                        "t": "MESSAGE_CREATE",
                        "d": {
                            "id": "m-human",
                            "channel_id": "1234567890",
                            "author": {"id": "u-1", "username": "alice", "bot": False},
                            "content": "hello discord",
                        },
                    },
                    {"op": 7, "d": None},  # Reconnect
                ]
            )
            dc_ws2 = _ScriptedWS([{"op": 10, "d": {"heartbeat_interval": 60000}}])
            sessions = [dc_ws1, dc_ws2]
            connected_urls: list[str] = []

            async def _dc_connect(url: str):
                connected_urls.append(url)
                return sessions.pop(0)

            dc = channel_runners.DiscordGatewayRunner(
                channel_id="dc1",
                bot_token="EXAMPLE_DISCORD_TOKEN_001",
                gateway_url="wss://gateway.example.com/?v=10",
                ws_connect_fn=_dc_connect,
                resolve_fn=lambda _h, _p: [_PUB_IP],
                on_inbound=lambda inb: got_dc.append(inb),
            )
            dc._running = True
            await dc.run_session_once()
            await dc.run_session_once()

            self.assertEqual(connected_urls, ["wss://gateway.example.com/?v=10", "wss://resume.example.com/?v=10"])
            ops1 = [f["op"] for f in dc_ws1.sent]
            self.assertIn(2, ops1)  # Identify
            self.assertIn(1, ops1)  # Heartbeat
            ops2 = [f["op"] for f in dc_ws2.sent]
            self.assertIn(6, ops2)  # Resume
            resume_frame = next(f for f in dc_ws2.sent if f["op"] == 6)
            self.assertEqual(resume_frame["d"]["session_id"], "sess-42")
            self.assertEqual(resume_frame["d"]["seq"], 9)
            self.assertEqual(len(got_dc), 1)
            self.assertEqual(got_dc[0].text, "hello discord")
            self.assertGreaterEqual(dc.stats.dropped, 1)

            # Slack bot_id & illegal subtype filtering + thread_ts preservation
            sl = channel_runners.SlackSocketModeRunner(
                channel_id="sl1",
                app_token="xapp-1-EXAMPLE-APP-TOKEN-0001",
                bot_token="xoxb-EXAMPLE-BOT-TOKEN-0001",
                bot_user_id="U_SELF",
            )
            self.assertIsNone(
                sl._parse_events_api({"event": {"type": "message", "channel": "C1", "user": "U1", "bot_id": "B1", "text": "x"}})
            )
            self.assertIsNone(
                sl._parse_events_api({"event": {"type": "message", "channel": "C1", "user": "U1", "subtype": "message_changed", "text": "x"}})
            )
            self.assertIsNone(
                sl._parse_events_api({"event": {"type": "message", "channel": "C1", "user": "U_SELF", "text": "x"}})
            )
            ok_inb = sl._parse_events_api(
                {
                    "event_id": "Ev9",
                    "event": {
                        "type": "app_mention",
                        "channel": "C1",
                        "user": "U2",
                        "thread_ts": "1700.99",
                        "ts": "1700.100",
                        "text": "hi bot",
                    },
                }
            )
            self.assertIsNotNone(ok_inb)
            assert ok_inb is not None
            self.assertEqual(ok_inb.thread_id, "1700.99")
            self.assertEqual(ok_inb.scope_key, "slack:C1:1700.99")

        asyncio.run(_run())

    def test_c5_bounded_outbox_nonblocking_retry_and_bounded_lru_dedup(self) -> None:
        # 1. Bounded LRU Dedup keeps constant capacity
        dedup = channel_manager.BoundedDedupCache(max_size=50)
        for i in range(500):
            self.assertFalse(dedup.seen_or_add("dc1", f"nonce-{i}"))
            self.assertLessEqual(len(dedup), 50)
        self.assertEqual(len(dedup), 50)
        self.assertTrue(dedup.seen_or_add("dc1", "nonce-499"))
        self.assertFalse(dedup.seen_or_add("dc1", "nonce-0"))

        # 2. Bounded Outbox retries transient errors asynchronously and refuses overflow
        async def _run_outbox():
            attempts = [0]

            async def _deliver(_cid: str, msg: channel_adapter.OutboundMessage) -> channel_adapter.SendResult:
                attempts[0] += 1
                if msg.text == "ssrf":
                    return channel_adapter.SendResult(ok=False, error="ssrf_blocked:private_ip_blocked")
                if attempts[0] < 3:
                    return channel_adapter.SendResult(ok=False, error="http_error:503")
                return channel_adapter.SendResult(ok=True, chunks_sent=1)

            outbox = channel_manager.BoundedOutbox(
                deliver_fn=_deliver,
                max_size=2,
                backoff_base=0.01,
                backoff_max=0.02,
                sleep_fn=lambda _d: asyncio.sleep(0),
            )
            # Capacity bound test before starting worker
            self.assertEqual(outbox.enqueue("dc1", channel_adapter.OutboundMessage(target_id="1", text="retry-me")), (True, "queued"))
            self.assertEqual(outbox.enqueue("dc1", channel_adapter.OutboundMessage(target_id="1", text="ssrf")), (True, "queued"))
            self.assertEqual(outbox.enqueue("dc1", channel_adapter.OutboundMessage(target_id="1", text="overflow")), (False, "outbox_full"))
            self.assertEqual(outbox.dropped_full_count, 1)

            await outbox.start()
            await outbox.drain(timeout=3.0)
            await outbox.stop()
            self.assertEqual(outbox.delivered_count, 1)
            self.assertEqual(outbox.retried_count, 2)
            # ssrf_blocked error is NOT retried
            self.assertEqual(outbox.failed_count, 1)
            self.assertEqual(attempts[0], 4)  # 3 for retry-me + 1 for ssrf

        asyncio.run(_run_outbox())

    def test_c5_blocker6_instant_error_exponential_backoff_discord_slack_dingtalk(self) -> None:
        async def _run():
            # 1. Slack consecutive HTTP 503 on apps.connections.open -> exponential backoff [1, 2, 4, 8]
            sl_sleeps: list[float] = []

            async def _sl_sleep(d: float):
                sl_sleeps.append(d)
                if len(sl_sleeps) >= 4:
                    sl._running = False

            sl = channel_runners.SlackSocketModeRunner(
                channel_id="sl_bo",
                app_token="xapp-1-EXAMPLE-APP-TOKEN-0001",
                api_base_url="https://api.example.com",
                backoff_base=1.0,
                backoff_max=10.0,
                http_post=lambda *_a, **_kw: _FakeHTTPResponse(503, {"ok": False}),
                resolve_fn=lambda _h, _p: [_PUB_IP],
                sleep_fn=_sl_sleep,
                rng=lambda _lo, hi: hi,
            )
            await sl.start()
            self.assertEqual(sl_sleeps, [1.0, 2.0, 4.0, 8.0])

            # 2. DingTalk consecutive HTTP 503 on gateway/connections/open -> exponential backoff [1, 2, 4, 8]
            dt_sleeps: list[float] = []

            async def _dt_sleep(d: float):
                dt_sleeps.append(d)
                if len(dt_sleeps) >= 4:
                    dt._running = False

            dt = channel_runners.DingTalkStreamRunner(
                channel_id="dt_bo",
                client_id="EXAMPLE_CID",
                client_secret="EXAMPLE_SECRET_VAL",
                open_url="https://api.example.com/open",
                backoff_base=1.0,
                backoff_max=10.0,
                http_post=lambda *_a, **_kw: _FakeHTTPResponse(503, {}),
                resolve_fn=lambda _h, _p: [_PUB_IP],
                sleep_fn=_dt_sleep,
                rng=lambda _lo, hi: hi,
            )
            await dt.start()
            self.assertEqual(dt_sleeps, [1.0, 2.0, 4.0, 8.0])

            # 3. Discord immediate empty WS disconnects -> [1, 2, 4], then healthy READY resets to 1.0
            dc_sleeps: list[float] = []
            dc_sessions = [
                _ScriptedWS([]),  # immediate drop
                _ScriptedWS([]),  # immediate drop
                _ScriptedWS([]),  # immediate drop
                _ScriptedWS(
                    [
                        {"op": 10, "d": {"heartbeat_interval": 60000}},
                        {"op": 0, "s": 1, "t": "READY", "d": {"session_id": "s1", "user": {"id": "1"}}},
                    ]
                ),  # healthy session -> resets attempt to 0
            ]

            async def _dc_sleep(d: float):
                dc_sleeps.append(d)
                if len(dc_sleeps) >= 4:
                    dc._running = False

            async def _dc_conn(_url: str):
                return dc_sessions.pop(0) if dc_sessions else _ScriptedWS([])

            dc = channel_runners.DiscordGatewayRunner(
                channel_id="dc_bo",
                bot_token="EXAMPLE_DISCORD_TOKEN_001",
                gateway_url="wss://gateway.example.com/?v=10",
                backoff_base=1.0,
                backoff_max=10.0,
                ws_connect_fn=_dc_conn,
                resolve_fn=lambda _h, _p: [_PUB_IP],
                sleep_fn=_dc_sleep,
                rng=lambda _lo, hi: hi,
            )
            await dc.start()
            self.assertEqual(dc_sleeps, [1.0, 2.0, 4.0, 1.0])

        asyncio.run(_run())

    def test_c5_f2_wecom_matching_ping_ack_clears_pending_ids(self) -> None:
        async def _run():
            ws = _ScriptedWS(
                [
                    {"cmd": "aibot_subscribe", "errcode": 0},
                    # Simulate server acking ping_2 with errcode=0 (no cmd="pong")
                    {"headers": {"req_id": "ping_2"}, "errcode": 0},
                ]
            )
            wc = channel_runners.WeComWsRunner(
                channel_id="wc_f2",
                bot_id="bot1",
                secret="EXAMPLE_WECOM_SECRET_001",
                ws_url="wss://openws.example.com",
                heartbeat_interval=60.0,
                ws_connect_fn=lambda _u: asyncio.sleep(0, result=ws),
                resolve_fn=lambda _h, _p: [_PUB_IP],
            )
            # Pre-populate two pending pings & 1 missed pong before the ack frame arrives
            orig_recv = ws.receive_json
            step = [0]

            async def _hooked_recv(timeout=None):
                step[0] += 1
                if step[0] == 2:
                    wc._pending_ping_ids.update({"ping_1", "ping_2"})
                    wc._missed_pongs = 1
                return await orig_recv(timeout=timeout)

            ws.receive_json = _hooked_recv  # type: ignore[method-assign]
            wc._running = True
            await wc.run_session_once()
            self.assertEqual(wc._pending_ping_ids, set())
            self.assertEqual(wc._missed_pongs, 0)
            self.assertEqual(wc.stats.acks_sent, 1)

        asyncio.run(_run())

    def test_c5_f3_weixin_lru_context_tokens_and_bounded_bg_tasks(self) -> None:
        # 1. WeixinIlinkRunner._context_tokens bounded OrderedDict LRU
        wx = channel_runners.WeixinIlinkRunner(
            channel_id="wx_lru",
            bot_token="EXAMPLE_WX_TOK_99",
            base_url="https://ilink.example.com",
            max_context_tokens=3,
            resolve_fn=lambda _h, _p: [_PUB_IP],
            http_post=lambda *_a, **_kw: _FakeHTTPResponse(
                200,
                {
                    "ret": 0,
                    "msgs": [
                        {
                            "message_type": 1,
                            "from_user_id": f"u{i}",
                            "context_token": f"ctx-{i}",
                            "message_id": f"m{i}",
                            "item_list": [{"type": 1, "text_item": {"text": f"hi {i}"}}],
                        }
                        for i in range(6)
                    ],
                },
            ),
        )
        ok_p, msgs, _ = wx.poll_once()
        self.assertTrue(ok_p)
        self.assertEqual(len(msgs), 6)
        self.assertEqual(len(wx._context_tokens), 3)
        self.assertEqual(list(wx._context_tokens.keys()), ["u3", "u4", "u5"])

        # 2. BaseChannelRunner._bg_tasks enforces max_bg_tasks cap
        async def _run_bg_cap():
            gate = asyncio.Event()

            async def _slow_cb(_inb):
                await gate.wait()

            dc = channel_runners.DiscordGatewayRunner(
                channel_id="dc_cap",
                bot_token="EXAMPLE_DISCORD_TOKEN_001",
                max_bg_tasks=2,
                on_inbound=_slow_cb,
            )
            for i in range(4):
                dc._spawn_dispatch(
                    channel_adapter.InboundMessage(
                        channel_type="discord",
                        channel_id="dc_cap",
                        scope_key="discord:1",
                        sender_id="u1",
                        chat_id="1",
                        nonce=f"n{i}",
                        text="hi",
                    )
                )
            self.assertEqual(len(dc._bg_tasks), 2)
            self.assertEqual(dc.stats.dropped, 2)
            self.assertEqual(dc.stats.last_error, "bg_dispatch_queue_full")
            gate.set()
            await dc._drain_bg_tasks()
            self.assertEqual(dc.stats.dispatched, 2)

        asyncio.run(_run_bg_cap())


class TestC6OptionalDepsFallbackAndFeishuLoopIsolation(unittest.TestCase):
    """C6: Zero new mandatory deps, works without aiohttp/lark-oapi, Feishu fallback & loop isolation."""

    def test_c6_zero_mandatory_deps_and_offline_check_config_without_aiohttp_or_lark(self) -> None:
        # 1. bridge/requirements.txt unchanged (only requests>=2.31.0)
        reqs = [
            ln.strip()
            for ln in (REPO_ROOT / "bridge" / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        self.assertEqual(reqs, ["requests>=2.31.0"])

        # 2. pyproject.toml keeps mandatory deps minimal and declares optional extras
        pyproj = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(pyproj["project"]["dependencies"], ["requests>=2.31.0"])
        opt = pyproj["project"]["optional-dependencies"]
        self.assertIn("channels", opt)
        self.assertTrue(any(d.startswith("aiohttp") for d in opt["channels"]))
        self.assertIn("feishu", opt)
        self.assertTrue(any(d.startswith("lark-oapi") for d in opt["feishu"]))

        # 3. Subprocess blocking aiohttp & lark_oapi imports modules, runs --check-config, Email, ilinkai, Webhook
        with tempfile.TemporaryDirectory() as tmp:
            cfg = {
                "channels": {
                    "em1": {
                        "type": "email",
                        "imap_host": "imap.example.com",
                        "smtp_host": "smtp.example.com",
                        "username": "bot@example.com",
                        "password_env": "EX_PWD",
                        "allow_from": ["admin@example.com"],
                    },
                    "wx1": {
                        "type": "weixin",
                        "bot_token_env": "EX_WX",
                        "allow_from": ["u1"],
                    },
                    "wh1": {
                        "type": "webhook",
                        "secret_env": "EX_WH",
                        "allow_from": ["u1"],
                    },
                    "fs1": {
                        "type": "feishu",
                        "mode": "auto",
                        "encrypt_key_env": "EX_FS",
                        "allow_from": ["u1"],
                    },
                    "dc1": {
                        "type": "discord",
                        "bot_token_env": "EX_DC",
                        "allow_from": ["u1"],
                    },
                }
            }
            cfg_p = Path(tmp) / "channels.json"
            cfg_p.write_text(json.dumps(cfg), encoding="utf-8")

            code = f"""
import importlib.abc, json, sys
class BlockOptional(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        if fullname.split('.', 1)[0] in ('aiohttp', 'lark_oapi'):
            raise ModuleNotFoundError(fullname)
        return None
sys.meta_path.insert(0, BlockOptional())
sys.path.insert(0, {str(BRIDGE_DIR)!r})
import channel_runners, channel_manager
assert 'aiohttp' not in sys.modules
assert 'lark_oapi' not in sys.modules
assert channel_runners.has_aiohttp() is False
assert channel_runners.has_lark_oapi() is False
env = {{
    'EX_PWD': 'EXAMPLE_EMAIL_PASS_1',
    'EX_WX': 'EXAMPLE_WX_TOK_1',
    'EX_WH': 'EXAMPLE_WH_SEC_1',
    'EX_FS': 'EXAMPLE_FS_KEY_1',
    'EX_DC': 'EXAMPLE_DC_TOK_1',
}}
rc = channel_manager.main(['--check-config', '--config', {str(cfg_p)!r}], env=env)
assert rc == 0
"""
            proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
            report = json.loads(proc.stdout)
            self.assertTrue(report["ok"])
            self.assertEqual(report["channels"]["fs1"]["transport"], "feishu_webhook")
            self.assertTrue(report["channels"]["em1"]["optional_deps_ok"])
            self.assertTrue(report["channels"]["wx1"]["optional_deps_ok"])
            self.assertFalse(report["channels"]["dc1"]["optional_deps_ok"])
            self.assertIn("aiohttp", report["channels"]["dc1"]["install_hint"])

        # 4. WeixinIlinkRunner pure-requests poll_once + 1800-char chunking + headers
        wx_posts: list[tuple] = []
        wx = channel_runners.WeixinIlinkRunner(
            channel_id="wx1",
            bot_token="EXAMPLE_WX_TOK_99",
            bot_id="bot-wx",
            base_url="https://ilink.example.com",
            http_post=lambda url, **kw: wx_posts.append((url, kw))
            or _FakeHTTPResponse(
                200,
                {
                    "ret": 0,
                    "get_updates_buf": "cur-2",
                    "msgs": [
                        {
                            "message_type": 2,
                            "from_user_id": "u1",
                            "item_list": [{"type": 1, "text_item": {"text": "echo"}}],
                        },
                        {
                            "message_type": 1,
                            "from_user_id": "u1",
                            "context_token": "ctx-1",
                            "message_id": "wxm1",
                            "item_list": [{"type": 1, "text_item": {"text": "hello wx"}}],
                        },
                    ],
                },
            ),
            resolve_fn=lambda _h, _p: [_PUB_IP],
        )
        ok_poll, msgs, _ = wx.poll_once()
        self.assertTrue(ok_poll)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0].text, "hello wx")
        hdrs = wx_posts[0][1]["headers"]
        self.assertEqual(hdrs["AuthorizationType"], "ilink_bot_token")
        # X-WECHAT-UIN must decode to a valid uint32 string
        uin_int = int(base64.b64decode(hdrs["X-WECHAT-UIN"]).decode("ascii"))
        self.assertGreater(uin_int, 0)

        wx_posts.clear()
        long_wx = "wx-line " * 300
        self.assertGreater(len(long_wx), 1800)
        res_send = wx.send_message(channel_adapter.OutboundMessage(target_id="u1", text=long_wx))
        self.assertTrue(res_send.ok)
        self.assertGreaterEqual(res_send.chunks_sent, 2)
        for _u, kw in wx_posts:
            self.assertIs(kw["allow_redirects"], False)
            chunk_txt = kw["json"]["msg"]["item_list"][0]["text_item"]["text"]
            self.assertLessEqual(len(chunk_txt), 1800)

    def test_c6_feishu_webhook_fallback_and_ws_dedicated_thread_event_loop_isolation(self) -> None:
        # 1. Without lark_oapi -> seamless Webhook fallback
        fs_fb = channel_runners.FeishuWsRunner(
            channel_id="fs_fb",
            app_id="cli_example",
            app_secret="EXAMPLE_FS_SECRET",
            encrypt_key=b"EXAMPLE_FS_KEY",
            webhook_url="https://open.example.com/hook",
            mode="auto",
            find_spec_fn=lambda _n: None,
            http_post=lambda *_a, **_kw: _FakeHTTPResponse(200, {"code": 0}),
            resolve_fn=lambda _h, _p: [_PUB_IP],
        )
        self.assertEqual(fs_fb.active_mode, "webhook")
        asyncio.run(fs_fb.start())
        self.assertTrue(fs_fb.connected)
        res_fb = fs_fb.send_message(channel_adapter.OutboundMessage(target_id="oc_1", text="hi"))
        self.assertTrue(res_fb.ok)
        asyncio.run(fs_fb.stop())

        # 2. FeishuWsRunner WS mode runs in dedicated thread + dedicated event loop while main loop is running
        async def _run_isolated():
            main_loop = asyncio.get_running_loop()
            main_tid = threading.get_ident()
            received_evt = asyncio.Event()
            received_inb: list[channel_adapter.InboundMessage] = []
            worker_info: dict = {}

            class _FakeLarkClient:
                def __init__(self, *, app_id, app_secret, on_event, loop):
                    self._on_event = on_event
                    self._loop = loop
                    self._stop = threading.Event()

                def start(self):
                    worker_info["tid"] = threading.get_ident()
                    worker_info["loop"] = asyncio.get_event_loop()
                    # Simulate lark-oapi calling run_until_complete on its own thread loop (must NOT raise!)
                    self._loop.run_until_complete(asyncio.sleep(0.01))
                    self._on_event(
                        {
                            "header": {"event_id": "fev1", "event_type": "im.message.receive_v1"},
                            "event": {
                                "sender": {"sender_id": {"open_id": "ou_1"}},
                                "message": {"message_id": "fm1", "chat_id": "oc_1", "content": '{"text":"hello lark"}'},
                            },
                        }
                    )
                    self._stop.wait(timeout=2.0)

                def stop(self):
                    self._stop.set()

            async def _on_inb(inb: channel_adapter.InboundMessage):
                received_inb.append(inb)
                received_evt.set()

            fs_ws = channel_runners.FeishuWsRunner(
                channel_id="fs_ws",
                app_id="cli_example",
                app_secret="EXAMPLE_FS_SECRET",
                mode="ws",
                ws_client_factory=_FakeLarkClient,
                on_inbound=_on_inb,
            )
            await fs_ws.start()
            await asyncio.wait_for(received_evt.wait(), timeout=3.0)
            await fs_ws.stop()

            self.assertNotEqual(worker_info["tid"], main_tid)
            self.assertIsNot(worker_info["loop"], main_loop)
            self.assertEqual(len(received_inb), 1)
            self.assertEqual(received_inb[0].text, "hello lark")

        asyncio.run(_run_isolated())


class TestC7FlatLayoutRegistrationAndProtectedFiles(unittest.TestCase):
    """C7: Flat layout, zero `import bridge`, and 4-source registration completeness."""

    def test_c7_flat_layout_no_bridge_imports_and_four_truth_sources(self) -> None:
        self.assertFalse((BRIDGE_DIR / "__init__.py").exists())
        subdirs = [p.name for p in BRIDGE_DIR.iterdir() if p.is_dir() and p.name != "__pycache__"]
        self.assertEqual(subdirs, [])

        for fname in ("channel_runners.py", "channel_manager.py"):
            fpath = BRIDGE_DIR / fname
            self.assertTrue(fpath.is_file())
            tree = ast.parse(fpath.read_text(encoding="utf-8"), filename=f"bridge/{fname}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name, "bridge")
                        self.assertFalse(alias.name.startswith("bridge."))
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotEqual(node.module, "bridge")
                    if node.module:
                        self.assertFalse(node.module.startswith("bridge."))

        # 4 truth sources
        import cli as bridge_cli  # noqa: E402
        import verify_gate  # noqa: E402

        for fname in ("channel_runners.py", "channel_manager.py"):
            self.assertIn(fname, bridge_cli.RUNTIME_BRIDGE_FILES)

        self.assertIn("tests/test_channel_runners.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_channel_runners.py", verify_gate.SECURITY_TEST_FILES)

        if (SCRIPTS_DIR / "sync_live.py").is_file():
            import sync_live  # noqa: E402

            mapped = {rel for rel, *_ in sync_live.MAPPINGS}
            self.assertIn("bridge/channel_runners.py", mapped)
            self.assertIn("bridge/channel_manager.py", mapped)

        if (SCRIPTS_DIR / "export_public.py").is_file():
            import export_public  # noqa: E402

            self.assertTrue(export_public.is_public_core("bridge/channel_runners.py"))
            self.assertTrue(export_public.is_public_core("bridge/channel_manager.py"))
            self.assertIn("tests/test_channel_runners.py", export_public.CORE_SYNC_EXACT)


class TestC8Rfc2606ComplianceAndZeroRealExternalCalls(unittest.TestCase):
    """C8: Offline mocked CLI flows (`--weixin-login` + `pairing`) with RFC2606 domains only."""

    def test_c8_weixin_qr_login_and_pairing_cli_fully_offline_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            tok_file = tdir / "wx_token.json"
            pair_file = tdir / "pair_state.json"

            # 1. --weixin-login offline mocked flow
            poll_seq = [
                _FakeHTTPResponse(200, {"status": "waiting"}),
                _FakeHTTPResponse(
                    200,
                    {
                        "status": "confirmed",
                        "bot_token": "EXAMPLE_CONFIRMED_WX_TOKEN_777",
                        "ilink_bot_id": "wx-bot-1",
                        "baseurl": "https://ilink.example.com",
                        "ilink_user_id": "wx-owner-1",
                    },
                ),
            ]

            def _fake_get(url: str, **kw):
                if url.endswith("/get_bot_qrcode"):
                    return _FakeHTTPResponse(200, {"qrcode": "qr-abc", "qrcode_img_content": "https://qr.example.com/1"})
                return poll_seq.pop(0)

            def _wx_factory(**kw):
                return channel_runners.WeixinIlinkRunner(
                    channel_id=kw.get("channel_id", "weixin-login"),
                    base_url=kw.get("base_url", "https://ilink.example.com"),
                    http_get=_fake_get,
                    resolve_fn=lambda _h, _p: [_PUB_IP],
                )

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = channel_manager.main(
                    ["--weixin-login", "--weixin-base-url", "https://ilink.example.com", "--token-file", str(tok_file)],
                    weixin_runner_factory=_wx_factory,
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertNotIn("EXAMPLE_CONFIRMED_WX_TOKEN_777", buf.getvalue())
            self.assertEqual(stat.S_IMODE(os.lstat(tok_file).st_mode), 0o600)
            saved = channel_runners.load_weixin_token(tok_file)
            self.assertEqual(saved["bot_token"], "EXAMPLE_CONFIRMED_WX_TOKEN_777")

            # 2. pairing CLI: issue -> list -> approve -> revoke
            buf_issue = io.StringIO()
            with contextlib.redirect_stdout(buf_issue):
                rc_i = channel_manager.main(["pairing", "issue", "--state-file", str(pair_file), "--channel", "dc1"])
            self.assertEqual(rc_i, 0)
            issued = json.loads(buf_issue.getvalue())
            code = issued["code"]

            buf_list = io.StringIO()
            with contextlib.redirect_stdout(buf_list):
                rc_l = channel_manager.main(["pairing", "list", "--state-file", str(pair_file)])
            self.assertEqual(rc_l, 0)
            # list MUST NEVER expose plaintext pending code
            self.assertNotIn(code, buf_list.getvalue())

            buf_app = io.StringIO()
            with contextlib.redirect_stdout(buf_app):
                rc_a = channel_manager.main(
                    ["pairing", "approve", "--state-file", str(pair_file), "--channel", "dc1", "--sender", "u1", "--code", code]
                )
            self.assertEqual(rc_a, 0)

            buf_rev = io.StringIO()
            with contextlib.redirect_stdout(buf_rev):
                rc_r = channel_manager.main(
                    ["pairing", "revoke", "--state-file", str(pair_file), "--channel", "dc1", "--sender", "u1"]
                )
            self.assertEqual(rc_r, 0)


if __name__ == "__main__":
    unittest.main()

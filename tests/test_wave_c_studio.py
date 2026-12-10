"""Synthetic live HTTP/UDS/SSE contracts for the Studio per-Team boundary."""
from __future__ import annotations
import asyncio
import json
import os
import time
from unittest import mock
from pathlib import Path
import sys
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
from scripts.verify_gate import NoRealBrowserFinder, install_no_real_browser_hook
from tests.test_studio_webui_wave6 import _Wave6StudioBase, TEST_PASS_ADMIN, TEST_PASS_RO
from studio.server import EVENT_HUB_KEY, ROOM_SERVICE_KEY, FEDERATION_SERVICE_KEY
from studio.team_mirror_service import load_policy, safe_projects
from studio.room_service import StudioRoomService
from aiohttp.test_utils import make_mocked_request


_owned_browser_finder = None


def setUpModule():
    """Guard test execution without leaking a finder during discovery imports."""
    global _owned_browser_finder
    if any(finder is _owned_browser_finder for finder in sys.meta_path):
        return
    _owned_browser_finder = None
    already_installed = any(isinstance(finder, NoRealBrowserFinder) for finder in sys.meta_path)
    if not already_installed:
        _owned_browser_finder = install_no_real_browser_hook()


def tearDownModule():
    """Remove only the exact finder installed by this module, never an outer guard."""
    global _owned_browser_finder
    if _owned_browser_finder is not None:
        for index, finder in enumerate(sys.meta_path):
            if finder is _owned_browser_finder:
                del sys.meta_path[index]
                break
        _owned_browser_finder = None


class TestWaveCStudio(_Wave6StudioBase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        self._start_ipc("demo_worker_bot")
        self.headers = await self._login_headers("admin_w6", TEST_PASS_ADMIN)
        for tid in ("alpha", "beta"):
            resp = await self.client.post("/api/federation/teams", headers=self.headers,
                json={"team_id": tid, "display_name": tid, "leader_agent_id": "demo_worker_bot",
                      "members": ["demo_worker_bot"]})
            self.assertEqual(resp.status, 200, await resp.text())
        self.sources.projects_dir = self.root / "projects"
        self.sources.projects_dir.mkdir()
        self.config = json.loads((self.bus_dir / "team_config.json").read_text())
        self.config["team_mirrors"] = {}
        for i, tid in enumerate(("alpha", "beta")):
            uid = 111111111 if tid == "alpha" else 333333333
            self.config["team_mirrors"][tid] = {"chat_id": -10101 - i, "thread_id": 7,
                "enabled": True, "binding_generation": 1, "acl": {
                "read": [{"bot_key": "main", "user_id": uid}, {"bot_key": "main", "user_id": 222222222}],
                "write": [{"bot_key": "main", "user_id": uid}], "admins": []}}
        self.save_config()
        self.ledger = []
        self.ipc_servers["demo_worker_bot"].tg_group_send_fn = self.fake_send

    def save_config(self):
        (self.bus_dir / "team_config.json").write_text(json.dumps(self.config))

    def add_row(self, tid, mid, text="same"):
        binding = load_policy(self.sources).for_team(tid)
        row = {"seq": mid, "message_id": mid, "thread_id": 7, "ts": time.time(),
            "sender_handle": "tester", "sender_role": "human", "is_bot": False,
            "full_text": text, "team_id": tid, "binding_generation": binding.generation}
        path = self.bus_dir / "group_history" / (str(binding.chat_id) + ".json")
        path.parent.mkdir(exist_ok=True)
        doc = json.loads(path.read_text()) if path.exists() else {"entries": []}
        doc["entries"].append(row)
        path.write_text(json.dumps(doc))
        return row

    def fake_send(self, req):
        self.tg_group_calls.append(dict(req))
        row = self.add_row("alpha", 100 + len(self.tg_group_calls), str(req["content"]))
        return 202, {"ok": True, "origin_msg_id": row["message_id"], "entry": row}

    async def test_http_acl_lists_history_activity_mutation_and_readonly(self):
        self.add_row("beta", 1, "beta-private")
        for endpoint in ("/api/rooms", "/api/federation/teams"):
            resp = await self.client.get(endpoint, headers=self.headers)
            self.assertEqual(resp.status, 200, await resp.text())
            self.assertNotIn('"beta"', await resp.text())
        for suffix in ("messages", "activity"):
            resp = await self.client.get("/api/rooms/team_beta/" + suffix, headers=self.headers)
            self.assertEqual(resp.status, 403)
            self.assertNotIn("beta-private", await resp.text())
        for method, path, body in (("post", "/api/rooms/team_beta/messages", {"content": "x"}),
                ("patch", "/api/federation/teams/beta", {"description": "x"})):
            resp = await getattr(self.client, method)(path, headers=self.headers, json=body)
            self.assertEqual(resp.status, 403)
        readonly = await self._login_headers("viewer_w6", TEST_PASS_RO)
        resp = await self.client.post("/api/rooms/team_alpha/messages", headers=readonly, json={"content": "x"})
        self.assertEqual(resp.status, 403)
        bad = dict(self.headers, **{"X-Studio-CSRF": "invalid"})
        resp = await self.client.post("/api/rooms/team_alpha/messages", headers=bad, json={"content": "x"})
        self.assertEqual(resp.status, 403)
        self.assertEqual(self.tg_group_calls, [])

    async def test_http_send_uds_watcher_identity_and_nested_spoof(self):
        for key in ("chat_id", "thread_id", "binding_generation", "default_workdir", "bot_key", "role"):
            resp = await self.client.post("/api/rooms/team_alpha/messages", headers=self.headers,
                json={"content": "x", "attachments": [{key: "forged"}]})
            self.assertEqual(resp.status, 400, (key, await resp.text()))
        hub = self.app[EVENT_HUB_KEY]
        baseline = len(hub._events)
        for _ in range(2):
            resp = await self.client.post("/api/rooms/team_alpha/messages", headers=self.headers,
                json={"content": "same"})
            self.assertEqual(resp.status, 201, await resp.text())
        self.assertEqual(len(self.tg_group_calls), 2)
        req = self.tg_group_calls[0]
        self.assertEqual(req["channel"], "team_mirror:alpha")
        self.assertEqual(req["bot_key"], "main")
        self.assertEqual(req["user_id"], 111111111)
        self.assertIn("request_id", req)
        self.assertEqual(self.room_turn_calls, [])
        hub._poll_team_mirror_history()
        events = [e for e in list(hub._events)[baseline:] if e[1] == "room_message"]
        self.assertEqual(len(events), 2)
        self.assertEqual(len({e[2]["msg_id"] for e in events}), 2)
        resp = await self.client.get("/api/rooms/team_alpha/messages", headers=self.headers)
        body = await resp.json()
        self.assertEqual(len(body["messages"]), 2)
        wire = json.dumps(body)
        self.assertNotIn("binding_generation", wire)
        self.assertNotIn("chat_id", wire)

    async def fake_handler_post(self, service, key, *, bot="main", uid=111111111, room="team_alpha"):
        # Exercise the actual handler with authenticated synthetic actors and bounded parser.
        request = make_mocked_request("POST", "/api/rooms/" + room + "/messages",
            headers={"Idempotency-Key": key}, match_info={"room_id": room})
        sess = {"bot": bot, "user_id": uid, "username": "synthetic", "session_hash": "test-session", "role": "admin"}
        with mock.patch.object(service, "_enforce_write_gate", mock.AsyncMock(return_value=(True, sess, None))), \
                mock.patch("studio.room_service._read_bounded_json_body", mock.AsyncMock(
                    return_value=(True, {"content": "idempotent-message"}, 200, "", ""))):
            response = await service.handle_post_room_message(request)
        return response.status, json.loads(response.body)

    def fresh_room_service(self):
        old = self.app[ROOM_SERVICE_KEY]
        fresh = StudioRoomService(self.auth_mgr, self.sources, self.app[EVENT_HUB_KEY], old.audit,
            rate_limit_max=200, global_rate_limit_max=400)
        fresh.set_federation_service(self.app[FEDERATION_SERVICE_KEY])
        return fresh

    async def test_http_idempotency_retry_durable_receipt_and_acl_revocation(self):
        headers = dict(self.headers, **{"Idempotency-Key": "http-retry-1"})
        response = await self.client.post("/api/rooms/team_alpha/messages", headers=headers,
            json={"content": "idempotent-message", "idempotency_key": "http-retry-1"})
        self.assertEqual(response.status, 201, await response.text())
        prior = await response.json()
        response = await self.client.post("/api/rooms/team_alpha/messages", headers=headers,
            json={"content": "idempotent-message"})
        self.assertEqual(response.status, 201)
        self.assertEqual(await response.json(), prior)
        self.assertEqual(len(self.tg_group_calls), 1)
        self.assertEqual(self.tg_group_calls[0]["request_id"], prior["request_id"])
        fresh = self.fresh_room_service()
        status, body = await self.fake_handler_post(fresh, "http-retry-1")
        self.assertEqual((status, body), (201, prior))
        self.assertEqual(len(self.tg_group_calls), 1)
        self.config["team_mirrors"]["alpha"]["acl"] = {"read": [], "write": [], "admins": []}
        self.save_config()
        response = await self.client.post("/api/rooms/team_alpha/messages", headers=headers,
            json={"content": "idempotent-message"})
        self.assertEqual(response.status, 403)
        wire = await response.text()
        self.assertNotIn(prior["request_id"], wire)
        self.assertNotIn("idempotent-message", wire)
        self.assertEqual(len(self.tg_group_calls), 1)

    async def test_http_idempotency_invalid_keys_no_effects(self):
        for key in ("", " space", "slash/key", "a" * 129, "ümlaut", 7, None, True, [], {}):
            response = await self.client.post("/api/rooms/team_alpha/messages", headers=self.headers,
                json={"content": "x", "idempotency_key": key})
            self.assertEqual(response.status, 400, (key, await response.text()))
        for key in ("", "slash/key", "a" * 129):
            response = await self.client.post("/api/rooms/team_alpha/messages",
                headers=dict(self.headers, **{"Idempotency-Key": key}), json={"content": "x"})
            self.assertEqual(response.status, 400)
        response = await self.client.post("/api/rooms/team_alpha/messages",
            headers=dict(self.headers, **{"Idempotency-Key": "header-key"}),
            json={"content": "x", "idempotency_key": "body-key"})
        self.assertEqual(response.status, 400)
        response = await self.client.post("/api/rooms/team_alpha/messages",
            headers=list(self.headers.items()) + [("Idempotency-Key", "one"), ("Idempotency-Key", "two")],
            json={"content": "x"})
        self.assertEqual(response.status, 400)
        self.assertEqual(self.tg_group_calls, [])
        self.assertEqual(self.room_turn_calls, [])
        self.assertFalse((self.bus_dir / "studio_team_requests").exists())

    async def test_idempotency_scopes_bot_uid_room_and_body_only(self):
        for tid in ("alpha", "beta"):
            acl = self.config["team_mirrors"][tid]["acl"]
            for action in ("read", "write"):
                acl[action] = [{"bot_key": bot, "user_id": uid} for bot, uid in
                    (("main", 111111111), ("main", 333333333), ("secondary", 111111111))]
        self.save_config()
        service = self.app[ROOM_SERVICE_KEY]
        # A synthetic downstream driver permits identities not configured in the
        # fixture Bridge while still exercising the real HTTP handler and policy.
        async def driver(**payload):
            return self.fake_send(payload)
        service._call_bot_tg_group_send = driver
        original_fresh = self.fresh_room_service
        def fresh_with_driver():
            fresh = original_fresh()
            fresh._call_bot_tg_group_send = driver
            return fresh
        self.fresh_room_service = fresh_with_driver
        seen = []
        for bot, uid, room in (("main", 111111111, "team_alpha"), ("main", 333333333, "team_alpha"),
                ("secondary", 111111111, "team_alpha"), ("main", 111111111, "team_beta")):
            status, body = await self.fake_handler_post(service, "same-key", bot=bot, uid=uid, room=room)
            self.assertEqual(status, 201, body)
            seen.append(body["request_id"])
            retry_status, retry_body = await self.fake_handler_post(self.fresh_room_service(), "same-key", bot=bot, uid=uid, room=room)
            self.assertEqual((retry_status, retry_body), (status, body))
        self.assertEqual(len(set(seen)), 4)
        self.assertEqual(len(self.tg_group_calls), 4)
        response = await self.client.post("/api/rooms/team_alpha/messages", headers=self.headers,
            json={"content": "body-only", "idempotency_key": "body-only-key"})
        self.assertEqual(response.status, 201, await response.text())
        prior = await response.json()
        response = await self.client.post("/api/rooms/team_alpha/messages", headers=self.headers,
            json={"content": "body-only", "idempotency_key": "body-only-key"})
        self.assertEqual(await response.json(), prior)
        self.assertEqual(len(self.tg_group_calls), 5)

    async def test_idempotency_pending_claim_crash_and_concurrent_retry(self):
        service = self.app[ROOM_SERVICE_KEY]
        entered, release = asyncio.Event(), asyncio.Event()
        original = service._send_team_mirror_once
        async def pause(*args, **kwargs):
            entered.set()
            await release.wait()
            return await original(*args, **kwargs)
        with mock.patch.object(service, "_send_team_mirror_once", side_effect=pause):
            first = asyncio.create_task(self.fake_handler_post(service, "concurrent-key"))
            await entered.wait()
            status, body = await self.fake_handler_post(self.fresh_room_service(), "concurrent-key")
            self.assertEqual(status, 409)
            self.assertTrue(body["reconciliation_required"])
            self.assertEqual(self.tg_group_calls, [])
            release.set()
            first_status, first_body = await first
        self.assertEqual(first_status, 201)
        self.assertEqual(body["request_id"], first_body["request_id"])
        self.assertEqual(len(self.tg_group_calls), 1)
        # Process interruption between durable claim and dispatch leaves an ambiguous claim.
        with mock.patch.object(service, "_send_team_mirror_once", side_effect=asyncio.CancelledError):
            with self.assertRaises(asyncio.CancelledError):
                await self.fake_handler_post(service, "crash-key")
        for _ in range(2):
            status, body = await self.fake_handler_post(self.fresh_room_service(), "crash-key")
            self.assertEqual(status, 409)
            self.assertTrue(body["reconciliation_required"])
        self.assertEqual(len(self.tg_group_calls), 1)

    async def test_idempotency_crash_after_dispatch_and_claim_fsync_failure(self):
        service = self.app[ROOM_SERVICE_KEY]
        original_write = service._write_team_request
        def fail_receipt(directory, name, doc):
            if doc.get("state") == "complete":
                raise OSError("synthetic crash before receipt persistence")
            return original_write(directory, name, doc)
        with mock.patch.object(service, "_write_team_request", side_effect=fail_receipt):
            status, body = await self.fake_handler_post(service, "after-send-crash")
        self.assertEqual(status, 503)
        self.assertTrue(body["reconciliation_required"])
        self.assertEqual(len(self.tg_group_calls), 1)
        sent_request_id = self.tg_group_calls[0]["request_id"]
        for _ in range(2):
            status, body = await self.fake_handler_post(self.fresh_room_service(), "after-send-crash")
            self.assertEqual(status, 409)
            self.assertEqual(body["request_id"], sent_request_id)
        self.assertEqual(len(self.tg_group_calls), 1)
        with mock.patch("studio.room_service.os.fsync", side_effect=OSError("synthetic fsync failure")):
            status, body = await self.fake_handler_post(service, "non-durable-claim")
        self.assertEqual(status, 503)
        self.assertTrue(body["reconciliation_required"])
        self.assertEqual(len(self.tg_group_calls), 1)

    async def test_idempotency_claim_storage_fail_closed_and_ambiguous_receipt(self):
        service = self.app[ROOM_SERVICE_KEY]
        # A timeout is itself a stable receipt, never a reason to submit IPC again.
        with mock.patch.object(service, "_call_bot_tg_group_send", mock.AsyncMock(
                return_value=(504, {"ok": False, "reconciliation_required": True}))) as send:
            status, body = await self.fake_handler_post(service, "timeout-key")
            self.assertEqual(status, 504)
            self.assertTrue(body["reconciliation_required"])
            self.assertEqual(await self.fake_handler_post(self.fresh_room_service(), "timeout-key"), (status, body))
            self.assertEqual(send.await_count, 1)
        root = self.bus_dir / "studio_team_requests"
        claim = next(root.glob("*.json"))
        self.assertEqual(claim.stat().st_mode & 0o777, 0o600)
        self.assertEqual(root.stat().st_mode & 0o777, 0o700)
        for special in ("corrupt", "symlink", "fifo"):
            claim.unlink()
            if special == "corrupt":
                claim.write_text("{broken")
            elif special == "symlink":
                claim.symlink_to(self.root / "outside-missing.json")
            else:
                os.mkfifo(claim)
            status, body = await self.fake_handler_post(self.fresh_room_service(), "timeout-key")
            self.assertEqual(status, 503)
            self.assertTrue(body["reconciliation_required"])
        self.assertEqual(self.tg_group_calls, [])
        claim.unlink()
        root.rmdir()
        outside = self.root / "outside-requests"
        outside.mkdir()
        root.symlink_to(outside, target_is_directory=True)
        status, body = await self.fake_handler_post(self.fresh_room_service(), "new-symlink-key")
        self.assertEqual(status, 503)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual(self.tg_group_calls, [])

    async def read_until(self, response, marker):
        collected = ""
        async with asyncio.timeout(2):
            while marker not in collected:
                collected += (await response.content.readline()).decode()
        return collected

    async def test_sse_actual_replay_live_and_revocation(self):
        hub = self.app[EVENT_HUB_KEY]
        cursor = hub.publish("notice", {"text": "cursor"})
        hub.publish("room_message", {"room_id": "team_beta", "text": "beta-replay"})
        hub.publish("room_message", {"room_id": "team_alpha", "text": "alpha-replay"})
        response = await self.client.get("/api/events?after_seq=" + str(cursor), headers=self.headers)
        self.assertEqual(response.status, 200)
        replay = await self.read_until(response, "alpha-replay")
        self.assertNotIn("beta-replay", replay)
        hub.publish("room_message", {"room_id": "team_beta", "text": "beta-live"})
        hub.publish("room_message", {"room_id": "team_alpha", "text": "alpha-live"})
        live = await self.read_until(response, "alpha-live")
        self.assertNotIn("beta-live", live)
        self.config["team_mirrors"]["alpha"]["acl"] = {"read": [], "write": [], "admins": []}
        self.save_config()
        hub.publish("room_message", {"room_id": "team_alpha", "text": "revoked-private"})
        hub.publish("notice", {"text": "public-sentinel"})
        after = await self.read_until(response, "public-sentinel")
        self.assertNotIn("revoked-private", after)
        response.close()

    async def test_cold_history_rebind_default_deletion_and_timeout(self):
        hub = self.app[EVENT_HUB_KEY]
        self.add_row("alpha", 1)
        hub._poll_team_mirror_history()
        hub._poll_team_mirror_history()
        self.assertEqual(len([e for e in hub._events if e[1] == "room_message"]), 1)
        self.config["team_mirrors"]["alpha"]["binding_generation"] += 1
        self.save_config()
        response = await self.client.get("/api/rooms/team_alpha/messages", headers=self.headers)
        self.assertEqual((await response.json())["messages"], [])
        response = await self.client.get("/api/rooms/lobby/messages", headers=self.headers)
        self.assertEqual(response.status, 403)
        service = self.app[ROOM_SERVICE_KEY]
        with mock.patch.object(service, "_call_bot_tg_group_send", return_value=(504, {"ok": False, "reconciliation_required": True})) as call:
            response = await self.client.post("/api/rooms/team_alpha/messages", headers=self.headers, json={"content": "x"})
            self.assertEqual(response.status, 504)
            self.assertTrue((await response.json())["reconciliation_required"])
            self.assertEqual(call.call_count, 1)

    async def test_original_generation_dispatch_guard_and_whitelist_symlink(self):
        original = load_policy(self.sources).for_team("alpha").generation
        self.config["team_mirrors"]["alpha"]["binding_generation"] += 1
        self.save_config()
        service = self.app[FEDERATION_SERVICE_KEY]
        with self.assertRaises(PermissionError):
            service.dispatch_team_external_agents_sync(external_targets=[], team_id="alpha", room_id="team_alpha",
                user_content="old", recent_messages=[], sess={"bot": "main", "user_id": 111111111},
                original_generation=original)
        real = self.root / "real-project"
        real.mkdir()
        linked = self.root / "linked-project"
        linked.symlink_to(real, target_is_directory=True)
        (self.sources.projects_dir / "p.json").write_text(json.dumps({"id": "p", "workdir": str(linked)}))
        self.assertEqual(safe_projects(self.sources), {})


class TestWaveCUnreadableCompatibility(_Wave6StudioBase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        self.headers = await self._login_headers("admin_w6", TEST_PASS_ADMIN)

    async def assert_blocked_targets(self):
        for path in ("/api/rooms/team_alpha/messages", "/api/rooms/team_alpha/activity",
                "/api/rooms/lobby/messages", "/api/federation/teams/alpha"):
            response = await self.client.get(path, headers=self.headers)
            self.assertEqual(response.status, 403, (path, await response.text()))
        for path in ("/api/rooms/lobby/messages", "/api/rooms/team_alpha/messages",
                "/api/federation/workbench/chatroom/messages"):
            response = await self.client.post(path, headers=self.headers, json={"content": "not sent"})
            self.assertEqual(response.status, 403)
        self.assertEqual(self.tg_group_calls, [])
        self.assertEqual(self.room_turn_calls, [])

    async def test_never_activated_symlink_fifo_static_rooms_only(self):
        cfg = self.bus_dir / "team_config.json"
        outside = self.root / "private-config.json"
        outside.write_text(json.dumps({"team_mirrors": {"secret-team": {"chat_id": -19999}},
            "members": ["private-member"], "private": "PRIVATE_CANARY"}))
        for special in ("symlink", "fifo"):
            cfg.unlink()
            if special == "symlink":
                cfg.symlink_to(outside)
            else:
                import os
                os.mkfifo(cfg)
            snapshot = load_policy(self.sources)
            self.assertFalse(snapshot.readable)
            self.assertFalse(snapshot.activation_known)
            response = await self.client.get("/api/rooms", headers=self.headers)
            self.assertEqual(response.status, 200)
            body = await response.json()
            self.assertEqual(body, {"ok": True, "rooms": [{"room_id": "lobby",
                "title": "大厅 Lobby", "topic": "多 Bot 协作频道", "mode": "web_room",
                "mirror_bound": False, "default_bot": "", "message_count": 0,
                "last_seq": 0}], "total": 1})
            wire = json.dumps(body)
            for forbidden in ("private-member", "PRIVATE_CANARY", "secret-team", "-19999",
                    str(self.root), "team_id", "members", "chat_id", "workdir"):
                self.assertNotIn(forbidden, wire)
            response = await self.client.get("/api/federation/workbench/chatroom/messages", headers=self.headers)
            self.assertEqual(response.status, 403)
            self.assertEqual((await response.json())["code"], "SECURITY_SYMLINK_REJECTED")
            await self.assert_blocked_targets()
        cfg.unlink()

    async def test_observed_activation_config_deletion_never_static(self):
        cfg = self.bus_dir / "team_config.json"
        doc = json.loads(cfg.read_text())
        doc["team_mirrors"] = {}
        cfg.write_text(json.dumps(doc))
        self.assertTrue(load_policy(self.sources).namespace_present)
        cfg.unlink()
        snapshot = load_policy(self.sources)
        self.assertFalse(snapshot.readable)
        self.assertTrue(snapshot.activation_known)
        response = await self.client.get("/api/rooms", headers=self.headers)
        self.assertEqual(response.status, 403)
        await self.assert_blocked_targets()

    async def test_cold_durable_marker_config_missing_never_static(self):
        # This fresh bus has never exposed a per-Team document to a reader.
        (self.bus_dir / ".team_mirrors.enabled").write_text(json.dumps({"enabled": True}))
        (self.bus_dir / "team_config.json").unlink()
        snapshot = load_policy(self.sources)
        self.assertFalse(snapshot.readable)
        self.assertTrue(snapshot.activation_known)
        response = await self.client.get("/api/rooms", headers=self.headers)
        self.assertEqual(response.status, 403)
        await self.assert_blocked_targets()


if __name__ == "__main__":
    import unittest
    unittest.main()

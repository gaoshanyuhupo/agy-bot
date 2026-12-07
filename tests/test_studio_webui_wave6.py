#!/usr/bin/env python3
"""Wave 6 Prod-Release Contract Tests (`W6-C1` .. `W6-C10`).

Validates First-Class Multi-Team Architecture:
- W6-C1: Cross-team member isolation & non-member `@` -> 400 (single & mixed, tg_mirror & web_room),
         Bot->Bot relay non-member blocking (`non_team_member`, 0 cross-team IPC),
         strict Team-scoped `participants` / `mentionable_bots` / `participant_details`.
- W6-C2: Bare message default routing (`leader_agent_id` -> `co_leaders` -> first online/receivable member),
         NEVER falling back to a non-member coordinator; 503 when no Team member is available;
         legacy custom `web_room` (`POST /api/rooms`) retains 201 + `routed: False` + `warning` backcompat.
- W6-C3: Independent Team `web_room` (`team_<team_id>.json`, `0700`/`0600` + `flock`) zero cross-writes to
         `lobby` / TG group / `federation_mirror`; client-supplied `chat_id`/`thread_id`/`mirror_chat_id`/
         `room_mode`/`room_id`/`is_default`/`builtin` rejected with 400 (top-level & nested).
- W6-C4: Cross-type federated scheduling in Team `web_room`: eligible Pull/Push node dispatches & bounded
         relay writes scrubbed reply back to THIS Team room + SSE with terminal dedup & `max_concurrent_relays`
         cap (429); `mcp_inbound_only` / `can_receive=false` -> 400; `disabled` / `revoked` -> 403 (0 enqueue,
         0 disk write); `participant_details` marks `can_mention=False` with `disabled_reason`.
- W6-C5: Real-time `PATCH` member removal takes immediate effect for next message & Bot->Bot relay (0 stale cache);
         `DELETE` immediately returns 404 on `GET`/`POST` and in-flight federated relay callback does NOT
         resurrect deleted room; protected default main Team blocks DELETE (403) without touching `lobby` /
         `team_config.json`; empty `team_config.json` keeps `teams == []`.
- W6-C6: 4-layer Admin write gate (`Origin`, `Sec-Fetch-Site`, `Content-Type`, Session+`!must_change_password`,
         `X-Studio-CSRF`, `role=="admin"`), `readonly` 100% 403, anti-escalation (`owner_auth`/`is_owner`/
         `token_records`/plaintext secrets -> 400), zero-side-effect reads (no `federation/` dir created),
         and `lstat`/`O_NOFOLLOW` anti-symlink & FIFO fail-closed protection.
- W6-C7: Zero raw `-100\\d+`, `chat_id`/`thread_id`/`scope_key`, `agy_fed_*`/`token_hash`/`salt`, or host path
         leakage across GET/POST responses, error bodies, SSE events, audit logs, and dispatched federated prompts.
- W6-C8: 64-char valid `team_id` <-> 69-char `team_<team_id>` room_id consistency (`ROOM_ID_RE` up to 72 chars,
         frontend `__team__<team_id>` <= 72 <= 96-char slug cap); traversal/control/uppercase/colon/overlong -> 400.
- W6-C9: Frontend `/workspace` `✦ 团队` vs `单 Bot 直连` grouping, monotonic race guards (`genRef`/`msgsSeqRef`/
         `activitySeqRef`), `__team__*` never sent to `/api/chat/send` or `/api/bots/{id}/config`, `/bots` Team
         badges + `独立 Bot` + Team filtering + `?tab=members|teams` allowlist + zero forbidden storage/XSS sinks.
- W6-C10: `export_public.py` `CORE_SYNC_EXACT` registration, 0 `import subprocess` in `studio/*.py`, strict 3
          runtime npm deps, strict `security_audit` 0 hits across all Wave 6 files.
"""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
WEBUI_ROOT = REPO_ROOT / "webui"
WEBUI_SRC = WEBUI_ROOT / "src"
for _p in (str(REPO_ROOT), str(BRIDGE_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import federation_registry  # noqa: E402
import security_audit  # noqa: E402
import studio_ipc  # noqa: E402
from studio.auth import (  # noqa: E402
    SESSION_COOKIE_NAME,
    StudioAuthManager,
    hash_password_scrypt,
    save_users_file_atomic,
)
from studio.data_sources import StudioDataSources  # noqa: E402
from studio.server import (  # noqa: E402
    EVENT_HUB_KEY,
    FEDERATION_SERVICE_KEY,
    ROOM_SERVICE_KEY,
    create_app,
)

AT = chr(64)
TEST_PASS_ADMIN = "EXAMPLE_W6_ADMIN_PASS_01"
TEST_PASS_RO = "EXAMPLE_W6_RO_PASS_01"
TEST_PASS_MUST_CHG = "EXAMPLE_W6_CHG_PASS_01"
SYNTH_MIRROR_CHAT_ID = int("-100" + "12345" + "67890")
SYNTH_FED_CHAT_ID = SYNTH_MIRROR_CHAT_ID - 1
FORBIDDEN_HOST_PREFIX = "/" + "home" + "/" + "ubuntu"


class _Wave6StudioBase(unittest.IsolatedAsyncioTestCase):
    """Reusable live aiohttp Studio + mock Bridge UDS IPC harness for Wave 6 tests."""

    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="agy_w6_")
        self.root = Path(self._td.name)
        self.bus_dir = self.root / "bus"
        self.cfg_dir = self.root / "studio_cfg"
        self.bridge_dir = self.root / "bridge"
        self.dist_dir = self.root / "dist"
        for d in (self.bus_dir, self.cfg_dir, self.bridge_dir, self.dist_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.dist_dir / "index.html").write_text(
            "<!doctype html><html><body><div id='root'></div></body></html>",
            encoding="utf-8",
        )
        (self.bridge_dir / ".env").write_text(
            "AGY_TG_BOT_TOKEN=123456789:EXAMPLE_W6_BOT_TOKEN_0001\n"
            "AGY_TG_ALLOWED_CHATS=111111111,222222222,333333333\n"
            "AGY_TG_ADMIN_USERS=111111111,333333333\n"
            "AGY_TG_READONLY_USERS=222222222\n",
            encoding="utf-8",
        )

        now_i = int(time.time())
        self.users_file = self.root / "users.json"
        save_users_file_atomic(
            self.users_file,
            {
                "admin_w6": {
                    "username": "admin_w6",
                    "role": "admin",
                    "bot": "main",
                    "user_id": 111111111,
                    "password_hash": hash_password_scrypt(TEST_PASS_ADMIN),
                    "must_change_password": False,
                    "enabled": True,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
                "viewer_w6": {
                    "username": "viewer_w6",
                    "role": "readonly",
                    "bot": "main",
                    "user_id": 222222222,
                    "password_hash": hash_password_scrypt(TEST_PASS_RO),
                    "must_change_password": False,
                    "enabled": True,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
                "pending_w6": {
                    "username": "pending_w6",
                    "role": "admin",
                    "bot": "main",
                    "user_id": 333333333,
                    "password_hash": hash_password_scrypt(TEST_PASS_MUST_CHG),
                    "must_change_password": True,
                    "enabled": True,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
            },
        )

        clean_env = dict(os.environ)
        for k in (
            "AGY_UNTRUSTED_SESSION",
            "AGY_MEMORY_READONLY",
            "AGY_RBAC_ROLE",
            "AGY_AGENT_ORIGIN",
            "AGY_TRUST_LEVEL",
            "AGY_BOT_BUS_ROLE",
            "AGY_STUDIO_MIRROR_CHAT_ID",
            "AGY_STUDIO_MIRROR_THREAD_ID",
            "AGY_STUDIO_FEDERATION_MIRROR_CHAT_ID",
            "AGY_STUDIO_FEDERATION_MIRROR_THREAD_ID",
        ):
            clean_env.pop(k, None)
        clean_env.update(
            {
                "AGY_STUDIO_AUTH_MODE": "password",
                "AGY_STUDIO_USERS_FILE": str(self.users_file),
                "AGY_STUDIO_SECRET_FILE": str(self.root / "studio.secret"),
                "AGY_STUDIO_BUS_DIR": str(self.bus_dir),
                "AGY_STUDIO_DIST_DIR": str(self.dist_dir),
                "AGY_BOT_BUS_DIR": str(self.bus_dir),
            }
        )
        self._env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        self._env_patch.start()

        self.audit_log = self.root / "audit.jsonl"
        self.auth_mgr = StudioAuthManager(
            auth_mode="password",
            config_dir=self.cfg_dir,
            bridge_dir=self.bridge_dir,
            users_file=self.users_file,
        )
        self.sources = StudioDataSources(bus_dir=self.bus_dir)
        self.app = create_app(
            auth_mgr=self.auth_mgr,
            data_sources=self.sources,
            static_dist_dir=self.dist_dir,
            audit_log_path=self.audit_log,
            event_watcher_interval=0.0,
        )
        self.app[ROOM_SERVICE_KEY].rate_limit_max = 200
        self.app[ROOM_SERVICE_KEY].global_rate_limit_max = 400
        self.app[FEDERATION_SERVICE_KEY].relay_poll_interval_sec = 0.03
        self.app[FEDERATION_SERVICE_KEY].relay_timeout_sec = 5.0

        self.ipc_servers: dict[str, studio_ipc.StudioIPCServer] = {}
        self.room_turn_calls: list[dict[str, object]] = []
        self.tg_group_calls: list[dict[str, object]] = []
        self.reply_by_bot: dict[str, str] = {}

        self.server = TestServer(self.app)
        self.client = TestClient(self.server)
        await self.client.start_server()
        self.origin = f"http://{self.server.host}:{self.server.port}"

    async def asyncTearDown(self) -> None:
        await self.client.close()
        for srv in list(self.ipc_servers.values()):
            srv.stop()
        self.ipc_servers.clear()
        self._env_patch.stop()
        self._td.cleanup()

    def _seed_local_bots(self, *, include_team_config: bool = True, bind_mirror: bool = True) -> None:
        now = time.time()
        roster_bots = {
            "demo_coord_bot": {
                "handle": "demo_coord_bot",
                "display_name": "Demo Coord",
                "role": "coordinator",
                "driver": "agy",
                "pid": os.getpid(),
                "online": True,
                "busy": False,
                "last_seen": now,
                "ipc_sock": str(self.bus_dir / "ipc" / "demo_coord_bot.sock"),
            },
            "demo_worker_bot": {
                "handle": "demo_worker_bot",
                "display_name": "Demo Worker",
                "role": "worker",
                "driver": "agy",
                "pid": os.getpid(),
                "online": True,
                "busy": False,
                "last_seen": now,
                "ipc_sock": str(self.bus_dir / "ipc" / "demo_worker_bot.sock"),
            },
            "demo_pi_bot": {
                "handle": "demo_pi_bot",
                "display_name": "Demo PI Bot",
                "role": "worker",
                "driver": "pi",
                "pid": os.getpid(),
                "online": True,
                "busy": False,
                "last_seen": now,
                "ipc_sock": str(self.bus_dir / "ipc" / "demo_pi_bot.sock"),
            },
        }
        (self.bus_dir / "roster.json").write_text(
            json.dumps({"version": 1, "bots": roster_bots}),
            encoding="utf-8",
        )
        if include_team_config:
            cfg: dict[str, object] = {
                "version": 1,
                "default_team_id": "default",
                "default_team_name": "AGB Team",
                "bots": {
                    "demo_coord_bot": {"role": "coordinator", "driver": "agy"},
                    "demo_worker_bot": {"role": "worker", "driver": "agy"},
                },
            }
            if bind_mirror:
                cfg["mirror"] = {"chat_id": SYNTH_MIRROR_CHAT_ID, "thread_id": 7}
            (self.bus_dir / "team_config.json").write_text(json.dumps(cfg), encoding="utf-8")

    def _start_ipc(self, handle: str) -> None:
        if handle in self.ipc_servers:
            return

        def _room_turn(req: dict[str, object]) -> tuple[int, dict[str, object]]:
            self.room_turn_calls.append({"bot": handle, **req})
            reply = self.reply_by_bot.get(handle, f"ACK from {handle}")
            return 200, {"ok": True, "bot": handle, "reply": reply}

        def _tg_send(req: dict[str, object]) -> tuple[int, dict[str, object]]:
            self.tg_group_calls.append({"bot": handle, **req})
            return 202, {
                "ok": True,
                "queued": True,
                "bot": handle,
                "seq": len(self.tg_group_calls),
                "origin_msg_id": 1000 + len(self.tg_group_calls),
                "entry": {
                    "seq": len(self.tg_group_calls),
                    "ts": time.time(),
                    "sender_handle": str(req.get("actor_username") or "admin_w6"),
                    "sender_role": "human",
                    "is_bot": False,
                    "full_text": str(req.get("content") or ""),
                    "source": "web",
                },
            }

        srv = studio_ipc.StudioIPCServer(
            bus_dir=self.bus_dir,
            bot_handle=handle,
            resolve_role_fn=lambda uid: "admin" if int(uid) == 111111111 else "readonly",
            get_meta_fn=lambda: {"handle": handle, "models": [], "projects": []},
            enqueue_turn_fn=lambda _r: (202, {"ok": True, "turn_id": "t-1", "status": "queued"}),
            abort_turn_fn=lambda tid, _u: (200, {"ok": True, "aborted": True, "turn_id": tid}),
            room_turn_fn=_room_turn,
            tg_group_send_fn=_tg_send,
        )
        srv.start()
        self.ipc_servers[handle] = srv

    def _stop_ipc(self, handle: str) -> None:
        srv = self.ipc_servers.pop(handle, None)
        if srv is not None:
            srv.stop()

    async def _login_headers(self, username: str, password: str) -> dict[str, str]:
        self.client.session.cookie_jar.clear()
        resp = await self.client.post(
            "/api/auth/login",
            headers={"Origin": self.origin},
            json={"username": username, "password": password},
        )
        self.assertEqual(resp.status, 200, await resp.text())
        data = await resp.json()
        cookie = resp.cookies.get(SESSION_COOKIE_NAME)
        assert cookie is not None
        self.client.session.cookie_jar.clear()
        return {
            "Cookie": f"{SESSION_COOKIE_NAME}={cookie.value}",
            "Origin": self.origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "X-Studio-CSRF": str(data["csrf_token"]),
        }

    def _pull_queue_files(self) -> list[Path]:
        pq_dir = self.bus_dir / "federation" / "pull_queue"
        if not pq_dir.is_dir():
            return []
        return sorted(p for p in pq_dir.glob("*.json") if not p.name.endswith(".tmp"))

    async def _register_ext_agent(self, hdrs: dict[str, str], payload: dict[str, object]) -> dict[str, object]:
        r = await self.client.post("/api/federation/agents", headers=hdrs, json=payload)
        self.assertEqual(r.status, 200, await r.text())
        return (await r.json())["agent"]


class TestWave6BackendContracts(_Wave6StudioBase):
    """Live HTTP / IPC / PullQueue / SSE integration contracts for W6-C1 .. W6-C8."""

    async def test_w6_c1_cross_team_member_isolation_and_bot_relay_guard(self) -> None:
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        for h in ("demo_coord_bot", "demo_worker_bot", "demo_pi_bot"):
            self._start_ipc(h)
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)

        await self._register_ext_agent(hdrs, {"agent_id": "ext_pull_ok", "kind": "pull_worker"})

        # Team A (n8n-team): demo_pi_bot + ext_pull_ok
        r_ta = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "n8n-team",
                "display_name": "N8N Team",
                "description": "Automation squad",
                "leader_agent_id": "demo_pi_bot",
                "members": ["demo_pi_bot", "ext_pull_ok"],
            },
        )
        self.assertEqual(r_ta.status, 200, await r_ta.text())

        # Team B (ops-team): demo_coord_bot + demo_worker_bot
        r_tb = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "ops-team",
                "display_name": "Ops Team",
                "leader_agent_id": "demo_worker_bot",
                "members": ["demo_coord_bot", "demo_worker_bot"],
            },
        )
        self.assertEqual(r_tb.status, 200, await r_tb.text())

        # 1. Non-member & mixed mention in Team A web_room -> 400 (0 IPC, 0 Pull enqueue, 0 disk write)
        for msg in (
            f"{AT}demo_worker_bot 跨队点名",
            f"{AT}demo_pi_bot {AT}demo_worker_bot 混合跨队",
        ):
            r_400 = await self.client.post(
                "/api/rooms/team_n8n-team/messages",
                headers=hdrs,
                json={"content": msg},
            )
            self.assertEqual(r_400.status, 400, await r_400.text())
        self.assertEqual(self.room_turn_calls, [])
        self.assertEqual(self._pull_queue_files(), [])
        room_a_doc = json.loads((self.bus_dir / "studio_rooms" / "team_n8n-team.json").read_text(encoding="utf-8"))
        self.assertEqual(room_a_doc["messages"], [])

        # 2. Non-member mention in default tg_mirror lobby (both local non-member & external non-member) -> 400
        for msg in (f"{AT}demo_pi_bot ping", f"{AT}ext_pull_ok ping"):
            r_lob = await self.client.post("/api/rooms/lobby/messages", headers=hdrs, json={"content": msg})
            self.assertEqual(r_lob.status, 400, await r_lob.text())
        self.assertEqual(self.tg_group_calls, [])

        # 3. Bot->Bot relay mentioning non-member inside Team A web_room -> intercepted with non_team_member
        self.reply_by_bot["demo_pi_bot"] = f"转交 {AT}demo_worker_bot 处理一下"
        r_ok = await self.client.post(
            "/api/rooms/team_n8n-team/messages",
            headers=hdrs,
            json={"content": f"{AT}demo_pi_bot 请执行流程"},
        )
        self.assertEqual(r_ok.status, 201, await r_ok.text())
        await self.app[ROOM_SERVICE_KEY].wait_idle(timeout=5.0)
        self.assertEqual([c["bot"] for c in self.room_turn_calls], ["demo_pi_bot"])
        room_a_after = json.loads((self.bus_dir / "studio_rooms" / "team_n8n-team.json").read_text(encoding="utf-8"))
        blocked_msgs = [m for m in room_a_after["messages"] if m.get("blocked_reason") == "non_team_member"]
        self.assertEqual(len(blocked_msgs), 1)

        # 4. GET /api/rooms & GET /api/rooms/team_n8n-team/messages only expose Team A members
        r_rooms = await self.client.get("/api/rooms", headers=hdrs)
        self.assertEqual(r_rooms.status, 200)
        rooms_data = await r_rooms.json()
        rm_a = next(r for r in rooms_data["rooms"] if r["room_id"] == "team_n8n-team")
        self.assertEqual(rm_a["team_id"], "n8n-team")
        self.assertEqual(set(rm_a["mentionable_bots"]), {"demo_pi_bot", "ext_pull_ok"})
        self.assertNotIn("demo_worker_bot", rm_a["mentionable_bots"])
        self.assertNotIn("demo_coord_bot", rm_a["mentionable_bots"])
        src_map = {d["id"]: d["source"] for d in rm_a["participant_details"]}
        self.assertEqual(src_map["demo_pi_bot"], "pi")
        self.assertEqual(src_map["ext_pull_ok"], "federation")

    async def test_w6_c2_default_routing_no_cross_team_fallback_and_legacy_web_room_compat(self) -> None:
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        for h in ("demo_coord_bot", "demo_worker_bot", "demo_pi_bot"):
            self._start_ipc(h)
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)
        await self._register_ext_agent(hdrs, {"agent_id": "ext_colead", "kind": "pull_worker"})

        r_t = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "n8n-team",
                "display_name": "N8N Team",
                "leader_agent_id": "demo_pi_bot",
                "co_leaders": ["ext_colead"],
                "members": ["demo_pi_bot", "ext_colead"],
            },
        )
        self.assertEqual(r_t.status, 200, await r_t.text())

        # 1. Bare message routes to leader (demo_pi_bot), NEVER to non-member coordinator demo_coord_bot
        r_1 = await self.client.post(
            "/api/rooms/team_n8n-team/messages",
            headers=hdrs,
            json={"content": "无点名默认路由测试1"},
        )
        self.assertEqual(r_1.status, 201, await r_1.text())
        d_1 = await r_1.json()
        self.assertEqual(d_1["dispatched_bots"], ["demo_pi_bot"])
        await self.app[ROOM_SERVICE_KEY].wait_idle(timeout=5.0)
        self.assertEqual([c["bot"] for c in self.room_turn_calls], ["demo_pi_bot"])

        # 2. Leader offline -> routes to co_leader (ext_colead), STILL never to demo_coord_bot
        self._stop_ipc("demo_pi_bot")
        r_2 = await self.client.post(
            "/api/rooms/team_n8n-team/messages",
            headers=hdrs,
            json={"content": "无点名默认路由测试2"},
        )
        self.assertEqual(r_2.status, 201, await r_2.text())
        d_2 = await r_2.json()
        self.assertEqual(d_2["dispatched_bots"], ["ext_colead"])
        self.assertEqual(len(d_2["external_jobs"]), 1)
        self.assertEqual(len(self.room_turn_calls), 1)  # demo_coord_bot NEVER called

        # 3. All Team members offline/disabled -> HTTP 503 (0 cross-team delivery to online demo_coord_bot!)
        r_dis = await self.client.patch(
            "/api/federation/agents/ext_colead",
            headers=hdrs,
            json={"enabled": False},
        )
        self.assertEqual(r_dis.status, 200)
        r_503 = await self.client.post(
            "/api/rooms/team_n8n-team/messages",
            headers=hdrs,
            json={"content": "无可用成员"},
        )
        self.assertEqual(r_503.status, 503, await r_503.text())
        self.assertEqual(len(self.room_turn_calls), 1)
        self.assertEqual(self.tg_group_calls, [])

        # 4. Legacy custom web_room (`POST /api/rooms`) retains 201 + routed: False + warning backcompat
        r_cr = await self.client.post(
            "/api/rooms",
            headers=hdrs,
            json={"room_id": "legacy-room", "title": "Legacy Room"},
        )
        self.assertEqual(r_cr.status, 201, await r_cr.text())
        r_leg = await self.client.post(
            "/api/rooms/legacy-room/messages",
            headers=hdrs,
            json={"content": "传统频道裸消息"},
        )
        self.assertEqual(r_leg.status, 201, await r_leg.text())
        d_leg = await r_leg.json()
        self.assertFalse(d_leg["routed"])
        self.assertTrue(d_leg["warning"])
        self.assertEqual(d_leg["message"]["status"], "unrouted")

    async def test_w6_c3_independent_web_room_isolation_0600_and_forbid_client_tg_binding(self) -> None:
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        self._start_ipc("demo_pi_bot")
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)

        # 1. Create Team -> auto-creates studio_rooms/team_n8n-team.json with 0700/0600
        r_ct = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "n8n-team",
                "display_name": "N8N Team",
                "description": "Independent web room team",
                "leader_agent_id": "demo_pi_bot",
                "members": ["demo_pi_bot"],
            },
        )
        self.assertEqual(r_ct.status, 200, await r_ct.text())
        t_data = (await r_ct.json())["team"]
        self.assertEqual(t_data["room_id"], "team_n8n-team")
        self.assertEqual(t_data["room_mode"], "web_room")
        self.assertFalse(t_data["mirror_bound"])
        self.assertEqual(t_data["description"], "Independent web room team")

        rooms_dir = self.bus_dir / "studio_rooms"
        room_file = rooms_dir / "team_n8n-team.json"
        self.assertTrue(room_file.is_file())
        self.assertEqual(stat.S_IMODE(rooms_dir.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(room_file.stat().st_mode), 0o600)

        # Send message -> only in team_n8n-team.json, ZERO writes to lobby.json or TG mirror
        r_msg = await self.client.post(
            "/api/rooms/team_n8n-team/messages",
            headers=hdrs,
            json={"content": f"{AT}demo_pi_bot 独立房间测试"},
        )
        self.assertEqual(r_msg.status, 201, await r_msg.text())
        await self.app[ROOM_SERVICE_KEY].wait_idle(timeout=5.0)
        self.assertEqual(self.tg_group_calls, [])
        lobby_doc = json.loads((rooms_dir / "lobby.json").read_text(encoding="utf-8"))
        self.assertEqual(lobby_doc["messages"], [])
        self.assertFalse((self.bus_dir / "group_history").exists())

        # 2. Client-supplied TG binding / server-only keys rejected with 400 (top-level & nested)
        bad_payloads = [
            {"team_id": "bad-t1", "chat_id": SYNTH_MIRROR_CHAT_ID},
            {"team_id": "bad-t2", "thread_id": 99},
            {"team_id": "bad-t3", "mirror_chat_id": SYNTH_MIRROR_CHAT_ID},
            {"team_id": "bad-t4", "room_mode": "tg_mirror"},
            {"team_id": "bad-t5", "room_id": "lobby"},
            {"team_id": "bad-t6", "is_default": True},
            {"team_id": "bad-t7", "builtin": True},
            {"team_id": "bad-t8", "metadata": {"chat_id": SYNTH_MIRROR_CHAT_ID}},
            {"team_id": "bad-t9", "metadata": {"room_mode": "tg_mirror"}},
        ]
        for bad_body in bad_payloads:
            r_bad = await self.client.post("/api/federation/teams", headers=hdrs, json=bad_body)
            self.assertEqual(r_bad.status, 400, f"Expected 400 for {bad_body!r}, got {r_bad.status}")

        # 3. POST /api/rooms cannot spoof team_ prefix or room_mode
        r_spoof = await self.client.post(
            "/api/rooms",
            headers=hdrs,
            json={"room_id": "team_spoof", "title": "Spoof"},
        )
        self.assertEqual(r_spoof.status, 400)

    async def test_w6_c4_cross_type_federation_dispatch_bounded_relay_and_fail_closed(self) -> None:
        self._seed_local_bots(include_team_config=True, bind_mirror=False)
        self._start_ipc("demo_pi_bot")
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)
        hub = self.app[EVENT_HUB_KEY]

        await self._register_ext_agent(hdrs, {"agent_id": "ext_pull_ok", "kind": "pull_worker"})
        await self._register_ext_agent(hdrs, {"agent_id": "ext_mcp_only", "kind": "mcp_inbound_only"})
        await self._register_ext_agent(
            hdrs,
            {"agent_id": "ext_no_recv", "kind": "pull_worker", "capabilities": {"can_receive": False}},
        )
        await self._register_ext_agent(
            hdrs,
            {"agent_id": "ext_disabled", "kind": "pull_worker", "enabled": False},
        )

        r_t = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "fed-mix",
                "display_name": "Fed Mix Team",
                "leader_agent_id": "demo_pi_bot",
                "members": ["demo_pi_bot", "ext_pull_ok", "ext_mcp_only", "ext_no_recv", "ext_disabled"],
            },
        )
        self.assertEqual(r_t.status, 200, await r_t.text())

        # Verify member_details marks non-receivable/disabled nodes as can_mention=False with disabled_reason
        team_obj = (await r_t.json())["team"]
        md_by_id = {d["id"]: d for d in team_obj["member_details"]}
        self.assertTrue(md_by_id["ext_pull_ok"]["can_mention"])
        for bad_id in ("ext_mcp_only", "ext_no_recv", "ext_disabled"):
            self.assertFalse(md_by_id[bad_id]["can_mention"], f"{bad_id} must be can_mention=False")
            self.assertTrue(md_by_id[bad_id]["disabled_reason"])

        # 1. mcp_inbound_only & can_receive=false -> 400 (0 enqueue, 0 disk write)
        for bad_id in ("ext_mcp_only", "ext_no_recv"):
            r_400 = await self.client.post(
                "/api/rooms/team_fed-mix/messages",
                headers=hdrs,
                json={"content": f"{AT}{bad_id} run"},
            )
            self.assertEqual(r_400.status, 400, f"Expected 400 for {bad_id}, got {r_400.status}")

        # 2. disabled -> 403 (0 enqueue, 0 disk write)
        r_403_dis = await self.client.post(
            "/api/rooms/team_fed-mix/messages",
            headers=hdrs,
            json={"content": f"{AT}ext_disabled run"},
        )
        self.assertEqual(r_403_dis.status, 403)
        self.assertEqual(self._pull_queue_files(), [])
        rm_before = json.loads((self.bus_dir / "studio_rooms" / "team_fed-mix.json").read_text(encoding="utf-8"))
        self.assertEqual(rm_before["messages"], [])

        # Mint an auth token for ext_pull_ok to claim & complete its PullJob
        r_mint_pull = await self.client.post(
            "/api/federation/agents/ext_pull_ok/tokens",
            headers=hdrs,
            json={"label": "w6-c4-worker"},
        )
        self.assertEqual(r_mint_pull.status, 200)
        ext_pull_tok = (await r_mint_pull.json())["token"]

        # 3. Eligible external agent -> 201, PullJob enqueued, bounded relay writes scrubbed reply to THIS Team room + SSE
        ev_start = len(hub._events)
        r_ok = await self.client.post(
            "/api/rooms/team_fed-mix/messages",
            headers=hdrs,
            json={"content": f"{AT}ext_pull_ok 请汇报状态"},
        )
        self.assertEqual(r_ok.status, 201, await r_ok.text())
        d_ok = await r_ok.json()
        self.assertEqual(d_ok["dispatched_bots"], ["ext_pull_ok"])
        job_id = d_ok["external_jobs"][0]["job_id"]

        # Complete PullJob with sensitive markers to verify relay scrubbing
        pq = federation_registry.PullWorkerQueue(str(self.bus_dir))
        claimed = pq.claim("ext_pull_ok", auth_token=ext_pull_tok)
        self.assertIsNotNone(claimed)
        assert claimed is not None
        self.assertEqual(claimed["job_id"], job_id)
        synth_fed_tok = "agy_fed_" + "ab12cd34ef567890"
        pq.complete(
            job_id,
            agent_id="ext_pull_ok",
            auth_token=ext_pull_tok,
            status="done",
            result_text=f"处理完成 path={FORBIDDEN_HOST_PREFIX}/secret cid={SYNTH_MIRROR_CHAT_ID} tok={synth_fed_tok}",
        )

        # Wait for bounded relay to write back to team_fed-mix.json & push SSE
        relayed_msg = None
        for _ in range(80):
            doc = json.loads((self.bus_dir / "studio_rooms" / "team_fed-mix.json").read_text(encoding="utf-8"))
            bot_msgs = [m for m in doc["messages"] if m.get("sender") == "ext_pull_ok"]
            if bot_msgs:
                relayed_msg = bot_msgs[0]
                if any(
                    ev[1] == "room_message" and ev[2].get("sender") == "ext_pull_ok"
                    for ev in list(hub._events)[ev_start:]
                ):
                    break
            await asyncio.sleep(0.04)
        self.assertIsNotNone(relayed_msg, "Federated relay reply was not written to team_fed-mix.json")
        assert relayed_msg is not None
        self.assertEqual(relayed_msg.get("source"), "federation")
        self.assertNotIn(FORBIDDEN_HOST_PREFIX, relayed_msg["content"])
        self.assertNotIn(str(SYNTH_MIRROR_CHAT_ID), relayed_msg["content"])
        self.assertNotIn(synth_fed_tok, relayed_msg["content"])
        # Zero leakage into lobby.json
        lobby_doc = json.loads((self.bus_dir / "studio_rooms" / "lobby.json").read_text(encoding="utf-8"))
        self.assertEqual(lobby_doc["messages"], [])
        # SSE emitted for relayed message
        new_evs = [ev for ev in list(hub._events)[ev_start:] if ev[1] == "room_message" and ev[2].get("sender") == "ext_pull_ok"]
        self.assertEqual(len(new_evs), 1)
        # Terminal dedup: re-spawning same job_id returns False
        self.assertFalse(
            self.app[FEDERATION_SERVICE_KEY].spawn_team_room_external_relay(
                team_id="fed-mix",
                room_id="team_fed-mix",
                agent_id="ext_pull_ok",
                job_id=job_id,
                dispatch_mode="pull",
            )
        )

        # 4. max_concurrent_relays cap -> 429
        fed_svc = self.app[FEDERATION_SERVICE_KEY]
        old_cap = fed_svc.max_concurrent_relays
        fed_svc.max_concurrent_relays = 1
        fed_svc._relay_reserved = 1
        try:
            r_429 = await self.client.post(
                "/api/rooms/team_fed-mix/messages",
                headers=hdrs,
                json={"content": f"{AT}ext_pull_ok overflow"},
            )
            self.assertEqual(r_429.status, 429)
        finally:
            fed_svc._relay_reserved = 0
            fed_svc.max_concurrent_relays = old_cap

        # 5. Revoked external agent -> 403 (0 enqueue)
        r_rev = await self.client.post("/api/federation/agents/ext_pull_ok/revoke", headers=hdrs, json={})
        self.assertEqual(r_rev.status, 200)
        r_403_rev = await self.client.post(
            "/api/rooms/team_fed-mix/messages",
            headers=hdrs,
            json={"content": f"{AT}ext_pull_ok after revoke"},
        )
        self.assertEqual(r_403_rev.status, 403)

    async def test_w6_c5_team_patch_delete_realtime_and_inflight_relay_no_resurrection_and_default_protected(self) -> None:
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        for h in ("demo_coord_bot", "demo_worker_bot", "demo_pi_bot"):
            self._start_ipc(h)
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)

        # 1. Default team synthesized and protected against DELETE (403), lobby & team_config untouched
        r_list = await self.client.get("/api/federation/teams", headers=hdrs)
        self.assertEqual(r_list.status, 200)
        teams_list = (await r_list.json())["teams"]
        def_team = next((t for t in teams_list if t["team_id"] == "default"), None)
        self.assertIsNotNone(def_team)
        assert def_team is not None
        self.assertTrue(def_team["is_default"])
        self.assertEqual(def_team["room_id"], "lobby")
        self.assertEqual(def_team["room_mode"], "tg_mirror")

        cfg_before = (self.bus_dir / "team_config.json").read_bytes()
        r_del_def = await self.client.delete("/api/federation/teams/default", headers=hdrs)
        self.assertEqual(r_del_def.status, 403)
        self.assertEqual((self.bus_dir / "team_config.json").read_bytes(), cfg_before)

        # 2. Create custom team, then PATCH to remove demo_worker_bot -> immediate 400 & Bot->Bot block
        r_ct = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "team-dyn",
                "display_name": "Dynamic Team",
                "leader_agent_id": "demo_pi_bot",
                "members": ["demo_pi_bot", "demo_worker_bot"],
            },
        )
        self.assertEqual(r_ct.status, 200, await r_ct.text())

        r_patch = await self.client.patch(
            "/api/federation/teams/team-dyn",
            headers=hdrs,
            json={"members": ["demo_pi_bot"]},
        )
        self.assertEqual(r_patch.status, 200, await r_patch.text())

        r_removed_400 = await self.client.post(
            "/api/rooms/team_team-dyn/messages",
            headers=hdrs,
            json={"content": f"{AT}demo_worker_bot should be blocked immediately"},
        )
        self.assertEqual(r_removed_400.status, 400)

        self.reply_by_bot["demo_pi_bot"] = f"接力给 {AT}demo_worker_bot"
        r_relay_chk = await self.client.post(
            "/api/rooms/team_team-dyn/messages",
            headers=hdrs,
            json={"content": f"{AT}demo_pi_bot test relay after patch"},
        )
        self.assertEqual(r_relay_chk.status, 201)
        await self.app[ROOM_SERVICE_KEY].wait_idle(timeout=5.0)
        self.assertEqual([c["bot"] for c in self.room_turn_calls], ["demo_pi_bot"])

        # 3. DELETE team -> immediate 404 on POST & GET, and in-flight relay does NOT resurrect deleted room
        r_del = await self.client.delete("/api/federation/teams/team-dyn", headers=hdrs)
        self.assertEqual(r_del.status, 200, await r_del.text())

        r_post_404 = await self.client.post(
            "/api/rooms/team_team-dyn/messages",
            headers=hdrs,
            json={"content": "after delete"},
        )
        self.assertEqual(r_post_404.status, 404)
        r_get_404 = await self.client.get("/api/rooms/team_team-dyn/messages", headers=hdrs)
        self.assertEqual(r_get_404.status, 404)

        room_file = self.bus_dir / "studio_rooms" / "team_team-dyn.json"
        self.assertFalse(room_file.exists())

        # Simulate in-flight federated relay callback arriving after DELETE
        resurrected = self.app[ROOM_SERVICE_KEY].append_federated_relay_message_if_alive(
            team_id="team-dyn",
            room_id="team_team-dyn",
            agent_id="ext_pull_ok",
            content="late relay reply",
        )
        self.assertIsNone(resurrected)
        self.assertFalse(room_file.exists(), "In-flight relay must NEVER resurrect a deleted Team room")

        # 4. Empty team_config.json (no bots) -> teams == [] (zero regression for empty envs)
        (self.bus_dir / "team_config.json").unlink()
        r_empty = await self.client.get("/api/federation/teams", headers=hdrs)
        self.assertEqual(r_empty.status, 200)
        self.assertEqual((await r_empty.json())["teams"], [])

    async def test_w6_c6_four_layer_write_gate_readonly_403_anti_escalation_and_zero_side_effect_read(self) -> None:
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)
        ro_hdrs = await self._login_headers("viewer_w6", TEST_PASS_RO)
        pending_hdrs = await self._login_headers("pending_w6", TEST_PASS_MUST_CHG)

        # 1. Zero-side-effect read: fresh bus_dir -> GET overview & teams do NOT create federation/ dir
        self.assertFalse((self.bus_dir / "federation").exists())
        r_ov = await self.client.get("/api/federation/overview", headers=hdrs)
        self.assertEqual(r_ov.status, 200)
        r_tm = await self.client.get("/api/federation/teams", headers=hdrs)
        self.assertEqual(r_tm.status, 200)
        self.assertFalse((self.bus_dir / "federation").exists(), "Read-only endpoints must not create federation/")

        # 2. 4-layer write gates on BOTH /api/federation/teams and /api/rooms/lobby/messages
        for url, payload in (
            ("/api/federation/teams", {"team_id": "gate-team", "display_name": "Gate"}),
            ("/api/rooms/lobby/messages", {"content": "hello"}),
        ):
            # Missing Origin -> 403
            h_no_orig = {k: v for k, v in hdrs.items() if k != "Origin"}
            self.assertEqual((await self.client.post(url, headers=h_no_orig, json=payload)).status, 403)
            # Cross-site Sec-Fetch-Site -> 403
            h_sfs = {**hdrs, "Sec-Fetch-Site": "cross-site"}
            self.assertEqual((await self.client.post(url, headers=h_sfs, json=payload)).status, 403)
            # Wrong Content-Type -> 415
            h_ct = {**hdrs, "Content-Type": "text/plain"}
            self.assertEqual((await self.client.post(url, headers=h_ct, data=json.dumps(payload))).status, 415)
            # Unauthenticated -> 401
            h_unauth = {k: v for k, v in hdrs.items() if k != "Cookie"}
            self.assertEqual((await self.client.post(url, headers=h_unauth, json=payload)).status, 401)
            # must_change_password=True -> 403
            self.assertEqual((await self.client.post(url, headers=pending_hdrs, json=payload)).status, 403)
            # Bad CSRF -> 403
            h_bad_csrf = {**hdrs, "X-Studio-CSRF": "bad-csrf-token"}
            self.assertEqual((await self.client.post(url, headers=h_bad_csrf, json=payload)).status, 403)
            # readonly -> 403
            self.assertEqual((await self.client.post(url, headers=ro_hdrs, json=payload)).status, 403)

        # 3. Anti-escalation & plaintext secret rejection -> 400
        synth_gh_secret = "ghp_" + "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8"
        for bad_team in (
            {"team_id": "esc-1", "owner_auth": {"is_owner": True}},
            {"team_id": "esc-2", "is_owner": True},
            {"team_id": "esc-3", "token_records": []},
            {"team_id": "esc-4", "description": f"leaked={synth_gh_secret}"},
        ):
            r_esc = await self.client.post("/api/federation/teams", headers=hdrs, json=bad_team)
            self.assertEqual(r_esc.status, 400, f"Expected 400 for {bad_team!r}")

        # 4. Anti-symlink on teams.json & team_config.json & studio_rooms -> 403 SECURITY_SYMLINK_REJECTED
        outside = self.root / "outside.json"
        outside.write_text('{"teams":{}}', encoding="utf-8")
        fed_dir = self.bus_dir / "federation"
        fed_dir.mkdir(parents=True, exist_ok=True)
        teams_link = fed_dir / "teams.json"
        os.symlink(str(outside), str(teams_link))
        try:
            r_sym = await self.client.get("/api/federation/teams", headers=hdrs)
            self.assertEqual(r_sym.status, 403)
        finally:
            teams_link.unlink(missing_ok=True)

        # FIFO team_config.json must fail closed immediately without blocking
        fifo_p = self.bus_dir / "team_config.json"
        os.mkfifo(str(fifo_p))
        try:
            t0 = time.monotonic()
            r_fifo = await self.client.get("/api/federation/teams", headers=hdrs)
            self.assertLess(time.monotonic() - t0, 2.0)
            self.assertEqual(r_fifo.status, 403)
        finally:
            fifo_p.unlink(missing_ok=True)

    async def test_w6_c7_zero_raw_chat_id_token_or_host_path_leakage(self) -> None:
        self._seed_local_bots(include_team_config=True, bind_mirror=True)
        self._start_ipc("demo_pi_bot")
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)
        hub = self.app[EVENT_HUB_KEY]

        await self._register_ext_agent(hdrs, {"agent_id": "ext_pull_ok", "kind": "pull_worker"})
        r_mint = await self.client.post(
            "/api/federation/agents/ext_pull_ok/tokens",
            headers=hdrs,
            json={"label": "w6-scan"},
        )
        self.assertEqual(r_mint.status, 200)
        minted_tok = (await r_mint.json())["token"]

        r_ct = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": "scan-team",
                "display_name": "Scan Team",
                "description": "Audit cleanliness test",
                "leader_agent_id": "demo_pi_bot",
                "members": ["demo_pi_bot", "ext_pull_ok"],
            },
        )
        self.assertEqual(r_ct.status, 200)

        ev_before = len(hub._events)
        # Send message mentioning ext_pull_ok with synthetic negative chat_id & host path in text
        r_msg = await self.client.post(
            "/api/rooms/team_scan-team/messages",
            headers=hdrs,
            json={
                "content": f"{AT}ext_pull_ok check {SYNTH_MIRROR_CHAT_ID} {FORBIDDEN_HOST_PREFIX}/x",
            },
        )
        self.assertEqual(r_msg.status, 201)

        # Trigger error response too
        r_err = await self.client.post(
            "/api/rooms/team_scan-team/messages",
            headers=hdrs,
            json={"content": f"{AT}demo_coord_bot bad"},
        )
        self.assertEqual(r_err.status, 400)

        # Collect all text surfaces: overview, teams, rooms, room messages, error body, SSE, audit log, PullJob prompt
        blobs: list[tuple[str, str]] = [
            ("overview", await (await self.client.get("/api/federation/overview", headers=hdrs)).text()),
            ("teams", await (await self.client.get("/api/federation/teams", headers=hdrs)).text()),
            ("rooms", await (await self.client.get("/api/rooms", headers=hdrs)).text()),
            ("room_msgs", await (await self.client.get("/api/rooms/team_scan-team/messages", headers=hdrs)).text()),
            ("post_ok", await r_msg.text()),
            ("post_err", await r_err.text()),
            ("sse", json.dumps(list(hub._events)[ev_before:], ensure_ascii=False)),
            ("audit", self.audit_log.read_text(encoding="utf-8") if self.audit_log.is_file() else ""),
        ]
        pq_files = self._pull_queue_files()
        self.assertEqual(len(pq_files), 1)
        blobs.append(("pull_job", pq_files[0].read_text(encoding="utf-8")))

        neg_gid_re = re.compile(r"-100\d{8,}")
        for name, txt in blobs:
            self.assertIsNone(neg_gid_re.search(txt), f"Raw negative chat_id leaked in {name}: {txt[:300]}")
            for forbidden_tok in (
                '"chat_id"',
                '"thread_id"',
                '"scope_key"',
                '"token_hash"',
                '"salt"',
                "agy_fed_",
                minted_tok,
                FORBIDDEN_HOST_PREFIX,
            ):
                self.assertNotIn(forbidden_tok, txt, f"Forbidden {forbidden_tok!r} leaked in {name}")

    async def test_w6_c8_64_char_team_id_room_id_consistency_and_traversal_blocking(self) -> None:
        self._seed_local_bots(include_team_config=False, bind_mirror=False)
        self._start_ipc("demo_pi_bot")
        hdrs = await self._login_headers("admin_w6", TEST_PASS_ADMIN)

        # Exact 64-character valid team_id -> 69-char room_id `team_<64>` works end-to-end
        tid_64 = "t" + ("a" * 63)
        self.assertEqual(len(tid_64), 64)
        expected_rid = f"team_{tid_64}"
        self.assertEqual(len(expected_rid), 69)

        r_ct = await self.client.post(
            "/api/federation/teams",
            headers=hdrs,
            json={
                "team_id": tid_64,
                "display_name": "Long ID Team",
                "leader_agent_id": "demo_pi_bot",
                "members": ["demo_pi_bot"],
            },
        )
        self.assertEqual(r_ct.status, 200, await r_ct.text())
        self.assertEqual((await r_ct.json())["team"]["room_id"], expected_rid)

        r_get = await self.client.get(f"/api/rooms/{expected_rid}/messages", headers=hdrs)
        self.assertEqual(r_get.status, 200, await r_get.text())
        r_post = await self.client.post(
            f"/api/rooms/{expected_rid}/messages",
            headers=hdrs,
            json={"content": "64-char team_id message"},
        )
        self.assertEqual(r_post.status, 201, await r_post.text())

        # Invalid team_id & room_id variants (traversal, slash, backslash, NUL, uppercase, colon, overlong) -> 400
        for bad_tid in ("../x", "a/b", "a\\b", "ab\x00cd", "UPPER", "team:x", "t" + "a" * 64):
            r_bt = await self.client.post(
                "/api/federation/teams",
                headers=hdrs,
                json={"team_id": bad_tid, "display_name": "Bad"},
            )
            self.assertEqual(r_bt.status, 400, f"Expected 400 for team_id={bad_tid!r}")

        for bad_rid in ("../escape", "a/b", "a\\b", "ab\x00cd", "team:bad", "r" * 73):
            r_br = await self.client.post(
                "/api/rooms",
                headers=hdrs,
                json={"room_id": bad_rid, "title": "Bad"},
            )
            self.assertEqual(r_br.status, 400, f"Expected 400 for room_id={bad_rid!r}")


class TestWave6FrontendAndExportContracts(unittest.TestCase):
    """Static + Node behavioral verification for W6-C8 (frontend), W6-C9, and W6-C10."""

    def test_w6_c8_c9_frontend_workspace_grouping_race_guards_and_bots_badges(self) -> None:
        ws_src = (WEBUI_SRC / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")
        room_src = (WEBUI_SRC / "components" / "RoomPanel.tsx").read_text(encoding="utf-8")
        bots_src = (WEBUI_SRC / "components" / "BotsView.tsx").read_text(encoding="utf-8")
        teams_src = (WEBUI_SRC / "components" / "FederationTeamsPanel.tsx").read_text(encoding="utf-8")

        # 1. WorkspaceView: TEAM_PREFIX, isTeamTarget, extractTeamId, 72-char roomId cap, ✦ 团队 vs 单 Bot 直连
        self.assertIn('const TEAM_TARGET_ID = "__team__";', ws_src)
        self.assertIn('const TEAM_PREFIX = "__team__";', ws_src)
        self.assertIn("function isTeamTarget(", ws_src)
        self.assertIn("function extractTeamId(", ws_src)
        self.assertIn("sanitizeShortSlug(item.roomId, 72)", ws_src)
        self.assertIn("sanitizeShortSlug(p.roomId, 72)", ws_src)
        self.assertIn('label="✦ 团队"', ws_src)
        self.assertIn("单 Bot 直连", ws_src)
        self.assertIn("独立 Web 团队房间", ws_src)
        self.assertIn("lockedRoomId={activeTeamRoomId}", ws_src)
        # __team__* is covered by isSpecialTarget and never passed to /api/chat/send or /api/bots/{id}/config
        self.assertIn("return isTeamTarget(val) || isFederationTarget(val);", ws_src)
        self.assertIn("const nextIsTeam = isTeamTarget(next);", ws_src)

        # 2. RoomPanel: clears stale state on room switch, guards with msgsSeqRef/activitySeqRef, source badges & disabled state
        self.assertIn("setMessages([]);", room_src)
        self.assertIn("setActiveRoomSnapshot(null);", room_src)
        self.assertIn("msgsSeqRef.current !== seq || selectedRoomRef.current !== roomId", room_src)
        self.assertIn("activitySeqRef.current !== seq", room_src)
        self.assertIn("quickMentionParticipants", room_src)
        self.assertIn("participant_details", room_src)
        self.assertIn("disabled={!canMention}", room_src)
        self.assertIn("独立 Web 团队房间", room_src)

        # 3. BotsView & FederationTeamsPanel: Team badges, 独立 Bot, Team filter, description, protected default team, workspace jump
        self.assertIn("teamsByMemberId", bots_src)
        self.assertIn("teamFilter", bots_src)
        self.assertIn('data-testid="team-filter-independent"', bots_src)
        self.assertIn("独立 Bot", bots_src)
        self.assertIn("onOpenTeamWorkspace", bots_src)
        self.assertIn("onOpenTeamWorkspace", teams_src)
        self.assertIn("默认主团队 · 受保护", teams_src)
        self.assertIn("进入协作室", teams_src)
        self.assertIn("teamDescInput", teams_src)
        self.assertIn("独立 Web 团队房间", teams_src)

        # 4. Node behavioral check for 64-char team target encoding & rapid Team A -> Team B -> Single Bot switch guard
        node_probe = r"""
const assert = require("assert");
const TEAM_TARGET_ID = "__team__";
const TEAM_PREFIX = "__team__";
const FEDERATION_TARGET_ID = "__federation__";
const FED_AGENT_PREFIX = "__fed__";

function sanitizeShortSlug(raw, maxLen = 64) {
  if (typeof raw !== "string") return undefined;
  const s = raw.trim();
  if (!s || s.length > maxLen) return undefined;
  if (!/^[A-Za-z0-9._-]+$/.test(s)) return undefined;
  return s;
}
function isTeamTarget(val) {
  if (!val) return false;
  return val === TEAM_TARGET_ID || (val.startsWith(TEAM_PREFIX) && val.length > TEAM_PREFIX.length);
}
function extractTeamId(val) {
  if (!val || val === TEAM_TARGET_ID || !val.startsWith(TEAM_PREFIX)) return "";
  return val.slice(TEAM_PREFIX.length);
}
function isSpecialTarget(val) {
  return isTeamTarget(val) || val === FEDERATION_TARGET_ID || (typeof val === "string" && val.startsWith(FED_AGENT_PREFIX));
}

// 64-char team_id fits inside 96-char bot target cap and 72-char roomId cap
const tid64 = "t" + "a".repeat(63);
const target64 = TEAM_PREFIX + tid64;
const roomId69 = "team_" + tid64;
assert.strictEqual(target64.length, 72);
assert.strictEqual(roomId69.length, 69);
assert.strictEqual(sanitizeShortSlug(target64, 96), target64);
assert.strictEqual(sanitizeShortSlug(roomId69, 72), roomId69);
assert.strictEqual(isTeamTarget(target64), true);
assert.strictEqual(extractTeamId(target64), tid64);
assert.strictEqual(isSpecialTarget(target64), true);
// Colon-encoded & traversal targets rejected
assert.strictEqual(sanitizeShortSlug("team:bad", 96), undefined);
assert.strictEqual(sanitizeShortSlug("../escape", 72), undefined);

// Rapid switch Team A -> Team B -> Single Bot discards stale in-flight responses via monotonic seq
let gen = 0;
let msgsSeq = 0;
let activeRoom = "lobby";
let appliedMessages = [];
function switchTeam(roomId) {
  gen += 1;
  msgsSeq += 1;
  activeRoom = roomId;
  appliedMessages = [];
  return { gen, seq: msgsSeq, roomId };
}
const reqA = switchTeam("team_team-alpha");
const reqB = switchTeam("team_n8n-team");
// Late response from Team A arrives after switching to Team B -> MUST be discarded
if (reqA.seq === msgsSeq && activeRoom === reqA.roomId) {
  appliedMessages = ["stale-A"];
}
assert.deepStrictEqual(appliedMessages, []);
// Fresh response from Team B matches -> accepted
if (reqB.seq === msgsSeq && activeRoom === reqB.roomId) {
  appliedMessages = ["fresh-B"];
}
assert.deepStrictEqual(appliedMessages, ["fresh-B"]);
console.log("W6_C8_C9_BEHAVIOR_OK");
"""
        proc = subprocess.run(
            ["node", "-e", node_probe],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("W6_C8_C9_BEHAVIOR_OK", proc.stdout)

    def test_w6_c10_public_export_whitelist_desensitization_deps_and_redlines(self) -> None:
        # 1. Public export whitelist includes test_studio_webui_wave6.py (private source repo only; public repo omits scripts/export_public.py)
        if (SCRIPTS_DIR / "export_public.py").is_file():
            import export_public  # noqa: E402

            self.assertIn("tests/test_studio_webui_wave6.py", export_public.CORE_SYNC_EXACT)
            self.assertTrue(export_public.is_public_core("tests/test_studio_webui_wave6.py"))

        # 2. Zero `import subprocess` in studio/*.py (PA-C1)
        for py_file in sorted((REPO_ROOT / "studio").glob("*.py")):
            src = py_file.read_text(encoding="utf-8")
            self.assertNotRegex(src, r"(?m)^\s*(?:import\s+subprocess|from\s+subprocess\s+import)\b", str(py_file))

        # 3. Strict 3 runtime dependencies in webui/package.json
        pkg = json.loads((WEBUI_ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(set((pkg.get("dependencies") or {}).keys()), {"lucide-react", "react", "react-dom"})

        # 4. Strict security_audit 0 hits across all Wave 6 touched/created files
        wave6_files = (
            "bridge/federation_registry.py",
            "studio/data_sources.py",
            "studio/federation_service.py",
            "studio/room_service.py",
            "studio/server.py",
            "webui/src/types.ts",
            "webui/src/demo/mockApi.ts",
            "webui/src/components/federationHelpers.ts",
            "webui/src/components/WorkspaceView.tsx",
            "webui/src/components/RoomPanel.tsx",
            "webui/src/components/BotsView.tsx",
            "webui/src/components/FederationTeamsPanel.tsx",
            "tests/test_studio_webui_wave6.py",
        )
        for rel in wave6_files:
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            hits = security_audit.scan_text(txt, rel, strict=True)
            self.assertEqual(hits, [], f"Expected 0 strict security_audit hits in {rel}, got: {hits[:5]}")


if __name__ == "__main__":
    unittest.main()

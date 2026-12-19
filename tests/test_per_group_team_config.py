#!/usr/bin/env python3
"""Offline Prod-Release tests for per-group /team config isolation, scoping & fed TG bots (G1–G8).

Strictly uses synthetic IDs (`-1001`, `-1002`, `10001`), synthetic bot handles (`bot1`, `bot2`,
`bot3`, `fed_a`), temporary directories, and no network/live runtime state or real credentials.
"""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import MappingProxyType, SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import agent_driver  # noqa: E402
import team_panel  # noqa: E402

GROUP_A = -1001
GROUP_B = -1002
TOPIC_A = 42
TOPIC_B = 99
ADMIN_UID = 10001
READONLY_UID = 10002
OUTSIDER_UID = 10003
_AT = "@"
_AT_BOT3 = _AT + "bot3"
_AT_FED_A = _AT + "fed_a"
_AT_FED_OFF = _AT + "fed_off"
_AT_FED_DENY = _AT + "fed_deny"
_AT_FED_B = _AT + "fed_b"


def _load_isolated_bus(tmp_dir: str, mod_name: str):
    bus_dir = Path(tmp_dir) / "bus"
    bus_dir.mkdir(parents=True, exist_ok=True)
    with mock.patch.dict(os.environ, {"AGY_BOT_BUS_DIR": str(bus_dir)}):
        spec = importlib.util.spec_from_file_location(mod_name, BRIDGE_DIR / "bot_bus.py")
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = mod
        spec.loader.exec_module(mod)
    mod.BUS_DIR = str(bus_dir)
    mod.JOBS_DIR = str(bus_dir / "jobs")
    mod.INBOX_DIR = str(bus_dir / "inbox")
    mod.GROUP_HISTORY_DIR = str(bus_dir / "group_history")
    mod.LOCK_FILE = str(bus_dir / "bus.lock")
    mod.CONFIG_FILE = str(bus_dir / "team_config.json")
    mod.ROSTER_FILE = str(bus_dir / "roster.json")
    mod.THREADS_FILE = str(bus_dir / "threads.json")
    mod.LOOP_GUARD_FILE = str(bus_dir / "loop_guard.json")
    mod.MENTION_CHAINS_FILE = str(bus_dir / "mention_chains.json")
    mod.ORIGIN_CTX_FILE = str(bus_dir / "origin_context.json")
    mod.DISPATCH_WINDOW_FILE = str(bus_dir / "dispatch_window.json")
    mod.BROWSER_SLOT_FILE = str(bus_dir / "browser_slot.json")
    return mod, bus_dir


def _load_isolated_bridge(tmp_dir: str, mod_name: str, extra_env: dict | None = None):
    state_dir = Path(tmp_dir) / "state"
    bus_dir = Path(tmp_dir) / "bus"
    work_dir = Path(tmp_dir) / "work"
    state_dir.mkdir(parents=True, exist_ok=True)
    bus_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    env = {
        "HOME": tmp_dir,
        "AGY_TG_TOKEN": "123456:SYNTHETIC_TOKEN_PLACEHOLDER",
        "AGY_TG_ALLOWED": f"{ADMIN_UID},{GROUP_A},{GROUP_B}",
        "AGY_TG_ADMIN_USERS": str(ADMIN_UID),
        "AGY_TG_READONLY_USERS": str(READONLY_UID),
        "AGY_TG_WORKDIR": str(work_dir),
        "AGY_TG_STATE": str(state_dir / "state.json"),
        "AGY_TG_UPLOADS": str(state_dir / "uploads"),
        "AGY_TG_OUTBOX": str(state_dir / "outbox"),
        "AGY_TG_LOCK": str(state_dir / "bridge.lock"),
        "AGY_BOT_BUS_DIR": str(bus_dir),
        "AGY_TG_BOT_ROLE": "peer",
        "AGY_TG_BOT_MODEL": "env-default-model",
        "AGY_BOT_INSTANCE_ID": mod_name,
        "AGY_FED_TG_BOTS_CONFIG": str(Path(tmp_dir) / "missing_fed_bots.json"),
    }
    if extra_env:
        env.update(extra_env)
    with mock.patch.dict(os.environ, env, clear=False):
        spec = importlib.util.spec_from_file_location(mod_name, BRIDGE_DIR / "bridge.py")
        assert spec and spec.loader
        br = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = br
        spec.loader.exec_module(br)
    br.bot_bus.BUS_DIR = str(bus_dir)
    br.bot_bus.JOBS_DIR = str(bus_dir / "jobs")
    br.bot_bus.INBOX_DIR = str(bus_dir / "inbox")
    br.bot_bus.LOCK_FILE = str(bus_dir / "bus.lock")
    br.bot_bus.CONFIG_FILE = str(bus_dir / "team_config.json")
    br.bot_bus.ROSTER_FILE = str(bus_dir / "roster.json")
    br.ALLOWED = {ADMIN_UID, GROUP_A, GROUP_B}
    br.ADMIN_USERS = {ADMIN_UID}
    br.READONLY_USERS = {READONLY_UID}
    br.BOT_META.update({"bot_id": 111, "handle": "bot1", "first_name": "Bot1", "resolved": True})
    return br, bus_dir, work_dir


def _seed_roster(bus, work_dir: Path):
    bus.heartbeat_bot({
        "handle": "bot1",
        "display_name": "Bot1",
        "bot_id": 111,
        "pid": os.getpid(),
        "role": "coordinator",
        "allowed_chats": [GROUP_A, GROUP_B],
        "workdir": str(work_dir),
    })
    bus.heartbeat_bot({
        "handle": "bot2",
        "display_name": "Bot2",
        "bot_id": 222,
        "pid": os.getpid(),
        "role": "worker",
        "allowed_chats": [GROUP_A],
        "workdir": str(work_dir),
    })
    bus.heartbeat_bot({
        "handle": "bot3",
        "display_name": "Bot3",
        "bot_id": 333,
        "pid": os.getpid(),
        "role": "worker",
        "allowed_chats": [GROUP_B],
        "workdir": str(work_dir),
    })


def _write_secure_json(path: Path, payload: dict | str, mode: int = 0o600):
    text = payload if isinstance(payload, str) else json.dumps(payload, indent=2)
    path.write_text(text, encoding="utf-8")
    os.chmod(path, mode)


def _buttons(markup: dict) -> list[dict]:
    return [btn for row in (markup or {}).get("inline_keyboard", []) for btn in row]


class TestPerGroupTeamConfig(unittest.TestCase):
    def test_g1_per_group_config_isolation_and_strict_chat_id_types(self):
        """G1: Per-group writes live in groups.<chat_id>.bots; global/other groups stay intact; bool/str/0/pos rejected or global."""
        with tempfile.TemporaryDirectory() as tmp:
            bus, bus_dir = _load_isolated_bus(tmp, "_pg_bus_g1")
            work_dir = Path(tmp) / "work"
            work_dir.mkdir()
            _seed_roster(bus, work_dir)

            # Seed global baseline
            bus.update_bot_config(
                "bot1",
                role="coordinator",
                specialty="global-spec",
                default_workdir="/global/wd",
                default_project="global-proj",
                model_mode=bus.MODEL_MODE_CUSTOM,
                default_model="custom:global-m",
            )
            bus.update_bot_config("bot2", role="peer")
            global_before = bus.resolve_bot_config("bot1")

            # Group A mutations across role/model/workdir/project/specialty
            bus.update_bot_config(
                "bot1",
                chat_id=GROUP_A,
                role="worker",
                specialty="group-a-spec",
                default_workdir="/group-a/wd",
                default_project="group-a-proj",
            )
            rec_ma = bus.set_bot_model_and_notify(
                "bot1",
                bus.MODEL_MODE_CUSTOM,
                "custom:mA",
                chat_id=GROUP_A,
                thread_id=TOPIC_A,
                notify_target=True,
            )
            self.assertEqual(1, rec_ma["model_rev"])

            cfg_raw = json.loads((bus_dir / "team_config.json").read_text(encoding="utf-8"))
            self.assertIn(str(GROUP_A), cfg_raw.get("groups", {}))
            self.assertNotIn(str(GROUP_B), cfg_raw.get("groups", {}))
            self.assertEqual("coordinator", cfg_raw["bots"]["bot1"]["role"])
            self.assertEqual("worker", cfg_raw["groups"][str(GROUP_A)]["bots"]["bot1"]["role"])

            # Global and Group B views are strictly unchanged
            self.assertEqual(global_before, bus.resolve_bot_config("bot1"))
            self.assertEqual(global_before, bus.resolve_bot_config("bot1", chat_id=GROUP_B))

            # Group A view reflects overrides
            cfg_a = bus.resolve_bot_config("bot1", chat_id=GROUP_A)
            self.assertEqual("worker", cfg_a["role"])
            self.assertEqual("group-a-spec", cfg_a["specialty"])
            self.assertEqual("/group-a/wd", cfg_a["default_workdir"])
            self.assertEqual("group-a-proj", cfg_a["default_project"])
            self.assertEqual("custom:mA", cfg_a["configured_model"])
            self.assertEqual(1, cfg_a["model_rev"])

            # list_roster reflects per-group view cleanly
            roster_a = {r["handle"]: r for r in bus.list_roster(include_offline=True, chat_id=GROUP_A)}
            roster_b = {r["handle"]: r for r in bus.list_roster(include_offline=True, chat_id=GROUP_B)}
            self.assertEqual("worker", roster_a["bot1"]["role"])
            self.assertEqual("custom:mA", roster_a["bot1"]["configured_model"])
            self.assertEqual("coordinator", roster_b["bot1"]["role"])
            self.assertEqual("custom:global-m", roster_b["bot1"]["configured_model"])

            # promote_sole_coordinator & set_all_peers scoped to Group A only
            bus.promote_sole_coordinator("bot1", local_handles=["bot1", "bot2"], chat_id=GROUP_A)
            self.assertEqual("coordinator", bus.resolve_bot_config("bot1", chat_id=GROUP_A)["role"])
            self.assertEqual("worker", bus.resolve_bot_config("bot2", chat_id=GROUP_A)["role"])
            self.assertEqual("peer", bus.resolve_bot_config("bot2")["role"])
            self.assertEqual("peer", bus.resolve_bot_config("bot2", chat_id=GROUP_B)["role"])

            bus.set_all_peers(local_handles=["bot1", "bot2"], chat_id=GROUP_A)
            self.assertEqual("peer", bus.resolve_bot_config("bot1", chat_id=GROUP_A)["role"])
            self.assertEqual("peer", bus.resolve_bot_config("bot2", chat_id=GROUP_A)["role"])
            self.assertEqual("coordinator", bus.resolve_bot_config("bot1")["role"])

            # Invalid chat_id types (bool/str) strictly fail closed across all APIs
            for bad_cid in (True, False, str(GROUP_A)):
                with self.subTest(bad_cid=bad_cid):
                    with self.assertRaises(ValueError):
                        bus.update_bot_config("bot1", chat_id=bad_cid, role="worker")
                    with self.assertRaises(ValueError):
                        bus.resolve_bot_config("bot1", chat_id=bad_cid)
                    with self.assertRaises(ValueError):
                        bus.set_bot_model_and_notify("bot1", bus.MODEL_MODE_CUSTOM, "custom:bad", chat_id=bad_cid)
                    with self.assertRaises(ValueError):
                        bus.promote_sole_coordinator("bot1", local_handles=["bot1"], chat_id=bad_cid)
                    with self.assertRaises(ValueError):
                        bus.set_all_peers(local_handles=["bot1"], chat_id=bad_cid)

            # 0 and positive chat_id NEVER create groups["0"] or groups["12345"]
            for non_grp in (0, 12345):
                bus.update_bot_config("bot1", chat_id=non_grp, specialty=f"global-{non_grp}")
                bus.resolve_bot_config("bot1", chat_id=non_grp)
                bus.set_bot_model_and_notify("bot1", bus.MODEL_MODE_CUSTOM, "custom:global-x", chat_id=non_grp, notify_target=False)
                bus.promote_sole_coordinator("bot1", local_handles=["bot1", "bot2"], chat_id=non_grp)
                bus.set_all_peers(local_handles=["bot1", "bot2"], chat_id=non_grp)

            cfg_after = json.loads((bus_dir / "team_config.json").read_text(encoding="utf-8"))
            self.assertEqual([str(GROUP_A)], sorted((cfg_after.get("groups") or {}).keys()))

    def test_g2_group_model_sync_scoping_global_skip_and_per_group_rev(self):
        """G2: Scoped sync never hits other groups; global skips group overrides; model_rev validates per group."""
        with tempfile.TemporaryDirectory() as tmp:
            br, _bus_dir, work_dir = _load_isolated_bridge(tmp, "_pg_bridge_g2")
            _seed_roster(br.bot_bus, work_dir)
            br.update_scope_state(str(GROUP_A), model="init-a")
            br.update_scope_state(f"{GROUP_A}:{TOPIC_A}", model="init-a-topic")
            br.update_scope_state(str(GROUP_B), model="init-b")
            br.update_scope_state(f"{GROUP_B}:{TOPIC_B}", model="init-b-topic")

            warm_b = mock.MagicMock()
            warm_b.is_alive.return_value = True
            with br.session_lock:
                br._session_pool[str(GROUP_B)] = warm_b

            # Step 1: Bump Group A model to rev=3 (custom:mA)
            with mock.patch.object(br, "send", return_value=1):
                br._set_team_bot_model("bot1", br.bot_bus.MODEL_MODE_CUSTOM, "custom:m1", chat_id=GROUP_A, thread_id=TOPIC_A)
                br._set_team_bot_model("bot1", br.bot_bus.MODEL_MODE_CUSTOM, "custom:m2", chat_id=GROUP_A, thread_id=TOPIC_A)
                br._set_team_bot_model("bot1", br.bot_bus.MODEL_MODE_CUSTOM, "custom:mA", chat_id=GROUP_A, thread_id=TOPIC_A)

            self.assertEqual(3, br.bot_bus.resolve_bot_config("bot1", chat_id=GROUP_A)["model_rev"])
            self.assertEqual(
                [str(GROUP_A), f"{GROUP_A}:{TOPIC_A}"],
                br._group_sync_target_scopes(chat_id=GROUP_A),
            )
            self.assertEqual("custom:mA", br.get_scope_value(str(GROUP_A), "model"))
            self.assertEqual("custom:mA", br.get_scope_value(f"{GROUP_A}:{TOPIC_A}", "model"))
            self.assertEqual("init-b", br.get_scope_value(str(GROUP_B), "model"))
            self.assertIs(warm_b, br._session_pool.get(str(GROUP_B)))

            # Step 2: Global/DM model change skips Group A (has explicit override), updates ONLY Group B
            self.assertTrue(br.bot_bus.has_group_model_override("bot1", GROUP_A))
            self.assertFalse(br.bot_bus.has_group_model_override("bot1", GROUP_B))
            with mock.patch.object(br, "send", return_value=1):
                br._set_team_bot_model("bot1", br.bot_bus.MODEL_MODE_CUSTOM, "custom:mG", chat_id=0, thread_id=None)

            self.assertEqual("custom:mA", br.get_scope_value(str(GROUP_A), "model"))
            self.assertEqual("custom:mA", br.get_scope_value(f"{GROUP_A}:{TOPIC_A}", "model"))
            self.assertEqual("custom:mG", br.get_scope_value(str(GROUP_B), "model"))
            # Explicit Topic override on Group B is preserved when global sync has thread_id=None
            self.assertEqual("init-b-topic", br.get_scope_value(f"{GROUP_B}:{TOPIC_B}", "model"))

            # Step 3a: Stale packet for Group A (pkt_rev=1 < auth_rev_A=3) rejected, Group B unaffected
            br._handle_bot_bus_packet({
                "type": "sync_group_model",
                "from_bot": "bot2",
                "target_bot": "bot1",
                "model_mode": br.bot_bus.MODEL_MODE_CUSTOM,
                "model": "custom:stale-a",
                "model_rev": 1,
                "chat_id": GROUP_A,
                "thread_id": TOPIC_A,
            })
            self.assertEqual("custom:mA", br.get_scope_value(str(GROUP_A), "model"))
            self.assertEqual("custom:mG", br.get_scope_value(str(GROUP_B), "model"))

            # Step 3b: Valid packet for Group B (pkt_rev=1 == auth_rev_B=1) accepted despite Group A rev=3
            rec_b = br.bot_bus.set_bot_model_and_notify(
                "bot1",
                br.bot_bus.MODEL_MODE_CUSTOM,
                "custom:mB",
                from_bot="bot3",
                chat_id=GROUP_B,
                notify_target=True,
            )
            self.assertEqual(1, rec_b["model_rev"])
            pkts_b = br.bot_bus.pop_inbox_packets("bot1")
            self.assertEqual(1, len(pkts_b))
            br._handle_bot_bus_packet(pkts_b[0])
            self.assertEqual("custom:mB", br.get_scope_value(str(GROUP_B), "model"))
            self.assertEqual("custom:mA", br.get_scope_value(str(GROUP_A), "model"))

    def test_g3_runtime_routing_and_env_isolation_per_group(self):
        """G3: Coordinator in Group A, worker in Group B — routing, bus_enable, isolation env & prefix follow chat_id."""
        with tempfile.TemporaryDirectory() as tmp:
            br, _bus_dir, work_dir = _load_isolated_bridge(tmp, "_pg_bridge_g3")
            _seed_roster(br.bot_bus, work_dir)
            br.bot_bus.update_bot_config("bot1", chat_id=GROUP_A, role="coordinator", specialty="coord-a")
            br.bot_bus.update_bot_config("bot1", chat_id=GROUP_B, role="worker", specialty="worker-b")
            br.bot_bus.update_bot_config("bot2", chat_id=GROUP_B, role="coordinator")
            br.bot_bus.heartbeat_bot({
                "handle": "bot2",
                "display_name": "Bot2",
                "bot_id": 222,
                "pid": os.getpid(),
                "role": "coordinator",
                "allowed_chats": [GROUP_A, GROUP_B],
                "workdir": str(work_dir),
            })

            bare_msg_a = {"chat": {"id": GROUP_A}, "text": "status update", "from": {"id": ADMIN_UID}}
            bare_msg_b = {"chat": {"id": GROUP_B}, "text": "status update", "from": {"id": ADMIN_UID}}
            self.assertFalse(br._should_ignore_group_message(bare_msg_a))
            self.assertTrue(br._should_ignore_group_message(bare_msg_b))

            self.assertEqual("coordinator", br._current_bot_role(chat_id=GROUP_A))
            self.assertEqual("worker", br._current_bot_role(chat_id=GROUP_B))
            self.assertEqual("coord-a", br._current_bot_cfg(chat_id=GROUP_A)["specialty"])
            self.assertEqual("worker-b", br._current_bot_cfg(chat_id=GROUP_B)["specialty"])
            self.assertTrue(br._desired_bus_enable(str(GROUP_A)))
            self.assertTrue(br._desired_bus_enable(str(GROUP_B)))

            sec_a = agent_driver.build_session_security_context(
                mode="auto", scope_key=str(GROUP_A), host=br._BRIDGE_HOST
            )
            sec_b = agent_driver.build_session_security_context(
                mode="auto", scope_key=str(GROUP_B), host=br._BRIDGE_HOST
            )
            self.assertEqual("coordinator", sec_a.bus_role)
            self.assertEqual("worker", sec_b.bus_role)

            env_a = agent_driver.build_base_session_env(sec_a, scope_key=str(GROUP_A), base_env={}, host=br._BRIDGE_HOST)
            env_b = agent_driver.build_base_session_env(sec_b, scope_key=str(GROUP_B), base_env={}, host=br._BRIDGE_HOST)
            self.assertEqual("coordinator", env_a["AGY_BOT_BUS_ROLE"])
            self.assertEqual("coordinator_all", env_a["AGY_BOT_MEMORY_SCOPE"])
            self.assertEqual("worker", env_b["AGY_BOT_BUS_ROLE"])
            self.assertEqual("isolated", env_b["AGY_BOT_MEMORY_SCOPE"])

            # Coordinator first-turn prefix follows Group A specialty, not Group B
            pref_a = br._build_coordinator_first_turn_prefix(chat_id=GROUP_A)
            self.assertIn("coord-a", pref_a)
            self.assertNotIn("worker-b", pref_a)

            # Round 2 regression: global coordinator downgraded to worker in GROUP_A
            br.bot_bus.update_bot_config("bot1", role="coordinator", specialty="global-coord")
            br.bot_bus.update_bot_config(
                "bot1",
                chat_id=GROUP_A,
                role="worker",
                specialty="worker-a",
                default_workdir=str(work_dir),
                default_project="proj-a",
            )
            br.bot_bus.update_bot_config("bot1", chat_id=GROUP_A, max_hops=2)
            # 1) _run_fast_group_reply injects worker + isolated (never coordinator_all)
            captured_fast_envs = []

            def _fake_fast_subproc(cmd, **kw):
                captured_fast_envs.append(dict(kw.get("env") or {}))
                return 0, json.dumps({"response": "ok"}), ""

            with (
                mock.patch.object(br, "_run_subprocess_group", side_effect=_fake_fast_subproc),
                mock.patch.object(br, "send_rich", return_value=(1, None)),
                mock.patch.object(br, "_record_and_relay_bot_group_msg"),
                mock.patch.object(br, "_resolve_exec_target", return_value={"cli_model": "m", "cli_effort": None}),
            ):
                br._run_fast_group_reply(
                    GROUP_A,
                    "ping",
                    scope_key=str(GROUP_A),
                    user_role="admin",
                    user_id=ADMIN_UID,
                )
            self.assertEqual(1, len(captured_fast_envs))
            self.assertEqual("worker", captured_fast_envs[0]["AGY_BOT_BUS_ROLE"])
            self.assertEqual("isolated", captured_fast_envs[0]["AGY_BOT_MEMORY_SCOPE"])

            # 2) _execute_bus_job reads per-group cfg, renders worker role profile & records worker ledger role
            grp_wd = Path(tmp) / "grp_a_wd"
            grp_wd.mkdir()
            br.bot_bus.update_bot_config(
                "bot1",
                chat_id=GROUP_A,
                role="worker",
                default_workdir=str(grp_wd),
                default_project="proj-a",
            )
            br.bot_bus.update_bot_config("bot1", role="coordinator", default_workdir=str(work_dir), default_project="proj-global")
            bus_job_id = "job-g3-reg"
            fake_job = {
                "id": bus_job_id,
                "from_bot": "bot2",
                "to_bot": "bot1",
                "label": "reg-test",
                "prompt": "run check",
                "origin_chat_id": GROUP_A,
                "origin_thread_id": None,
                "origin_msg_id": 0,
                "origin_scope_key": str(GROUP_A),
                "notify_group": True,
                "trust_level": "local_worker",
                "agent_origin": "local_bus",
            }
            captured_profile_roles = []
            captured_ledger_roles = []
            captured_bus_proj = []

            def _fake_render_profile(handle, *, role=None, catalog_dirs=None):
                captured_profile_roles.append(role)
                return 1, f"[ACB_BOT_PROFILE role={role}]"

            def _fake_record_group_msg(cid, **kw):
                captured_ledger_roles.append((cid, kw.get("sender_role")))

            captured_one_shot_roles = []

            def _fake_one_shot(*a, **kw):
                captured_one_shot_roles.append(kw.get("bus_role"))
                return {
                    "proc": SimpleNamespace(returncode=0),
                    "result_ev": {"response": "done", "status": "SUCCESS"},
                    "step_buffers": [],
                    "stderr_tail": "",
                    "aborted_reason": None,
                    "timed_out": False,
                    "new_cid": "cid-g3",
                }

            fake_ok_resp = SimpleNamespace(
                status_code=200,
                ok=True,
                text='{"ok":true,"result":{"message_id":777}}',
                json=lambda: {"ok": True, "result": {"message_id": 777}},
            )

            with (
                mock.patch.object(br, "BUS_CHAT_MODE", "card"),
                mock.patch.object(br.bot_bus, "claim_job", return_value=fake_job),
                mock.patch.object(br.bot_bus, "finish_job"),
                mock.patch.object(br.bot_bus, "record_group_message", side_effect=_fake_record_group_msg),
                mock.patch.object(br.bot_profiles, "render_bot_profile_prompt", side_effect=_fake_render_profile),
                mock.patch.object(br, "_publish_bot_heartbeat"),
                mock.patch.object(br, "_resolve_project_id_by_name_or_id", side_effect=lambda p: (captured_bus_proj.append(p), p)[1]),
                mock.patch.object(br, "_resolve_exec_target", return_value={"cli_model": "m", "cli_effort": None}),
                mock.patch.object(br, "tg_send_in_route", return_value=fake_ok_resp),
                mock.patch.object(br, "tg", return_value=fake_ok_resp),
                mock.patch.object(br.agent_driver, "run_one_shot_session", side_effect=_fake_one_shot),
                mock.patch.object(br, "get_transcript_line_count", return_value=0),
                mock.patch.object(br, "snapshot_workspace_files", return_value={}),
                mock.patch.object(br, "push_step_images"),
                mock.patch.object(br, "log"),
            ):
                br._execute_bus_job(bus_job_id)

            self.assertIn("proj-a", captured_bus_proj)
            self.assertEqual(["worker"], captured_profile_roles)
            self.assertEqual(["worker"], captured_one_shot_roles)
            self.assertIn((GROUP_A, "worker"), captured_ledger_roles)

            # 3) execute_scheduled_task env isolation + _deliver_scheduled_group_handoff + _record_and_relay_bot_group_msg
            captured_sched_envs = []

            def _fake_sched_subproc(cmd, **kw):
                captured_sched_envs.append(dict(kw.get("env") or {}))
                return 0, json.dumps({"response": "sched ok"}), ""

            with (
                mock.patch.object(br, "_run_subprocess_group", side_effect=_fake_sched_subproc),
                mock.patch.object(br, "send_rich", return_value=(888, None)),
                mock.patch.object(br, "push_step_images"),
                mock.patch.object(br.scheduler.task_mgr, "record_completion"),
                mock.patch.object(br.bot_bus, "record_group_message", side_effect=_fake_record_group_msg),
                mock.patch.object(br, "_resolve_exec_target", return_value={"cli_model": "m", "cli_effort": None}),
            ):
                br.execute_scheduled_task({
                    "id": "sched-g3",
                    "name": "Sched G3",
                    "task_type": "prompt",
                    "payload": {"prompt": "check status"},
                    "execution": {"workdir": str(work_dir), "model": "m"},
                    "delivery": {"target_chat_id": GROUP_A, "silent_if_empty": False},
                })
            self.assertEqual(1, len(captured_sched_envs))
            self.assertEqual("worker", captured_sched_envs[0]["AGY_BOT_BUS_ROLE"])
            self.assertEqual("isolated", captured_sched_envs[0]["AGY_BOT_MEMORY_SCOPE"])
            self.assertIn((GROUP_A, "worker"), captured_ledger_roles)

            relay_hops = []
            captured_ledger_roles.clear()
            with (
                mock.patch.object(br.bot_bus, "record_group_message", side_effect=_fake_record_group_msg),
                mock.patch.object(br.bot_bus, "relay_group_mentions", side_effect=lambda *a, **kw: (relay_hops.append(kw.get("max_hops")), {})[1]),
            ):
                br._record_and_relay_bot_group_msg(GROUP_A, 901, None, "hi @bot2", relay_mentions=True)
            self.assertEqual([(GROUP_A, "worker")], captured_ledger_roles)
            self.assertEqual([2], relay_hops)

    def test_g4_group_member_boundary_panel_callback_and_cmd_team_fail_closed(self):
        """G4: Out-of-group bot3 hidden & rejected across panel/callback/text cmd_team; readonly/is_bot denied."""
        with tempfile.TemporaryDirectory() as tmp:
            br, bus_dir, work_dir = _load_isolated_bridge(tmp, "_pg_bridge_g4")
            _seed_roster(br.bot_bus, work_dir)
            cfg_path = bus_dir / "team_config.json"
            br.bot_bus.update_bot_config("bot1", role="coordinator")
            before_bytes = cfg_path.read_bytes()

            sent = []
            tg_calls = []

            def _fake_send(cid, text, **kw):
                sent.append((cid, text, kw))
                return 500 + len(sent)

            def _fake_tg(method, **kw):
                tg_calls.append((method, kw))
                return {"ok": True, "result": {"message_id": kw.get("message_id", 901)}}

            admin_user = {"id": ADMIN_UID, "is_bot": False}
            ro_user = {"id": READONLY_UID, "is_bot": False}
            bot_user = {"id": ADMIN_UID, "is_bot": True}

            with mock.patch.object(br, "send", side_effect=_fake_send), mock.patch.object(br, "tg", side_effect=_fake_tg):
                # 1. Group A panel hides bot3
                br.cmd_team(GROUP_A, "", from_user=admin_user)
                self.assertIn("@bot1", sent[-1][1])
                self.assertIn("@bot2", sent[-1][1])
                self.assertNotIn(_AT_BOT3, sent[-1][1])

                # 2. All text subcommands targeting bot3 (incl. 2-arg model) fail closed with zero writes
                for subcmd in (
                    f"role {_AT_BOT3} worker",
                    f"model {_AT_BOT3}",
                    f"model {_AT_BOT3} custom:hack",
                    f"workdir {_AT_BOT3} {work_dir}",
                    f"project {_AT_BOT3} hackproj",
                    f"specialty {_AT_BOT3} hacked",
                ):
                    with self.subTest(subcmd=subcmd):
                        br.cmd_team(GROUP_A, subcmd, from_user=admin_user)
                        self.assertEqual(before_bytes, cfg_path.read_bytes())

                # 2-arg /team model @bot1 emits opaque ~tp buttons via PanelRegistry
                sent.clear()
                br.cmd_team(GROUP_A, "model @bot1", from_user=admin_user)
                model_btns = [b for b in _buttons(sent[-1][2].get("reply_markup")) if "callback_data" in b]
                self.assertTrue(model_btns)
                self.assertTrue(all(b["callback_data"].startswith("~tp") for b in model_btns))

                # 3. Replay Group B token & raw callbacks targeting bot3 in Group A -> rejected, zero writes
                sel_b = br._team_panel_selection(GROUP_B, None, admin_user, "default")
                br._emit_team_panel(GROUP_B, None, admin_user, sel_b)
                b_btns = [b for b in _buttons(sent[-1][2].get("reply_markup")) if "callback_data" in b]
                b_tok = b_btns[0]["callback_data"]
                b_msg_id = 500 + len(sent)
                br._handle_team_callback("cb-replay", GROUP_A, None, str(GROUP_A), b_msg_id, b_tok, from_user=admin_user)
                self.assertEqual(before_bytes, cfg_path.read_bytes())

                bot3_tok = br._team_bot_token("bot3")
                for raw_cb in (f"team:cycle:{bot3_tok}", f"team:model:{bot3_tok}", f"team:tms:{bot3_tok}:deadbeef"):
                    br._handle_team_callback("cb-raw", GROUP_A, None, str(GROUP_A), b_msg_id, raw_cb, from_user=admin_user)
                    self.assertEqual(before_bytes, cfg_path.read_bytes())

                # 4. readonly / is_bot / None callers rejected across all mutations
                for caller in (ro_user, bot_user, None):
                    for subcmd in ("sole", "peer", "role @bot1 worker", "model @bot1", "model @bot1 custom:x"):
                        br.cmd_team(GROUP_A, subcmd, from_user=caller)
                        self.assertEqual(before_bytes, cfg_path.read_bytes())
                    for raw_cb in ("team:sole_coord", "team:all_peer", f"team:cycle:{br._team_bot_token('bot1')}"):
                        br._handle_team_callback("cb-deny", GROUP_A, None, str(GROUP_A), b_msg_id, raw_cb, from_user=caller)
                        self.assertEqual(before_bytes, cfg_path.read_bytes())

                # 5. Round 2 regression: frozen MappingProxyType roster rows retain per-group driver/model_mode
                sel_a = br._team_panel_selection(GROUP_A, None, admin_user, "default")
                frozen_roster = tuple(
                    MappingProxyType({**dict(r), "driver": "pi", "model_mode": "custom"})
                    if r.get("handle") == "bot1"
                    else r
                    for r in sel_a.roster
                )
                sel_frozen = SimpleNamespace(**{**sel_a.__dict__, "roster": frozen_roster})
                seen_bviews = []
                with (
                    mock.patch.object(br, "_team_panel_selection", return_value=sel_frozen),
                    mock.patch.object(
                        br,
                        "_resolve_target_bot_driver",
                        side_effect=lambda h, bview=None: (seen_bviews.append((h, dict(bview or {}))), "agy")[1],
                    ),
                ):
                    br.cmd_team(GROUP_A, "model @bot1 custom:pi-m1", from_user=admin_user)
                self.assertEqual(1, len(seen_bviews))
                self.assertEqual("bot1", seen_bviews[0][0])
                self.assertEqual("pi", seen_bviews[0][1].get("driver"))
                self.assertEqual("custom", seen_bviews[0][1].get("model_mode"))

    def test_g5_group_sole_and_peer_local_only_with_fed_coexistence(self):
        """G5: Group A sole_coord / all_peer mutate ONLY local Group A members and coexist cleanly with fed_a."""
        with tempfile.TemporaryDirectory() as tmp:
            fed_path = Path(tmp) / "fed_bots.json"
            _write_secure_json(fed_path, {
                "bots": [
                    {"name": "fed_a", "agent_id": "fed_a", "enabled": True, "allowed_chats": [GROUP_A]},
                ],
            })
            br, bus_dir, work_dir = _load_isolated_bridge(tmp, "_pg_bridge_g5", {"AGY_FED_TG_BOTS_CONFIG": str(fed_path)})
            _seed_roster(br.bot_bus, work_dir)
            br.bot_bus.update_bot_config("bot1", role="peer")
            br.bot_bus.update_bot_config("bot2", role="peer")
            br.bot_bus.update_bot_config("bot3", role="coordinator")

            sent = []
            tg_calls = []
            admin_user = {"id": ADMIN_UID, "is_bot": False}
            with (
                mock.patch.dict(os.environ, {"AGY_FED_TG_BOTS_CONFIG": str(fed_path)}),
                mock.patch.object(br, "send", side_effect=lambda cid, txt, **kw: (sent.append((txt, kw)), 701)[1]),
                mock.patch.object(br, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True, "result": {"message_id": 701}})[1]),
            ):
                br.cmd_team(GROUP_A, "", from_user=admin_user)
                panel_text, panel_kw = sent[-1]
                self.assertIn("远端只读", panel_text)
                self.assertIn(_AT_FED_A, panel_text)
                btn_labels = [b["text"] for b in _buttons(panel_kw["reply_markup"])]
                self.assertIn("👑 唯一主控", btn_labels)
                self.assertIn("🤝 全员 Peer", btn_labels)

                sole_cb = next(b["callback_data"] for b in _buttons(panel_kw["reply_markup"]) if b["text"] == "👑 唯一主控")
                br._handle_team_callback("cb-sole", GROUP_A, None, str(GROUP_A), 701, sole_cb, from_user=admin_user)

                self.assertEqual("coordinator", br.bot_bus.resolve_bot_config("bot1", chat_id=GROUP_A)["role"])
                self.assertEqual("worker", br.bot_bus.resolve_bot_config("bot2", chat_id=GROUP_A)["role"])
                # Global, Group B & bot3 untouched
                self.assertEqual("peer", br.bot_bus.resolve_bot_config("bot1")["role"])
                self.assertEqual("peer", br.bot_bus.resolve_bot_config("bot2")["role"])
                self.assertEqual("coordinator", br.bot_bus.resolve_bot_config("bot3")["role"])
                self.assertEqual("coordinator", br.bot_bus.resolve_bot_config("bot3", chat_id=GROUP_B)["role"])

                # Text /team peer with fed_a present in selection (even if synthetically inside members)
                br.cmd_team(GROUP_A, "peer", from_user=admin_user)
                self.assertEqual("peer", br.bot_bus.resolve_bot_config("bot1", chat_id=GROUP_A)["role"])
                self.assertEqual("peer", br.bot_bus.resolve_bot_config("bot2", chat_id=GROUP_A)["role"])

                # Synthetic member injection of fed_a into PanelSelection still filtered before bot_bus call
                sel = br._team_panel_selection(GROUP_A, None, admin_user, "default")
                sel_with_fed = SimpleNamespace(**{**sel.__dict__, "members": tuple(sorted(set(sel.members) | {"fed_a"}))})
                br._execute_team_callback("cb-syn-sole", GROUP_A, None, str(GROUP_A), 701, "team:sole_coord", selection=sel_with_fed, from_user=admin_user)
                raw_cfg = json.loads((bus_dir / "team_config.json").read_text(encoding="utf-8"))
                self.assertNotIn("fed_a", raw_cfg.get("bots", {}))
                self.assertNotIn("fed_a", raw_cfg["groups"][str(GROUP_A)]["bots"])

    def test_g6_fed_tg_bots_secure_readonly_display_and_write_denial(self):
        """G6: fed_bots.json fail-closed security checks, secret stripping, readonly badge & write denial."""
        with tempfile.TemporaryDirectory() as tmp:
            fed_path = Path(tmp) / "fed_bots.json"
            secret_ref_sentinel = "fake-vault/" + "services/sentinel-never-leak"
            _write_secure_json(fed_path, {
                "defaults": {"denied_chats": []},
                "bots": [
                    {
                        "name": "fed_a",
                        "agent_id": "fed_a",
                        "enabled": True,
                        "token_secret_ref": secret_ref_sentinel,
                        "allowed_chats": [GROUP_A],
                    },
                    {
                        "name": "fed_off",
                        "agent_id": "fed_off",
                        "enabled": False,
                        "allowed_chats": [GROUP_A],
                    },
                    {
                        "name": "fed_deny",
                        "agent_id": "fed_deny",
                        "enabled": True,
                        "allowed_chats": [GROUP_A],
                        "denied_chats": [GROUP_A],
                    },
                    {
                        "name": "fed_b",
                        "agent_id": "fed_b",
                        "enabled": True,
                        "allowed_chats": [GROUP_B],
                    },
                ],
            })
            br, bus_dir, work_dir = _load_isolated_bridge(tmp, "_pg_bridge_g6", {"AGY_FED_TG_BOTS_CONFIG": str(fed_path)})
            _seed_roster(br.bot_bus, work_dir)
            br.bot_bus.update_bot_config("bot1", role="coordinator")
            before_bytes = (bus_dir / "team_config.json").read_bytes()
            admin_user = {"id": ADMIN_UID, "is_bot": False}
            sent = []
            with mock.patch.object(br, "send", side_effect=lambda cid, txt, **kw: (sent.append((txt, kw)), 801)[1]):
                with mock.patch.dict(os.environ, {"AGY_FED_TG_BOTS_CONFIG": str(fed_path)}):
                    sel = br._team_panel_selection(GROUP_A, None, admin_user, "default")
                    panel_txt, panel_kb = br.build_team_panel(selection=sel)
                    self.assertIn(_AT_FED_A, panel_txt)
                    self.assertIn("远端只读", panel_txt)
                    self.assertNotIn(_AT_FED_OFF, panel_txt)
                    self.assertNotIn(_AT_FED_DENY, panel_txt)
                    self.assertNotIn(_AT_FED_B, panel_txt)
                    self.assertNotIn(secret_ref_sentinel, panel_txt)
                    self.assertNotIn(secret_ref_sentinel, repr(sel.roster))
                    self.assertNotIn("token_secret_ref", repr(sel.roster))
                    self.assertNotIn("fed_a", sel.members)
                    # Zero write buttons for fed_a
                    self.assertFalse(any(b.get("_panel_target") == "fed_a" for b in _buttons(panel_kb)))

                    # Text & callback writes targeting fed_a fail closed with zero disk writes
                    for subcmd in (
                        f"role {_AT_FED_A} worker",
                        f"model {_AT_FED_A}",
                        f"model {_AT_FED_A} custom:x",
                        f"workdir {_AT_FED_A} {work_dir}",
                        f"project {_AT_FED_A} p",
                        f"specialty {_AT_FED_A} s",
                    ):
                        br.cmd_team(GROUP_A, subcmd, from_user=admin_user)
                        self.assertEqual(before_bytes, (bus_dir / "team_config.json").read_bytes())

            # Fail-closed loader checks: symlink, 0644, corrupt JSON, duplicate key, forbidden plaintext bot_token, missing
            link_path = Path(tmp) / "fed_link.json"
            link_path.symlink_to(fed_path)
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(link_path)))

            os.chmod(fed_path, 0o644)
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

            _write_secure_json(fed_path, "{broken json")
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

            _write_secure_json(fed_path, '{"bots": [], "bots": []}')
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

            _write_secure_json(fed_path, {
                "bots": [{"name": "fed_a", "agent_id": "fed_a", "enabled": True, "bot_token": "PLAINTEXT_FORBIDDEN", "allowed_chats": [GROUP_A]}],
            })
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

            missing_path = Path(tmp) / "does_not_exist.json"
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(missing_path)))

            # Round 2 regression: forbidden secret key parity + newly aligned keys + bounded read
            import federation_registry

            self.assertTrue(
                federation_registry.FORBIDDEN_SECRET_KEYS.issubset(team_panel._FED_FORBIDDEN_SECRET_KEYS)
            )
            for forbidden_key in ("secret_key", "authorization", "credentials", "passwd", "pwd", "hatch_sess"):
                with self.subTest(forbidden_key=forbidden_key):
                    _write_secure_json(fed_path, {
                        "bots": [{"name": "fed_a", "agent_id": "fed_a", "enabled": True, forbidden_key: "REDACTED_TEST", "allowed_chats": [GROUP_A]}],
                    })
                    self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

            # Bounded read rejects oversized file on disk AND simulated concurrent growth past fstat
            oversize_bytes = b" " * (team_panel.MAX_FED_BOTS_CONFIG_BYTES + 1)
            fed_path.write_bytes(oversize_bytes)
            os.chmod(fed_path, 0o600)
            self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

            _write_secure_json(fed_path, {"bots": [{"name": "fed_a", "agent_id": "fed_a", "enabled": True, "allowed_chats": [GROUP_A]}]})
            real_fdopen = os.fdopen

            class _GrowingReader:
                def __init__(self, real_fh):
                    self._fh = real_fh

                def read(self, n=-1):
                    assert n == team_panel.MAX_FED_BOTS_CONFIG_BYTES + 1
                    return b" " * (team_panel.MAX_FED_BOTS_CONFIG_BYTES + 1)

                def __enter__(self):
                    return self

                def __exit__(self, *args):
                    return self._fh.__exit__(*args)

            with mock.patch.object(os, "fdopen", side_effect=lambda fd, *a, **kw: _GrowingReader(real_fdopen(fd, *a, **kw))):
                self.assertEqual((), team_panel.load_fed_tg_bots_for_chat(GROUP_A, config_path=str(fed_path)))

    def test_g7_security_invariants_replay_fingerprint_mirror_acl_and_lock(self):
        """G7: Token scope replay, fingerprint drift, mirror read-only ACL, mirror_here/off restriction, policy_lock."""
        with tempfile.TemporaryDirectory() as tmp:
            br, bus_dir, work_dir = _load_isolated_bridge(tmp, "_pg_bridge_g7")
            _seed_roster(br.bot_bus, work_dir)
            doc = {
                "bots": {"bot1": {"role": "coordinator"}, "bot2": {"role": "worker"}},
                "team_mirrors": {
                    "alpha": {
                        "chat_id": GROUP_A,
                        "thread_id": TOPIC_A,
                        "enabled": True,
                        "binding_generation": 1,
                        "acl": {
                            "read": [{"bot_key": "bot1", "user_id": READONLY_UID}],
                            "write": [{"bot_key": "bot1", "user_id": ADMIN_UID}],
                        },
                    },
                },
                "team_mirror_admins": [{"bot_key": "bot1", "user_id": ADMIN_UID}],
            }
            _write_secure_json(bus_dir / "team_config.json", doc)
            fed_dir = bus_dir / "federation"
            fed_dir.mkdir(mode=0o700, exist_ok=True)
            _write_secure_json(fed_dir / "teams.json", {"teams": {"alpha": {"members": ["bot1", "bot2"]}}})
            admin_user = {"id": ADMIN_UID, "is_bot": False}
            ro_user = {"id": READONLY_UID, "is_bot": False}
            sent = []
            tg_calls = []
            with (
                mock.patch.object(br, "send", side_effect=lambda cid, txt, **kw: (sent.append((txt, kw)), 901)[1]),
                mock.patch.object(br, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True, "result": {"message_id": 901}})[1]),
            ):
                sel = br._team_panel_selection(GROUP_A, TOPIC_A, admin_user, "default")
                br._emit_team_panel(GROUP_A, TOPIC_A, admin_user, sel)
                btns = _buttons(sent[-1][1]["reply_markup"])
                sole_tok = next(b["callback_data"] for b in btns if b["text"] == "👑 唯一主控")

                # 1. Cross-scope replay rejected
                for bad_kw in (
                    {"chat_id": GROUP_B, "thread_id": TOPIC_A, "msg_id": 901},
                    {"chat_id": GROUP_A, "thread_id": TOPIC_B, "msg_id": 901},
                    {"chat_id": GROUP_A, "thread_id": TOPIC_A, "msg_id": 902},
                ):
                    br._handle_team_callback("cb-x", bad_kw["chat_id"], bad_kw["thread_id"], "s", bad_kw["msg_id"], sole_tok, from_user=admin_user)

                # 2. Mirror read-only user can refresh, cannot mutate
                sel_ro = br._team_panel_selection(GROUP_A, TOPIC_A, ro_user, "default")
                self.assertEqual("alpha", sel_ro.team_id)
                self.assertFalse(br._team_panel_authorize(sel_ro, READONLY_UID, None, "team:sole_coord", ro_user))
                self.assertFalse(br._team_panel_authorize(sel_ro, READONLY_UID, None, "team:all_peer", ro_user))
                self.assertTrue(br._team_panel_authorize(sel_ro, READONLY_UID, None, "team:refresh", ro_user))

                # 3. mirror_here / mirror_off stay strictly blocked in group views
                self.assertFalse(br._team_panel_authorize(sel, ADMIN_UID, None, "team:mirror_here", admin_user))
                self.assertFalse(br._team_panel_authorize(sel, ADMIN_UID, None, "team:mirror_off", admin_user))
                br.cmd_team(GROUP_A, "mirror here", thread_id=TOPIC_A, from_user=admin_user)
                self.assertEqual(0, br.bot_bus.get_team_mirror()["chat_id"])

                # 4. policy_lock acquired on both callback and cmd_team writes
                lock_entries = []
                real_lock = br.team_mirror_runtime.policy.policy_lock

                def _tracking_lock(bdir):
                    lock_entries.append(bdir)
                    return real_lock(bdir)

                with mock.patch.object(br.team_mirror_runtime.policy, "policy_lock", side_effect=_tracking_lock):
                    br.cmd_team(GROUP_A, "peer", thread_id=TOPIC_A, from_user=admin_user)
                self.assertTrue(lock_entries)

                # 5. Policy fingerprint drift invalidates old token
                doc["team_mirrors"]["alpha"]["binding_generation"] = 2
                _write_secure_json(bus_dir / "team_config.json", doc)
                before_drift = (bus_dir / "team_config.json").read_bytes()
                br._handle_team_callback("cb-drift", GROUP_A, TOPIC_A, f"{GROUP_A}:{TOPIC_A}", 901, sole_tok, from_user=admin_user)
                self.assertEqual(before_drift, (bus_dir / "team_config.json").read_bytes())

    def test_g8_backward_compat_protected_files_and_export_classification(self):
        """G8: Global calls without chat_id preserve legacy behavior; protected files untouched; test in CORE_SYNC_EXACT."""
        with tempfile.TemporaryDirectory() as tmp:
            bus, _bus_dir = _load_isolated_bus(tmp, "_pg_bus_g8")
            bus.update_bot_config("bot1", role="coordinator", specialty="dm-spec")
            self.assertEqual("coordinator", bus.resolve_bot_config("bot1")["role"])
            self.assertEqual("dm-spec", bus.resolve_bot_config("bot1")["specialty"])
            roster = bus.list_roster(include_offline=True)
            self.assertEqual(1, len(roster))
            self.assertEqual("bot1", roster[0]["handle"])

        diff = subprocess.run(
            ["git", "diff", "--name-only", "HEAD"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        ).stdout.splitlines()
        for rel in diff:
            self.assertFalse(rel.endswith("google_browser.py"), f"Protected file touched: {rel}")
            self.assertFalse(rel.endswith("static/index.html"), f"Protected file touched: {rel}")

        if (ROOT / "scripts" / "export_public.py").is_file():
            from scripts import export_public

            self.assertIn("tests/test_per_group_team_config.py", export_public.CORE_SYNC_EXACT)
            self.assertTrue(export_public.is_public_core("tests/test_per_group_team_config.py"))


if __name__ == "__main__":
    unittest.main()

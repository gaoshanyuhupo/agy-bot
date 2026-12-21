#!/usr/bin/env python3
"""Wave A (Prod-Release) test suite: Group-level switchable /project strict team isolation (PG1-PG8)."""

from __future__ import annotations

import contextlib
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
STUDIO_DIR = REPO_ROOT / "studio"
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_bridge_submodule(name: str):
    pkg_key = f"bridge.{name}"
    existing = sys.modules.get(pkg_key)
    if existing is not None:
        return existing
    bare = sys.modules.get(name)
    if bare is not None:
        sys.modules.setdefault(pkg_key, bare)
        return bare
    orig_path = list(sys.path)
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.insert(0, str(BRIDGE_DIR))
        mod = importlib.import_module(name)
        sys.modules.setdefault(pkg_key, mod)
        return mod
    finally:
        sys.path[:] = orig_path


def _load_studio_data_sources():
    orig_path = list(sys.path)
    try:
        if str(REPO_ROOT) not in sys.path:
            sys.path.insert(0, str(REPO_ROOT))
        mod = importlib.import_module("studio.data_sources")
        return mod.StudioDataSources
    finally:
        sys.path[:] = orig_path


_BRIDGE_HOST_SINGLETONS = (
    "job_queue",
    "agent_driver",
    "live_streamer",
    "studio_ipc_handlers",
    "tg_transport",
    "browser_panel",
)
_SAVED_SINGLETON_HOSTS: list[tuple[object, object]] = []


def _load_bridge_main_module():
    """Return `bridge/bridge.py` without clobbering an already-bound `sys.modules['bridge']`."""
    existing = sys.modules.get("bridge")
    if existing is not None and hasattr(existing, "_BRIDGE_HOST") and hasattr(existing, "_execute_bus_job"):
        return existing
    cached = sys.modules.get("_wave_a_bridge_main")
    if cached is not None:
        return cached
    saved_hosts: list[tuple[object, object]] = []
    seen_mods: set[int] = set()
    for mod_name in _BRIDGE_HOST_SINGLETONS:
        for key in (mod_name, f"bridge.{mod_name}"):
            m = sys.modules.get(key)
            if m is not None and id(m) not in seen_mods and hasattr(m, "bind_host"):
                seen_mods.add(id(m))
                saved_hosts.append((m, getattr(m, "_host", None)))
    spec = importlib.util.spec_from_file_location("_wave_a_bridge_main", str(BRIDGE_DIR / "bridge.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    orig_path = list(sys.path)
    orig_env = {
        k: os.environ.get(k)
        for k in ("TG_BOT_TOKEN", "AGY_TG_ALLOWED_CHATS", "AGY_BOT_BUS_DIR")
    }
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.insert(0, str(BRIDGE_DIR))
        os.environ.setdefault("TG_BOT_TOKEN", "123456:DUMMY_TEST_TOKEN_FOR_UNITTEST")
        os.environ.setdefault("AGY_TG_ALLOWED_CHATS", "-10100,-101001,-10200,-10300,-10400,-10500,9001")
        spec.loader.exec_module(mod)
        sys.modules["_wave_a_bridge_main"] = mod
        _SAVED_SINGLETON_HOSTS.extend(saved_hosts)
        return mod
    finally:
        sys.path[:] = orig_path
        for k, v in orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def tearDownModule():
    """Restore any pre-existing singleton host bindings if `_wave_a_bridge_main` was loaded."""
    while _SAVED_SINGLETON_HOSTS:
        mod, prev_host = _SAVED_SINGLETON_HOSTS.pop()
        if prev_host is not None and hasattr(mod, "bind_host"):
            mod.bind_host(prev_host)


action_approval = _load_bridge_submodule("action_approval")
access_control = _load_bridge_submodule("access_control")
bot_bus = _load_bridge_submodule("bot_bus")
bot_bus_mcp = _load_bridge_submodule("bot_bus_mcp")
team_mirror_runtime = _load_bridge_submodule("team_mirror_runtime")
StudioDataSources = _load_studio_data_sources()
bridge_mod = _load_bridge_main_module()


def _write_project(projects_dir: Path, pid: str, name: str, workdir: Path) -> None:
    projects_dir.mkdir(parents=True, exist_ok=True)
    workdir.mkdir(parents=True, exist_ok=True)
    doc = {
        "id": pid,
        "name": name,
        "projectResources": {
            "resources": [{"folderUri": f"file://{workdir}"}]
        },
    }
    (projects_dir / f"{pid}.json").write_text(json.dumps(doc), encoding="utf-8")


class _BaseWaveAFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wave_a_gp_")
        self.root = Path(self._td.name)
        self.bus_dir = self.root / "bus"
        self.bus_dir.mkdir(parents=True)
        self.projects_dir = self.root / "projects"
        self.ws_def = self.root / "ws_default"
        self.ws_a = self.root / "ws_proj_a"
        self.ws_b = self.root / "ws_proj_b"
        self.ws_dm = self.root / "ws_proj_dm"
        self.ws_grp = self.root / "ws_proj_grp"
        self.ws_bbw = self.root / "ws_bbw"
        self.ws_unreg = self.root / "ws_unregistered"
        for d in (self.ws_def, self.ws_a, self.ws_b, self.ws_dm, self.ws_grp, self.ws_bbw, self.ws_unreg):
            d.mkdir(parents=True, exist_ok=True)

        _write_project(self.projects_dir, "default-cli-project", "CLI Project", self.ws_def)
        _write_project(self.projects_dir, "proj_a", "Project Alpha", self.ws_a)
        _write_project(self.projects_dir, "proj_b", "Project Beta", self.ws_b)
        _write_project(self.projects_dir, "proj_dm", "Project DM", self.ws_dm)
        _write_project(self.projects_dir, "proj_grp", "Project Group", self.ws_grp)
        _write_project(self.projects_dir, "bbw", "BBW Project", self.ws_bbw)

        (self.bus_dir / "team_config.json").write_text(
            json.dumps({
                "version": 1,
                "bots": {
                    "coord_bot": {"role": "coordinator"},
                    "bot2": {"role": "worker"},
                },
            }),
            encoding="utf-8",
        )
        (self.bus_dir / "roster.json").write_text(
            json.dumps({
                "bots": {
                    "coord_bot": {"handle": "coord_bot", "role": "coordinator", "pid": os.getpid(), "last_seen": time.time()},
                    "bot2": {"handle": "bot2", "role": "worker", "pid": os.getpid(), "last_seen": time.time()},
                },
            }),
            encoding="utf-8",
        )

        self._orig_state = json.loads(json.dumps(bridge_mod.state))
        self._orig_pool = dict(bridge_mod._session_pool)
        self._orig_env = {
            k: os.environ.get(k)
            for k in (
                "AGY_BOT_BUS_DIR",
                "AGY_PROJECTS_DIR",
                "AGY_STUDIO_UNIFY_BBW_PROJECT",
                "AGY_STUDIO_BBW_GROUP_CHAT_IDS",
                "AGY_BOT_HANDLE",
                "AGY_BOT_CHAT_ID",
                "AGY_BOT_SCOPE_KEY",
                "AGY_BOT_CHAIN",
                "AGY_BOT_CHAIN_ID",
                "AGY_BOT_THREAD_ID",
                "AGY_BOT_ORIGIN_MSG_ID",
                "AGY_BOT_MENTION_HOP",
                "AGY_BOT_TEAM_ID",
                "AGY_AGENT_ORIGIN",
                "AGY_RBAC_ROLE",
                "AGY_TRUST_LEVEL",
            )
        }
        os.environ["AGY_BOT_BUS_DIR"] = str(self.bus_dir)
        os.environ["AGY_PROJECTS_DIR"] = str(self.projects_dir)
        os.environ["AGY_STUDIO_UNIFY_BBW_PROJECT"] = "1"
        for clear_k in (
            "AGY_STUDIO_BBW_GROUP_CHAT_IDS",
            "AGY_BOT_CHAIN",
            "AGY_BOT_CHAIN_ID",
            "AGY_BOT_THREAD_ID",
            "AGY_BOT_ORIGIN_MSG_ID",
            "AGY_BOT_MENTION_HOP",
            "AGY_BOT_TEAM_ID",
            "AGY_AGENT_ORIGIN",
            "AGY_RBAC_ROLE",
            "AGY_TRUST_LEVEL",
        ):
            os.environ.pop(clear_k, None)

        self._bus_patches = [
            mock.patch.object(bot_bus, "BUS_DIR", str(self.bus_dir)),
            mock.patch.object(bot_bus, "CONFIG_FILE", str(self.bus_dir / "team_config.json")),
            mock.patch.object(bot_bus, "ROSTER_FILE", str(self.bus_dir / "roster.json")),
            mock.patch.object(bot_bus, "JOBS_DIR", str(self.bus_dir / "jobs")),
            mock.patch.object(bot_bus, "INBOX_DIR", str(self.bus_dir / "inbox")),
            mock.patch.object(bot_bus, "LOCK_FILE", str(self.bus_dir / "bus.lock")),
            mock.patch.object(bot_bus, "ORIGIN_CTX_FILE", str(self.bus_dir / "origin_context.json")),
            mock.patch.object(bridge_mod, "PROJECTS_DIR", str(self.projects_dir)),
            mock.patch.object(bridge_mod, "WORKDIR", os.path.realpath(str(self.ws_def))),
            mock.patch.object(bridge_mod, "ALLOWED", {-10100, -101001, -10200, -10300, -10400, -10500, 9001}),
            mock.patch.object(bridge_mod, "ADMIN_USERS", {7001}),
            mock.patch.object(bridge_mod, "READONLY_USERS", {7002}),
            mock.patch.object(bridge_mod, "ALLOWED_USERS", set()),
            mock.patch.object(bridge_mod, "ALLOW_GROUP_READONLY", True),
            mock.patch.object(bridge_mod, "PRIMARY_CHAT_ID", 9001),
            mock.patch.object(bridge_mod, "PRIMARY_SCOPE_KEY", "9001"),
            mock.patch.object(bridge_mod, "save_state", return_value=None),
        ]
        for p in self._bus_patches:
            p.start()

        with bridge_mod.state_lock:
            bridge_mod.state.clear()
            bridge_mod.state.update({
                "conversation_id": None,
                "project": None,
                "workdir": None,
                "mode": "auto",
                "model": None,
                "fallback_models": None,
                "effort": None,
                "thinking": True,
                "auto_compact": True,
                "auto_compact_tokens": 180000,
                "auto_compact_v2_migrated": True,
                "in_flight": None,
                "last_turn_finished_ts": 0.0,
                "groups_enabled": None,
                "extra_group_chats": [],
                "primary_scope": "9001",
                "provider_reply_gate_by_cid": {},
                "provider_reply_gate_state_unreadable": False,
                "scopes": {"9001": bridge_mod._default_scope_state()},
            })
        with bridge_mod.session_lock:
            bridge_mod._session_pool.clear()

    def tearDown(self) -> None:
        with bridge_mod.state_lock:
            bridge_mod.state.clear()
            bridge_mod.state.update(self._orig_state)
        with bridge_mod.session_lock:
            bridge_mod._session_pool.clear()
            bridge_mod._session_pool.update(self._orig_pool)
        for p in reversed(self._bus_patches):
            p.stop()
        for k, v in self._orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._td.cleanup()


class TestPG1BotBusGroupProjects(_BaseWaveAFixture):
    def test_pg1_validation_pure_string_schema_clear_and_symlink_reject(self) -> None:
        # Reject non-negative int, 0, bool, None, str chat_id
        for bad_cid in (0, 1, 9001, True, False, None, "-10100", -100.5):
            with self.assertRaises(ValueError, msg=f"chat_id={bad_cid!r}"):
                bot_bus.set_group_project(bad_cid, "proj_a")
            with self.assertRaises(ValueError, msg=f"get chat_id={bad_cid!r}"):
                bot_bus.get_group_project(bad_cid)

        # Reject invalid slugs
        for bad_slug in ("../evil", "a/b", "a\\b", "has space", "x" * 65, "__proto__", "constructor", "prototype", 123):
            with self.assertRaises(ValueError, msg=f"slug={bad_slug!r}"):
                bot_bus.set_group_project(-10100, bad_slug)

        # Set valid project -> stored as PURE STRING slug; meta stored separately
        res = bot_bus.set_group_project(-10100, "proj_a", updated_by="admin_user")
        self.assertEqual(res, "proj_a")
        self.assertEqual(bot_bus.get_group_project(-10100), "proj_a")
        cfg = json.loads((self.bus_dir / "team_config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["group_projects"]["-10100"], "proj_a")
        self.assertIsInstance(cfg["group_projects"]["-10100"], str)
        self.assertEqual(cfg["group_project_meta"]["-10100"]["updated_by"], "admin_user")
        self.assertIn("updated_at", cfg["group_project_meta"]["-10100"])

        # Clear tokens atomically delete key AND meta
        for clear_tok in (None, "", "default", "reset", "clear", "DEFAULT", "default-cli-project"):
            bot_bus.set_group_project(-10100, "proj_b", updated_by="tester")
            self.assertIsNone(bot_bus.set_group_project(-10100, clear_tok, updated_by="tester"))
            self.assertIsNone(bot_bus.get_group_project(-10100))
            cfg_after = json.loads((self.bus_dir / "team_config.json").read_text(encoding="utf-8"))
            self.assertNotIn("-10100", cfg_after.get("group_projects") or {})
            self.assertNotIn("-10100", cfg_after.get("group_project_meta") or {})

        # Reject symlink team_config.json on read and write
        real_cfg = self.root / "real_team_config.json"
        real_cfg.write_text(json.dumps({"version": 1, "bots": {}, "group_projects": {"-10100": "proj_a"}}), encoding="utf-8")
        cfg_link = self.bus_dir / "team_config.json"
        cfg_link.unlink()
        cfg_link.symlink_to(real_cfg)
        with self.assertRaises(ValueError):
            bot_bus.get_group_project(-10100)
        with self.assertRaises(ValueError):
            bot_bus.set_group_project(-10100, "proj_b")

    def test_pg1_concurrent_updates_atomic_under_bus_lock(self) -> None:
        errors: list[Exception] = []
        gids = [-10100 - i for i in range(16)]

        def _worker(gid: int) -> None:
            try:
                bot_bus.set_group_project(gid, f"proj_{abs(gid) % 5}", updated_by=f"u{abs(gid)}")
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=_worker, args=(g,)) for g in gids]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(errors, [])
        cfg = json.loads((self.bus_dir / "team_config.json").read_text(encoding="utf-8"))
        for g in gids:
            self.assertEqual(cfg["group_projects"][str(g)], f"proj_{abs(g) % 5}")
            self.assertIsInstance(cfg["group_projects"][str(g)], str)
            self.assertEqual(cfg["group_project_meta"][str(g)]["updated_by"], f"u{abs(g)}")


class TestPG2AdminRBACAndCallbacks(_BaseWaveAFixture):
    def test_pg2_access_control_matrix(self) -> None:
        # Empty /project, /projects, and action:project allowed for readonly
        self.assertEqual(access_control.is_command_allowed_for_role("readonly", "/project", ""), (True, ""))
        self.assertEqual(access_control.is_command_allowed_for_role("readonly", "/projects", ""), (True, ""))
        self.assertEqual(access_control.is_callback_allowed_for_role("readonly", "action:project"), (True, ""))

        # Mutating /project, /projects, project:, proj: denied for readonly & denied
        for role in ("readonly", "denied"):
            self.assertFalse(access_control.is_command_allowed_for_role(role, "/project", "proj_b")[0])
            self.assertFalse(access_control.is_command_allowed_for_role(role, "/projects", "proj_b")[0])
            self.assertFalse(access_control.is_callback_allowed_for_role(role, "project:proj_b")[0])
            self.assertFalse(access_control.is_callback_allowed_for_role(role, "proj:proj_b")[0])

        # Admin allowed
        self.assertTrue(access_control.is_command_allowed_for_role("admin", "/projects", "proj_b")[0])
        self.assertTrue(access_control.is_callback_allowed_for_role("admin", "project:proj_b")[0])
        self.assertTrue(access_control.is_callback_allowed_for_role("admin", "proj:proj_b")[0])

    def test_pg2_bridge_callbacks_and_unregistered_path_and_dm(self) -> None:
        sent: list[tuple] = []
        tg_calls: list[tuple] = []
        with (
            mock.patch.object(bridge_mod, "send", side_effect=lambda *a, **kw: sent.append((a, kw))),
            mock.patch.object(bridge_mod, "tg", side_effect=lambda *a, **kw: tg_calls.append((a, kw))),
            mock.patch.object(bridge_mod, "invalidate_session"),
        ):
            # 1. Group readonly user blocked inside cmd_project even if called directly
            bridge_mod.cmd_project(-10100, "proj_b", scope_key="-10100", from_user={"id": 7002, "username": "ro"})
            self.assertIsNone(bot_bus.get_group_project(-10100))

            # 2. Group readonly & unauthorized user blocked on project: and proj: callbacks
            for prefix in ("project:proj_b", "proj:proj_b"):
                for uid in (7002, 8888):
                    bridge_mod._handle_callback_resolved({
                        "id": "cb1",
                        "data": prefix,
                        "from": {"id": uid},
                        "message": {"chat": {"id": -10100}, "message_id": 1},
                    })
            self.assertIsNone(bot_bus.get_group_project(-10100))

            # 3. Missing message.chat.id MUST NOT fall back to from_user.id (even for admin!)
            for prefix in ("project:proj_b", "proj:proj_b"):
                bridge_mod._handle_callback_resolved({
                    "id": "cb_nochat",
                    "data": prefix,
                    "from": {"id": 7001},
                    "message": {"message_id": 2},
                })
            self.assertIsNone(bot_bus.get_group_project(-10100))
            self.assertIsNone(bridge_mod.get_scope_value("9001", "project"))

            # 4. Group admin CANNOT bind unregistered filesystem path (id=None)
            bridge_mod.cmd_project(-10100, str(self.ws_unreg), scope_key="-10100", from_user={"id": 7001, "username": "adm"})
            self.assertIsNone(bot_bus.get_group_project(-10100))
            self.assertIsNone(bridge_mod.get_scope_value("-10100", "project"))

            # 5. Group admin CAN switch via proj: callback
            bridge_mod._handle_callback_resolved({
                "id": "cb_ok",
                "data": "proj:proj_b",
                "from": {"id": 7001, "username": "adm"},
                "message": {"chat": {"id": -10100}, "message_id": 3},
            })
            self.assertEqual(bot_bus.get_group_project(-10100), "proj_b")

            # 6. DM /project NEVER writes group_projects
            bridge_mod.cmd_project(9001, "proj_dm", scope_key="9001", from_user={"id": 7001, "username": "adm"})
            self.assertEqual(bridge_mod.get_scope_value("9001", "project"), "proj_dm")
            cfg = json.loads((self.bus_dir / "team_config.json").read_text(encoding="utf-8"))
            self.assertNotIn("9001", cfg.get("group_projects") or {})
            self.assertEqual(cfg["group_projects"]["-10100"], "proj_b")


class TestPG3CrossBotSyncAndZeroPollution(_BaseWaveAFixture):
    def test_pg3_cross_bot_sync_switch_and_reset_without_polluting_neighbors(self) -> None:
        # Seed diverse scopes
        bridge_mod.update_scope_state("-10100", project="proj_a", workdir=str(self.ws_a), conversation_id="conv-100-old")
        bridge_mod.update_scope_state("-101001", project="proj_a", workdir=str(self.ws_a), conversation_id="conv-1001-keep")
        bridge_mod.update_scope_state("-10200", project="proj_a", workdir=str(self.ws_a), conversation_id="conv-200-keep")
        bridge_mod.update_scope_state("9001", project="proj_dm", workdir=str(self.ws_dm), conversation_id="conv-dm-keep")
        bridge_mod.update_scope_state("web:s1", project="proj_a", workdir=str(self.ws_a), conversation_id="conv-web-keep")
        bridge_mod.update_scope_state("room:r1", project="proj_a", workdir=str(self.ws_a), conversation_id="conv-room-keep")
        bridge_mod.update_scope_state("bus:j1", project="proj_a", workdir=str(self.ws_a), conversation_id="conv-bus-keep")

        # Bot A switches group -10100 -> proj_b via team_config.json
        bot_bus.set_group_project(-10100, "proj_b", updated_by="bot_a")

        invalidated: list[str] = []
        with mock.patch.object(bridge_mod, "invalidate_session", side_effect=lambda reason, scope_key=None, **kw: invalidated.append(scope_key)):
            # Bot B syncs group -10100 before turn
            res = bridge_mod._sync_group_project_for_scope("-10100")
            self.assertTrue(res["changed"])
            self.assertEqual(bridge_mod.get_scope_value("-10100", "project"), "proj_b")
            self.assertEqual(os.path.realpath(bridge_mod.get_scope_value("-10100", "workdir")), os.path.realpath(str(self.ws_b)))
            self.assertIsNone(bridge_mod.get_scope_value("-10100", "conversation_id"))
            self.assertIn("-10100", invalidated)

            # Now Bot A resets group -10100 -> default
            bridge_mod.update_scope_state("-10100", conversation_id="conv-100-b")
            bot_bus.set_group_project(-10100, "default", updated_by="bot_a")
            invalidated.clear()
            res_reset = bridge_mod._sync_group_project_for_scope("-10100")
            self.assertTrue(res_reset["changed"])
            self.assertIsNone(bridge_mod.get_scope_value("-10100", "project"))
            self.assertIsNone(bridge_mod.get_scope_value("-10100", "workdir"))
            self.assertIsNone(bridge_mod.get_scope_value("-10100", "conversation_id"))
            self.assertIn("-10100", invalidated)

        # Verify run_agy skips group_projects sync when override_project / is_web_turn / team_mirror active
        bot_bus.set_group_project(-10100, "proj_a", updated_by="bot_a")
        with mock.patch.object(bridge_mod, "_sync_group_project_for_scope") as mock_sync:
            with (
                mock.patch.object(bridge_mod, "_resolve_effective_model", side_effect=RuntimeError("stop_after_sync")),
            ):
                # 1. Explicit override_project MUST skip sync
                try:
                    bridge_mod.run_agy(-10100, "hi", scope_key="-10100", override_project="proj_b")
                except Exception:
                    pass
                mock_sync.assert_not_called()

                # 2. Web turn (event_sink set) MUST skip sync
                try:
                    bridge_mod.run_agy(-10100, "hi", scope_key="-10100", event_sink=lambda *a: None)
                except Exception:
                    pass
                mock_sync.assert_not_called()

                # 3. Normal group turn DOES invoke sync
                try:
                    bridge_mod.run_agy(-10100, "hi", scope_key="-10100")
                except Exception:
                    pass
                mock_sync.assert_called_once()

        # Verify ZERO pollution on prefix-similar group, other group, DM, web, room, bus
        for sk, exp_p, exp_c in (
            ("-101001", "proj_a", "conv-1001-keep"),
            ("-10200", "proj_a", "conv-200-keep"),
            ("9001", "proj_dm", "conv-dm-keep"),
            ("web:s1", "proj_a", "conv-web-keep"),
            ("room:r1", "proj_a", "conv-room-keep"),
            ("bus:j1", "proj_a", "conv-bus-keep"),
        ):
            self.assertEqual(bridge_mod.get_scope_value(sk, "project"), exp_p, msg=sk)
            self.assertEqual(bridge_mod.get_scope_value(sk, "conversation_id"), exp_c, msg=sk)


class TestPG4ForumTopicAndReadonlySubscopes(_BaseWaveAFixture):
    def test_pg4_topic_and_readonly_sync_and_parse_scope_key(self) -> None:
        # parse_scope_key MUST NOT fall back to PRIMARY_CHAT_ID for virtual scopes
        for vsk in ("web:s1", "room:r1", "team_mirror:t1:1", "bus:job-123"):
            self.assertEqual(bridge_mod.parse_scope_key(vsk), (0, None), msg=vsk)
            self.assertFalse(bridge_mod._is_group_scope_key(vsk), msg=vsk)
            self.assertIsNone(bridge_mod._group_chat_id_from_scope(vsk), msg=vsk)

        # Seed main group, forum topic, readonly sub-scope, and prefix-similar group
        for sk in ("-10300", "-10300:42", "-10300:42:ro:777"):
            bridge_mod.update_scope_state(sk, project="proj_a", workdir=str(self.ws_a), conversation_id=f"cid-{sk}")
        bridge_mod.update_scope_state("-101001", project="proj_a", workdir=str(self.ws_a), conversation_id="cid-other")
        with bridge_mod.session_lock:
            bridge_mod._session_pool["-10300"] = mock.Mock()
            bridge_mod._session_pool["-10300:42"] = mock.Mock()
            bridge_mod._session_pool["-10300:42:ro:777"] = mock.Mock()
            bridge_mod._session_pool["-101001"] = mock.Mock()

        invalidated: list[str] = []
        with mock.patch.object(bridge_mod, "invalidate_session", side_effect=lambda reason, scope_key=None, **kw: invalidated.append(scope_key)):
            ok, info = bridge_mod._switch_project("proj_b", scope_key="-10300:42", updated_by="adm")
            self.assertTrue(ok, info)

        # Persisted under PURE group ID (no :42 suffix)
        cfg = json.loads((self.bus_dir / "team_config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["group_projects"]["-10300"], "proj_b")
        self.assertNotIn("-10300:42", cfg["group_projects"])

        # All same-group main/topic/ro scopes updated & invalidated
        for sk in ("-10300", "-10300:42", "-10300:42:ro:777"):
            self.assertEqual(bridge_mod.get_scope_value(sk, "project"), "proj_b")
            self.assertIsNone(bridge_mod.get_scope_value(sk, "conversation_id"))
            self.assertIn(sk, invalidated)
        # Other group untouched
        self.assertEqual(bridge_mod.get_scope_value("-101001", "project"), "proj_a")
        self.assertEqual(bridge_mod.get_scope_value("-101001", "conversation_id"), "cid-other")
        self.assertNotIn("-101001", invalidated)


class TestPG5AndPG6BusDispatchAndFingerprint(_BaseWaveAFixture):
    def _run_execute_bus_job_capture(self, job_id: str) -> dict:
        captured: dict = {}

        def _fake_one_shot(*args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return {
                "proc": mock.Mock(returncode=0),
                "result_ev": {"status": "SUCCESS", "conversation_id": "cid-test", "response": "ok"},
                "step_buffers": ["ok"],
                "stderr_tail": [],
                "aborted_reason": "",
                "timed_out": False,
                "new_cid": "cid-test",
            }

        with (
            mock.patch.object(bridge_mod, "_current_bot_handle", return_value="bot2"),
            mock.patch.object(bridge_mod.agent_driver, "run_one_shot_session", side_effect=_fake_one_shot),
            mock.patch.object(bridge_mod, "_summarize_conv_usage", return_value={}),
            mock.patch.object(bridge_mod, "send"),
            mock.patch.object(bridge_mod, "send_rich"),
            mock.patch.object(bridge_mod, "log"),
        ):
            bridge_mod._execute_bus_job(job_id)
        return captured

    def test_pg5_dispatch_and_execute_eliminate_primary_dm_bleed(self) -> None:
        # DM pinned to proj_dm / ws_dm
        bridge_mod.update_scope_state("9001", project="proj_dm", workdir=str(self.ws_dm))
        # Group -10400 pinned to proj_grp / ws_grp
        bot_bus.set_group_project(-10400, "proj_grp", updated_by="adm")
        # Group -10500 has NO group_projects entry

        # 1. team_dispatch (MCP) in group -10400 inherits proj_grp + ws_grp
        os.environ["AGY_BOT_HANDLE"] = "coord_bot"
        os.environ["AGY_BOT_CHAT_ID"] = "-10400"
        os.environ["AGY_BOT_SCOPE_KEY"] = "-10400"
        with mock.patch.object(bot_bus_mcp, "_session_security_env", return_value={
            "team_id": "",
            "trust_level": "local_admin",
            "agent_origin": "local_bus",
            "untrusted": False,
            "readonly": False,
            "max_runtime_mode": "",
        }), mock.patch.object(bot_bus_mcp, "_assert_dispatch_allowed", return_value={
            "effective_trust_level": "local_admin",
            "effective_untrusted": False,
            "effective_readonly": False,
        }):
            mcp_res = bot_bus_mcp._handle_team_dispatch({"bot": "bot2", "prompt": "do work", "wait": False})
        self.assertFalse(mcp_res.get("isError", False), mcp_res)
        jobs = bot_bus.list_jobs()
        self.assertEqual(len(jobs), 1)
        j_grp = jobs[0]
        self.assertEqual(j_grp["project"], "proj_grp")
        self.assertEqual(os.path.realpath(j_grp["workdir"]), os.path.realpath(str(self.ws_grp)))

        # 2. cmd_delegate in group -10400 also inherits proj_grp + ws_grp
        with (
            mock.patch.object(bridge_mod, "_current_bot_handle", return_value="coord_bot"),
            mock.patch.object(bridge_mod, "send"),
            mock.patch.object(bridge_mod.threading, "Thread"),
        ):
            bridge_mod.cmd_delegate(-10400, "@bot2 check status", scope_key="-10400")
        j_del = [j for j in bot_bus.list_jobs() if j["job_id"] != j_grp["job_id"]][0]
        self.assertEqual(j_del["project"], "proj_grp")
        self.assertEqual(os.path.realpath(j_del["workdir"]), os.path.realpath(str(self.ws_grp)))

        # 3. Group -10500 (no group_projects) NEVER falls back to DM proj_dm/ws_dm
        res_500 = bot_bus.dispatch_assignments(
            "coord_bot",
            [{"bot": "bot2", "prompt": "unscoped group task"}],
            origin_chat_id=-10500,
            origin_scope_key="-10500",
            projects_dir=str(self.projects_dir),
        )
        j_500_id = res_500["jobs"][0]["job_id"]
        cap_500 = self._run_execute_bus_job_capture(j_500_id)
        self.assertNotEqual(cap_500["kwargs"].get("project"), "proj_dm")
        self.assertNotEqual(
            os.path.realpath(str(cap_500["kwargs"].get("workdir") or "")),
            os.path.realpath(str(self.ws_dm)),
        )
        self.assertEqual(
            os.path.realpath(str(cap_500["kwargs"].get("workdir") or "")),
            os.path.realpath(str(self.ws_def)),
        )

        # 4. Explicit job project/workdir (normalized name -> id) beats group_projects
        res_exp = bot_bus.dispatch_assignments(
            "coord_bot",
            [{"bot": "bot2", "prompt": "explicit task", "project": "Project Alpha", "workdir": str(self.ws_a)}],
            origin_chat_id=-10400,
            origin_scope_key="-10400",
            projects_dir=str(self.projects_dir),
        )
        j_exp = res_exp["jobs"][0]
        self.assertEqual(j_exp["project"], "proj_a")
        self.assertEqual(os.path.realpath(j_exp["workdir"]), os.path.realpath(str(self.ws_a)))
        cap_exp = self._run_execute_bus_job_capture(j_exp["job_id"])
        self.assertEqual(cap_exp["kwargs"].get("project"), "proj_a")
        self.assertEqual(
            os.path.realpath(str(cap_exp["kwargs"].get("workdir") or "")),
            os.path.realpath(str(self.ws_a)),
        )

    def test_pg6_config_fingerprint_compat_and_tamper_detection(self) -> None:
        bot_bus.set_group_project(-10400, "proj_grp", updated_by="adm")
        res = bot_bus.dispatch_assignments(
            "coord_bot",
            [{"bot": "bot2", "prompt": "in-flight job"}],
            origin_chat_id=-10400,
            origin_scope_key="-10400",
            projects_dir=str(self.projects_dir),
        )
        job = res["jobs"][0]
        self.assertEqual(job["project"], "proj_grp")
        self.assertEqual(job["config_fingerprint_meta"]["project"], "proj_grp")
        self.assertEqual(
            os.path.realpath(job["config_fingerprint_meta"]["workdir"]),
            os.path.realpath(str(self.ws_grp)),
        )

        # Switch group project AFTER dispatch: in-flight job still passes strict fingerprint check!
        bot_bus.set_group_project(-10400, "proj_b", updated_by="adm")
        cap = self._run_execute_bus_job_capture(job["job_id"])
        self.assertEqual(cap["kwargs"].get("project"), "proj_grp")
        finished = bot_bus.get_job(job["job_id"])
        self.assertEqual(finished["status"], "done")

        # Disk tampering of project/workdir MUST fail with CONFIG_FINGERPRINT_MISMATCH
        res2 = bot_bus.dispatch_assignments(
            "coord_bot",
            [{"bot": "bot2", "prompt": "tamper target"}],
            origin_chat_id=-10400,
            origin_scope_key="-10400",
            projects_dir=str(self.projects_dir),
        )
        j2_id = res2["jobs"][0]["job_id"]
        j2_path = self.bus_dir / "jobs" / f"{j2_id}.json"
        j2_doc = json.loads(j2_path.read_text(encoding="utf-8"))
        j2_doc["project"] = "proj_dm"
        j2_doc["workdir"] = str(self.ws_dm)
        j2_path.write_text(json.dumps(j2_doc), encoding="utf-8")

        with (
            mock.patch.object(bridge_mod, "_current_bot_handle", return_value="bot2"),
            mock.patch.object(bridge_mod.agent_driver, "run_one_shot_session") as mock_one_shot,
            mock.patch.object(bridge_mod, "send"),
            mock.patch.object(bridge_mod, "send_rich"),
            mock.patch.object(bridge_mod, "log"),
        ):
            bridge_mod._execute_bus_job(j2_id)
            mock_one_shot.assert_not_called()
        tampered = bot_bus.get_job(j2_id)
        self.assertEqual(tampered["status"], "error")
        self.assertEqual(tampered.get("error_code"), "CONFIG_FINGERPRINT_MISMATCH")
        self.assertIn("CONFIG_FINGERPRINT_MISMATCH", tampered.get("error") or "")
        self.assertNotIn("DUMMY_TEST_TOKEN", str(tampered))


class TestPG7GeneralizedDefaultsAndTeamMirror(_BaseWaveAFixture):
    def test_pg7_generalized_default_and_bbw_precedence_and_studio_sync(self) -> None:
        # Legacy bbw_chat_ids includes -10100
        cfg = {
            "version": 1,
            "bots": {"coord_bot": {"role": "coordinator"}},
            "bbw_chat_ids": [-10100],
        }
        (self.bus_dir / "team_config.json").write_text(json.dumps(cfg), encoding="utf-8")

        # Virtual scopes always return None even when group_projects is set
        bot_bus.set_group_project(-10200, "proj_a", updated_by="adm")
        for vsk in ("web:s1", "room:r1", "team_mirror:team_x:1", "bus:job-1"):
            self.assertIsNone(bridge_mod._resolve_default_group_project_for_scope(vsk))

        # Arbitrary group resolves its group_projects entry even when AGY_STUDIO_UNIFY_BBW_PROJECT=0
        os.environ["AGY_STUDIO_UNIFY_BBW_PROJECT"] = "0"
        self.assertEqual(bridge_mod._resolve_default_group_project_for_scope("-10200"), "proj_a")
        self.assertIsNone(bridge_mod._resolve_default_group_project_for_scope("-10100"))

        # Enable unify: -10100 falls back to bbw when group_projects is absent
        os.environ["AGY_STUDIO_UNIFY_BBW_PROJECT"] = "1"
        self.assertEqual(bridge_mod._resolve_default_group_project_for_scope("-10100"), "bbw")

        # Override -10100 -> proj_b: group_projects BEATS bbw_chat_ids in both bridge & Studio!
        bot_bus.set_group_project(-10100, "proj_b", updated_by="adm")
        self.assertEqual(bridge_mod._resolve_default_group_project_for_scope("-10100"), "proj_b")
        self.assertNotIn(-10100, bridge_mod._resolve_bbw_group_chat_ids())

        sources = StudioDataSources(
            bus_dir=self.bus_dir,
            brain_root=self.root / "brain",
            summaries_db=self.root / "summaries.db",
            meta_file=self.root / "meta.json",
            projects_dir=self.projects_dir,
            state_files=[self.root / "state.json"],
            title_cache_file=self.root / "titles.json",
        )
        try:
            self.assertNotIn(-10100, sources._bbw_group_chat_ids())

            # Clear override -> falls back to legacy bbw_chat_ids again in both bridge & Studio
            bot_bus.set_group_project(-10100, "default", updated_by="adm")
            self.assertEqual(bridge_mod._resolve_default_group_project_for_scope("-10100"), "bbw")
            self.assertIn(-10100, bridge_mod._resolve_bbw_group_chat_ids())
            self.assertIn(-10100, sources._bbw_group_chat_ids())
        finally:
            try:
                sources.title_manager.shutdown()
            except Exception:
                pass

    def test_pg7_team_mirror_blocks_project_switch_and_sync(self) -> None:
        fake_ctx = {
            "team_id": "team_alpha",
            "binding_generation": 1,
            "chat_id": -10100,
            "thread_id": 5,
            "project": "proj_a",
            "workdir": str(self.ws_a),
        }
        bot_bus.set_group_project(-10100, "proj_b", updated_by="adm")
        sent: list[tuple] = []
        with (
            mock.patch.object(team_mirror_runtime, "current", return_value=fake_ctx),
            mock.patch.object(bridge_mod, "send", side_effect=lambda *a, **kw: sent.append((a, kw))),
        ):
            ok, _err = bridge_mod._switch_project("proj_dm", scope_key="-10100")
            self.assertFalse(ok)
            self.assertEqual(bot_bus.get_group_project(-10100), "proj_b")
            with self.assertRaises(team_mirror_runtime.TeamAccessRevoked):
                bridge_mod.cmd_project(-10100, "proj_dm", thread_id=5, from_user={"id": 7001})
            self.assertEqual(bot_bus.get_group_project(-10100), "proj_b")
            sync_res = bridge_mod._sync_group_project_for_scope("-10100")
            self.assertFalse(sync_res["synced"])
            self.assertFalse(sync_res["changed"])


class TestPG8RegistrationsAndHygiene(unittest.TestCase):
    def test_pg8_registered_in_verify_gate_and_export_public(self) -> None:
        vg_path = SCRIPTS_DIR / "verify_gate.py"
        if vg_path.is_file():
            vg_text = vg_path.read_text(encoding="utf-8")
            self.assertGreaterEqual(vg_text.count('"tests/test_wave_a_group_project_isolation.py"'), 2)

        exp_path = SCRIPTS_DIR / "export_public.py"
        if exp_path.is_file():
            exp_text = exp_path.read_text(encoding="utf-8")
            self.assertIn('"tests/test_wave_a_group_project_isolation.py"', exp_text)

        self.assertFalse(contextlib.nullcontext() is None)


class TestRound2RegressionFixes(_BaseWaveAFixture):
    def _run_execute_bus_job_capture(self, job_id: str) -> dict:
        captured: dict = {}

        def _fake_one_shot(*args, **kwargs):
            captured["args"] = args
            captured["kwargs"] = kwargs
            return {
                "proc": mock.Mock(returncode=0),
                "result_ev": {"status": "SUCCESS", "conversation_id": "cid-r2", "response": "ok"},
                "step_buffers": ["ok"],
                "stderr_tail": [],
                "aborted_reason": "",
                "timed_out": False,
                "new_cid": "cid-r2",
            }

        with (
            mock.patch.object(bridge_mod, "_current_bot_handle", return_value="bot2"),
            mock.patch.object(bridge_mod.agent_driver, "run_one_shot_session", side_effect=_fake_one_shot),
            mock.patch.object(bridge_mod, "_summarize_conv_usage", return_value={}),
            mock.patch.object(bridge_mod, "send"),
            mock.patch.object(bridge_mod, "send_rich"),
            mock.patch.object(bridge_mod, "log"),
        ):
            bridge_mod._execute_bus_job(job_id)
        return captured

    def test_f_p0_1_ro_subscope_clears_conversation_id_and_normalizes_workdir(self) -> None:
        # Case A: group switches proj_a -> proj_b; admin already synced main scope (changed=False),
        # then readonly guest hits :ro:7002 -> must update project/workdir AND clear conversation_id.
        bridge_mod.update_scope_state("-10100", project="proj_b", workdir=str(self.ws_b), conversation_id="cid-main-keep")
        bridge_mod.update_scope_state("-10100:ro:7002", project="proj_a", workdir=str(self.ws_a), conversation_id="cid-ro-old")
        bot_bus.set_group_project(-10100, "proj_b", updated_by="adm")

        invalidated: list[str] = []
        with mock.patch.object(bridge_mod, "invalidate_session", side_effect=lambda reason, scope_key=None, **kw: invalidated.append(scope_key)):
            res = bridge_mod._sync_group_project_for_scope("-10100", exec_scope_key="-10100:ro:7002")

        self.assertTrue(res["synced"])
        self.assertTrue(res["changed"])
        self.assertEqual(bridge_mod.get_scope_value("-10100:ro:7002", "project"), "proj_b")
        self.assertEqual(
            os.path.realpath(bridge_mod.get_scope_value("-10100:ro:7002", "workdir")),
            os.path.realpath(str(self.ws_b)),
        )
        self.assertIsNone(bridge_mod.get_scope_value("-10100:ro:7002", "conversation_id"))
        self.assertEqual(bridge_mod.get_scope_value("-10100", "conversation_id"), "cid-main-keep")
        self.assertIn("-10100:ro:7002", invalidated)
        self.assertNotIn("-10100", invalidated)

        # Case B: group reset to default; main already None, :ro:7002 still stale proj_b + cid.
        bridge_mod.update_scope_state("-10100", project=None, workdir=None, conversation_id=None)
        bridge_mod.update_scope_state("-10100:ro:7002", project="proj_b", workdir=str(self.ws_b), conversation_id="cid-ro-b")
        bot_bus.set_group_project(-10100, "default", updated_by="adm")
        invalidated.clear()
        with mock.patch.object(bridge_mod, "invalidate_session", side_effect=lambda reason, scope_key=None, **kw: invalidated.append(scope_key)):
            res_reset = bridge_mod._sync_group_project_for_scope("-10100", exec_scope_key="-10100:ro:7002")
        self.assertTrue(res_reset["changed"])
        self.assertIsNone(bridge_mod.get_scope_value("-10100:ro:7002", "project"))
        self.assertIsNone(bridge_mod.get_scope_value("-10100:ro:7002", "workdir"))
        self.assertIsNone(bridge_mod.get_scope_value("-10100:ro:7002", "conversation_id"))
        self.assertIn("-10100:ro:7002", invalidated)

        # Case C: unnormalized/symlinked ro_wdir pointing to same realpath as desired_wdir -> no spurious change.
        ws_b_link = self.root / "ws_b_alias"
        ws_b_link.symlink_to(self.ws_b)
        bot_bus.set_group_project(-10100, "proj_b", updated_by="adm")
        bridge_mod.update_scope_state("-10100", project="proj_b", workdir=str(self.ws_b), conversation_id="cid-m")
        bridge_mod.update_scope_state("-10100:ro:7002", project="proj_b", workdir=str(ws_b_link), conversation_id="cid-ro-same")
        res_norm = bridge_mod._sync_group_project_for_scope("-10100", exec_scope_key="-10100:ro:7002")
        self.assertFalse(res_norm["changed"])
        self.assertEqual(bridge_mod.get_scope_value("-10100:ro:7002", "conversation_id"), "cid-ro-same")

        # Case D: main group change proactively clears other existing :ro: sub-scopes in state.
        bridge_mod.update_scope_state("-10100", project="proj_a", workdir=str(self.ws_a), conversation_id="cid-m-old")
        bridge_mod.update_scope_state("-10100:ro:7003", project="proj_a", workdir=str(self.ws_a), conversation_id="cid-ro-7003")
        invalidated.clear()
        with mock.patch.object(bridge_mod, "invalidate_session", side_effect=lambda reason, scope_key=None, **kw: invalidated.append(scope_key)):
            res_main = bridge_mod._sync_group_project_for_scope("-10100")
        self.assertTrue(res_main["changed"])
        self.assertEqual(bridge_mod.get_scope_value("-10100:ro:7003", "project"), "proj_b")
        self.assertIsNone(bridge_mod.get_scope_value("-10100:ro:7003", "conversation_id"))
        self.assertIn("-10100", invalidated)
        self.assertIn("-10100:ro:7003", invalidated)

    def test_f_p1_1_execute_bus_job_syncs_stale_worker_scope_after_group_reset(self) -> None:
        # Worker Bot B holds stale local state for group -10400 pointing to proj_a / ws_a
        bridge_mod.update_scope_state("-10400", project="proj_a", workdir=str(self.ws_a), conversation_id="cid-stale-a")
        # Bot A had previously set proj_a then reset -10400 back to default
        bot_bus.set_group_project(-10400, "proj_a", updated_by="bot_a")
        bot_bus.set_group_project(-10400, "default", updated_by="bot_a")

        res = bot_bus.dispatch_assignments(
            "coord_bot",
            [{"bot": "bot2", "prompt": "run after group reset"}],
            origin_chat_id=-10400,
            origin_scope_key="-10400",
            projects_dir=str(self.projects_dir),
        )
        job_id = res["jobs"][0]["job_id"]
        # Ensure job carries empty project/workdir (reproducing QA PoC2)
        job_path = self.bus_dir / "jobs" / f"{job_id}.json"
        job_doc = json.loads(job_path.read_text(encoding="utf-8"))
        self.assertEqual(job_doc.get("project") or "", "")
        self.assertEqual(job_doc.get("workdir") or "", "")

        cap = self._run_execute_bus_job_capture(job_id)
        self.assertNotEqual(cap["kwargs"].get("project"), "proj_a")
        self.assertNotEqual(
            os.path.realpath(str(cap["kwargs"].get("workdir") or "")),
            os.path.realpath(str(self.ws_a)),
        )
        self.assertEqual(
            os.path.realpath(str(cap["kwargs"].get("workdir") or "")),
            os.path.realpath(str(self.ws_def)),
        )
        self.assertIsNone(bridge_mod.get_scope_value("-10400", "project"))
        self.assertIsNone(bridge_mod.get_scope_value("-10400", "workdir"))
        self.assertIsNone(bridge_mod.get_scope_value("-10400", "conversation_id"))

    def test_f_p1_2_group_chat_id_from_scope_no_arg(self) -> None:
        self.assertIsNone(bridge_mod._group_chat_id_from_scope())
        self.assertIsNone(bridge_mod._group_chat_id_from_scope(None))
        self.assertIsNone(bridge_mod._group_chat_id_from_scope("9001"))
        self.assertIsNone(bridge_mod._group_chat_id_from_scope("room:r1"))
        self.assertEqual(bridge_mod._group_chat_id_from_scope("-10100:42:ro:7002"), -10100)

    def test_f_p1_3_rejects_symlink_bus_dir_and_config_parent_and_uses_nofollow(self) -> None:
        # Case A: symlinked bus_dir
        real_bus = self.root / "real_bus_target"
        real_bus.mkdir(parents=True)
        real_cfg_path = real_bus / "team_config.json"
        original_payload = json.dumps({
            "version": 1,
            "bots": {"coord_bot": {"role": "coordinator"}, "bot2": {"role": "worker"}},
            "group_projects": {"-10100": "proj_a"},
        })
        real_cfg_path.write_text(original_payload, encoding="utf-8")
        sym_bus = self.root / "sym_bus"
        sym_bus.symlink_to(real_bus)

        with (
            mock.patch.object(bot_bus, "BUS_DIR", str(sym_bus)),
            mock.patch.object(bot_bus, "CONFIG_FILE", str(sym_bus / "team_config.json")),
            mock.patch.object(bot_bus, "ROSTER_FILE", str(sym_bus / "roster.json")),
            mock.patch.object(bot_bus, "JOBS_DIR", str(sym_bus / "jobs")),
            mock.patch.object(bot_bus, "INBOX_DIR", str(sym_bus / "inbox")),
            mock.patch.object(bot_bus, "LOCK_FILE", str(sym_bus / "bus.lock")),
        ):
            with self.assertRaises(ValueError):
                bot_bus.get_group_project(-10100)
            with self.assertRaises(ValueError):
                bot_bus.set_group_project(-10100, "proj_b")
            with self.assertRaises(ValueError):
                bot_bus.dispatch_assignments(
                    "coord_bot",
                    [{"bot": "bot2", "prompt": "should fail"}],
                    origin_chat_id=-10100,
                    origin_scope_key="-10100",
                    projects_dir=str(self.projects_dir),
                )
        self.assertEqual(real_cfg_path.read_text(encoding="utf-8"), original_payload)

        # Case B: real bus_dir, symlinked parent directory for team_config.json
        real_cfg_dir = self.root / "real_cfg_parent"
        real_cfg_dir.mkdir(parents=True)
        real_parent_cfg = real_cfg_dir / "team_config.json"
        real_parent_cfg.write_text(original_payload, encoding="utf-8")
        sym_cfg_dir = self.root / "sym_cfg_parent"
        sym_cfg_dir.symlink_to(real_cfg_dir)

        with mock.patch.object(bot_bus, "CONFIG_FILE", str(sym_cfg_dir / "team_config.json")):
            with self.assertRaises(ValueError):
                bot_bus.get_group_project(-10100)
            with self.assertRaises(ValueError):
                bot_bus.set_group_project(-10100, "proj_b")
            with self.assertRaises(ValueError):
                bot_bus.dispatch_assignments(
                    "coord_bot",
                    [{"bot": "bot2", "prompt": "should fail"}],
                    origin_chat_id=-10100,
                    origin_scope_key="-10100",
                    projects_dir=str(self.projects_dir),
                )
        self.assertEqual(real_parent_cfg.read_text(encoding="utf-8"), original_payload)

        # Case C: symlinked team_config.json fails _load_team_config_unlocked() and dispatch_assignments
        cfg_link = self.bus_dir / "team_config.json"
        cfg_link.unlink()
        cfg_link.symlink_to(real_cfg_path)
        with self.assertRaises(ValueError):
            bot_bus._load_team_config_unlocked()
        with self.assertRaises(ValueError):
            bot_bus.dispatch_assignments(
                "coord_bot",
                [{"bot": "bot2", "prompt": "should fail"}],
                origin_chat_id=-10100,
                origin_scope_key="-10100",
                projects_dir=str(self.projects_dir),
            )

        # Case D: O_NOFOLLOW is actually passed to os.open even if _reject_symlink_config_file is bypassed
        real_open = os.open
        seen_flags: list[int] = []

        def _spy_open(path, flags, *args, **kwargs):
            if str(path).endswith("team_config.json"):
                seen_flags.append(flags)
            return real_open(path, flags, *args, **kwargs)

        with (
            mock.patch.object(bot_bus, "_reject_symlink_config_file", return_value=None),
            mock.patch.object(bot_bus.os, "open", side_effect=_spy_open),
        ):
            with self.assertRaises(ValueError):
                bot_bus._load_team_config_unlocked()
        self.assertTrue(seen_flags)
        if hasattr(os, "O_NOFOLLOW"):
            self.assertTrue(seen_flags[0] & os.O_NOFOLLOW)

    def test_f_p2_1_group_status_and_busy_mask_virtual_scopes(self) -> None:
        for vsk in ("room:r1", "team_mirror:team_a:1", "web:s1"):
            with bridge_mod.session_lock:
                orig_tr = bridge_mod.turn_running
                orig_trs = bridge_mod.turn_running_scope
                orig_trc = bridge_mod.turn_running_chat
                orig_job = bridge_mod._active_bus_job_id
                bridge_mod.turn_running = True
                bridge_mod.turn_running_scope = vsk
                bridge_mod.turn_running_chat = -10100
                bridge_mod._active_bus_job_id = ""
            try:
                busy, desc, _pending = bridge_mod._describe_active_busy_task()
                self.assertTrue(busy)
                self.assertEqual(desc, "后台私聊任务（已隔离上下文）", msg=vsk)
                self.assertNotIn(vsk, desc)

                sent_msgs: list[str] = []
                with mock.patch.object(bridge_mod, "send", side_effect=lambda cid, text, **kw: sent_msgs.append(str(text))):
                    bridge_mod.cmd_status(-10100, scope_key="-10100")
                joined = "\n".join(sent_msgs)
                self.assertIn("其他私聊任务（已隔离上下文）", joined, msg=vsk)
                self.assertNotIn(vsk, joined, msg=vsk)
            finally:
                with bridge_mod.session_lock:
                    bridge_mod.turn_running = orig_tr
                    bridge_mod.turn_running_scope = orig_trs
                    bridge_mod.turn_running_chat = orig_trc
                    bridge_mod._active_bus_job_id = orig_job


if __name__ == "__main__":
    unittest.main()

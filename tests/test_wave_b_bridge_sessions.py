#!/usr/bin/env python3
"""Wave B (Prod-Release) unit & adversarial tests: AGY-style parent/child session lineage (SC1-SC6)."""

from __future__ import annotations

import concurrent.futures
import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"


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
    existing = sys.modules.get("bridge")
    if existing is not None and hasattr(existing, "_BRIDGE_HOST") and hasattr(existing, "_execute_bus_job"):
        return existing
    cached = sys.modules.get("_wave_b_bridge_main")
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
    spec = importlib.util.spec_from_file_location("_wave_b_bridge_main", str(BRIDGE_DIR / "bridge.py"))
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
        os.environ.setdefault("TG_BOT_TOKEN", "123456:DUMMY_TEST_TOKEN_FOR_WAVE_B")
        os.environ.setdefault("AGY_TG_ALLOWED_CHATS", "-20100,-20200,9002")
        spec.loader.exec_module(mod)
        sys.modules["_wave_b_bridge_main"] = mod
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
    while _SAVED_SINGLETON_HOSTS:
        mod, prev_host = _SAVED_SINGLETON_HOSTS.pop()
        if prev_host is not None and hasattr(mod, "bind_host"):
            mod.bind_host(prev_host)


action_approval = _load_bridge_submodule("action_approval")
bot_bus = _load_bridge_submodule("bot_bus")
bot_bus_mcp = _load_bridge_submodule("bot_bus_mcp")
bot_profiles = _load_bridge_submodule("bot_profiles")
studio_ipc = _load_bridge_submodule("studio_ipc")


class TestWaveBBridgeSessions(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wave_b_bridge_")
        self.root = Path(self._td.name)
        self.bus_dir = self.root / "bus"
        self.bus_dir.mkdir(parents=True)
        self.projects_dir = self.root / "projects"
        self.projects_dir.mkdir(parents=True)
        self.proj_a_dir = self.root / "ws-proj-a"
        self.proj_b_dir = self.root / "ws-proj-b"
        self.proj_a_dir.mkdir(parents=True)
        self.proj_b_dir.mkdir(parents=True)
        self.state_file = self.root / "bridge-state.json"

        self.projects_list = [
            {"id": "projA", "name": "projA", "workdir": str(self.proj_a_dir), "repo_url": ""},
            {"id": "projB", "name": "projB", "workdir": str(self.proj_b_dir), "repo_url": ""},
            {"id": "default-cli-project", "name": "CLI Project", "workdir": str(self.root), "repo_url": ""},
        ]
        for p in self.projects_list:
            (self.projects_dir / f"{p['id']}.json").write_text(
                json.dumps({
                    "id": p["id"],
                    "name": p["name"],
                    "projectResources": {"resources": [{"folderUri": f"file://{p['workdir']}"}]},
                }),
                encoding="utf-8",
            )

        self.group_id = -20100
        self.dm_user_id = 9002
        (self.bus_dir / "team_config.json").write_text(
            json.dumps({
                "bots": {
                    "alpha_coord": {"role": "coordinator"},
                    "beta_worker": {"role": "worker"},
                },
                "group_projects": {},
            }),
            encoding="utf-8",
        )
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "AGY_BOT_BUS_DIR": str(self.bus_dir),
                "AGY_BOT_HANDLE": "alpha_coord",
                "AGY_BOT_BUS_ROLE": "coordinator",
                "AGY_PROJECTS_DIR": str(self.projects_dir),
                "AGY_STRICT_CONFIG_FINGERPRINT": "1",
            },
            clear=False,
        )
        self._env_patch.start()

        # Register both bots online for dispatch tests
        bot_bus.heartbeat_bot({"handle": "alpha_coord", "role": "coordinator", "status": "idle", "pid": os.getpid()})
        bot_bus.heartbeat_bot({"handle": "beta_worker", "role": "worker", "status": "idle", "pid": os.getpid()})

        self.br = _load_bridge_main_module()
        self._orig_state = json.loads(json.dumps(self.br.state))
        self._orig_state_file = self.br.STATE_FILE
        self._orig_bus_dir = self.br._effective_bus_dir
        self._orig_projects_dir = self.br.PROJECTS_DIR
        self._orig_workdir = self.br.WORKDIR
        self._orig_bot_handle = self.br._current_bot_handle
        self._orig_list_projects = self.br.list_agy_projects
        self._orig_save_state = self.br.save_state
        self._orig_invalidate = self.br.invalidate_session
        self._orig_send = self.br.send

        self.saved_count = 0
        self.sent_msgs: list[str] = []
        self.br.STATE_FILE = str(self.state_file)
        self.br.PROJECTS_DIR = str(self.projects_dir)
        self.br.WORKDIR = str(self.root)
        self.br._effective_bus_dir = lambda: str(self.bus_dir)
        self.br._current_bot_handle = lambda: "alpha_coord"
        self.br.list_agy_projects = lambda include_git_remote=True: list(self.projects_list)
        self.br.save_state = self._fake_save_state
        self.br.invalidate_session = lambda *a, **kw: None
        self.br.send = lambda cid, text, **kw: self.sent_msgs.append(str(text))
        self.br.state = {
            "conversation_id": None,
            "project": None,
            "workdir": None,
            "primary_scope": str(self.dm_user_id),
            "scopes": {},
        }

    def tearDown(self) -> None:
        self.br.STATE_FILE = self._orig_state_file
        self.br.PROJECTS_DIR = self._orig_projects_dir
        self.br.WORKDIR = self._orig_workdir
        self.br._effective_bus_dir = self._orig_bus_dir
        self.br._current_bot_handle = self._orig_bot_handle
        self.br.list_agy_projects = self._orig_list_projects
        self.br.save_state = self._orig_save_state
        self.br.invalidate_session = self._orig_invalidate
        self.br.send = self._orig_send
        self.br.state = self._orig_state
        self._env_patch.stop()
        self._td.cleanup()

    def _fake_save_state(self) -> None:
        self.saved_count += 1
        self.state_file.write_text(json.dumps(self.br.state), encoding="utf-8")

    # ------------------------------------------------------------------ SC1
    def test_sc1_roundtrip_switch_and_sync_restore_per_project_cids(self) -> None:
        """SC1: A -> B -> A roundtrip via _switch_project and _sync_group_project_for_scope restores CIDs."""
        gk = str(self.group_id)
        cid_a = "conv-proj-a-0001"
        cid_b = "conv-proj-b-0002"
        with self.br.state_lock:
            sc = self.br._ensure_scope_locked(gk)
            sc["project"] = "projA"
            sc["workdir"] = str(self.proj_a_dir)
            sc["conversation_id"] = cid_a

        # Active _switch_project: A -> B -> A
        ok, info_b = self.br._switch_project("projB", scope_key=gk, updated_by="alpha_coord")
        self.assertTrue(ok)
        self.assertIsNone(info_b["conversation_id"])
        with self.br.state_lock:
            sc = self.br._ensure_scope_locked(gk)
            self.assertEqual(sc["project_conversations"]["projA"], cid_a)
            sc["conversation_id"] = cid_b

        ok, info_a = self.br._switch_project("projA", scope_key=gk, updated_by="alpha_coord")
        self.assertTrue(ok)
        self.assertEqual(info_a["conversation_id"], cid_a)
        with self.br.state_lock:
            sc = self.br._ensure_scope_locked(gk)
            self.assertEqual(sc["conversation_id"], cid_a)
            self.assertEqual(sc["project_conversations"]["projB"], cid_b)

        # Cross-bot _sync_group_project_for_scope: A -> B -> A
        bot_bus.set_group_project(self.group_id, "projB", updated_by="beta_worker")
        res_sync_b = self.br._sync_group_project_for_scope(gk)
        self.assertTrue(res_sync_b["changed"])
        self.assertEqual(self.br.get_scope_value(gk, "conversation_id"), cid_b)
        self.assertEqual(self.br.get_scope_value(gk, "project_conversations")["projA"], cid_a)

        bot_bus.set_group_project(self.group_id, "projA", updated_by="beta_worker")
        res_sync_a = self.br._sync_group_project_for_scope(gk)
        self.assertTrue(res_sync_a["changed"])
        self.assertEqual(self.br.get_scope_value(gk, "conversation_id"), cid_a)
        self.assertEqual(self.br.get_scope_value(gk, "project_conversations")["projB"], cid_b)

    def test_sc1_dirty_persisted_project_conversations_sanitized_and_bounded(self) -> None:
        """SC1: Dirty types, invalid keys/CIDs, and >64 entries are dropped/bounded cleanly."""
        self.assertEqual(self.br._sanitize_project_conversations(["not", "a", "dict"]), {})
        self.assertEqual(self.br._sanitize_project_conversations("corrupt"), {})
        dirty = {
            "../etc": "conv-valid-0001",
            "__proto__": "conv-valid-0002",
            "projBad1": "../etc/passwd",
            "projBad2": "",
            "projBad3": "a" * 100,
            "projBad4": 12345,
        }
        for i in range(70):
            dirty[f"proj-{i:02d}"] = f"conv-item-{i:04d}"
        cleaned = self.br._sanitize_project_conversations(dirty)
        self.assertEqual(len(cleaned), 64)
        self.assertNotIn("../etc", cleaned)
        self.assertNotIn("__proto__", cleaned)
        self.assertNotIn("projBad1", cleaned)
        self.assertNotIn("projBad2", cleaned)
        self.assertNotIn("projBad3", cleaned)
        self.assertNotIn("projBad4", cleaned)
        # Oldest dropped, most recent kept
        self.assertNotIn("proj-00", cleaned)
        self.assertIn("proj-69", cleaned)

        # Verify _ensure_scope_locked resets non-dict project_conversations on existing scope
        with self.br.state_lock:
            self.br.state["scopes"]["bad-scope"] = {"project_conversations": "broken"}
            sc = self.br._ensure_scope_locked("bad-scope")
            self.assertEqual(sc["project_conversations"], {})

    # ------------------------------------------------------------------ SC2
    def test_sc2_ro_guest_never_inherits_and_claimed_cids_block_collision(self) -> None:
        """SC2: `:ro:<uid>` never inherits admin project_conversations; claimed_cids blocks reuse."""
        gk = str(self.group_id)
        ro_key = f"{gk}:ro:555"
        other_scope = str(self.dm_user_id)
        cid_admin = "conv-admin-a-001"
        cid_ro_own = "conv-guest-b-002"
        with self.br.state_lock:
            sc_admin = self.br._ensure_scope_locked(gk)
            sc_admin["project"] = "projA"
            sc_admin["workdir"] = str(self.proj_a_dir)
            sc_admin["conversation_id"] = cid_admin
            sc_admin["project_conversations"]["projA"] = cid_admin
            # Create :ro: child scope AFTER admin already populated project_conversations
            sc_ro = self.br._ensure_scope_locked(ro_key)
            self.assertEqual(sc_ro["project_conversations"], {})
            self.assertIsNone(sc_ro["conversation_id"])
            sc_ro["project"] = "projB"
            sc_ro["workdir"] = str(self.proj_b_dir)
            sc_ro["conversation_id"] = cid_ro_own
            # Attempted collision: put admin's CID in another scope's project_conversations
            sc_dm = self.br._ensure_scope_locked(other_scope)
            sc_dm["project"] = "projB"
            sc_dm["workdir"] = str(self.proj_b_dir)
            sc_dm["project_conversations"]["projA"] = cid_admin

        # Cross-bot sync on group: admin keeps cid_admin? When switching to projB then back to projA,
        # admin's cid_admin is stored in DM's project_conversations too, so claimed_cids blocks collision.
        ok, info_dm = self.br._switch_project("projA", scope_key=other_scope, updated_by="alpha_coord")
        self.assertTrue(ok)
        self.assertNotEqual(info_dm["conversation_id"], cid_admin)
        self.assertIsNone(info_dm["conversation_id"])

        # Switch group to projB: ro_key must NOT inherit admin's projA/projB mapping
        bot_bus.set_group_project(self.group_id, "projB", updated_by="beta_worker")
        self.br._sync_group_project_for_scope(gk, exec_scope_key=ro_key)
        with self.br.state_lock:
            self.assertNotEqual(self.br._ensure_scope_locked(ro_key)["conversation_id"], cid_admin)
            self.assertEqual(
                self.br._ensure_scope_locked(ro_key)["project_conversations"].get("projB"),
                cid_ro_own,
            )

    # ------------------------------------------------------------------ SC3
    def test_sc3_new_reset_action_new_and_zero_step_rollback_clear_only_active_project(self) -> None:
        """SC3: /new, /reset, action:new, and 0-step rollback clear only active project."""
        gk = str(self.dm_user_id)
        cid_a = "conv-reset-a-001"
        cid_b = "conv-reset-b-002"
        cid_fail = "conv-fail-t1-003"

        def _seed():
            with self.br.state_lock:
                sc = self.br._ensure_scope_locked(gk)
                sc["project"] = "projA"
                sc["workdir"] = str(self.proj_a_dir)
                sc["conversation_id"] = cid_a
                sc["project_conversations"] = {"projA": cid_a, "projB": cid_b}

        # 1. /new & /reset shared helper
        _seed()
        self.br._reset_active_scope_conversation(gk, "cmd_new")
        with self.br.state_lock:
            sc = self.br._ensure_scope_locked(gk)
            self.assertIsNone(sc["conversation_id"])
            self.assertNotIn("projA", sc["project_conversations"])
            self.assertEqual(sc["project_conversations"].get("projB"), cid_b)
        # Switch A -> B -> A must not resurrect cid_a
        self.br._switch_project("projB", scope_key=gk)
        self.assertEqual(self.br.get_scope_value(gk, "conversation_id"), cid_b)
        self.br._switch_project("projA", scope_key=gk)
        self.assertIsNone(self.br.get_scope_value(gk, "conversation_id"))

        # 2. Zero-step rollback clears ONLY newly allocated failing CID
        _seed()
        with self.br.state_lock:
            sc = self.br._ensure_scope_locked(gk)
            # Rolling back a different failing CID must NOT wipe existing cid_a
            self.assertFalse(self.br._rollback_failed_new_conv_locked(sc, cid_fail))
            self.assertEqual(sc["conversation_id"], cid_a)
            self.assertEqual(sc["project_conversations"]["projA"], cid_a)
            self.assertEqual(sc["project_conversations"]["projB"], cid_b)
            # Simulate brand-new Turn 1 init assigned cid_fail on projA
            sc["conversation_id"] = cid_fail
            sc["project_conversations"]["projA"] = cid_fail
            self.assertTrue(self.br._rollback_failed_new_conv_locked(sc, cid_fail))
            self.assertIsNone(sc["conversation_id"])
            self.assertNotIn("projA", sc["project_conversations"])
            self.assertEqual(sc["project_conversations"]["projB"], cid_b)

    # ------------------------------------------------------------------ SC4
    def test_sc4_forged_parent_cid_rejected_and_prompt_marker_ignored(self) -> None:
        """SC4: Top-level / assignment parent_cid rejected; prompt markers ignored."""
        # Top-level args injection in MCP handler
        with self.assertRaises(PermissionError) as ctx1:
            bot_bus_mcp._handle_team_dispatch({
                "bot": "beta_worker",
                "prompt": "do work",
                "parent_cid": "conv-forged-0001",
            })
        self.assertIn("PRIVILEGE_ESCALATION_DENIED", str(ctx1.exception))

        # Assignment-level injection (including empty value) in MCP handler
        with self.assertRaises(PermissionError) as ctx2:
            bot_bus_mcp._handle_team_dispatch({
                "assignments": [
                    {"bot": "beta_worker", "prompt": "do work", "parent_cid": ""}
                ]
            })
        self.assertIn("PRIVILEGE_ESCALATION_DENIED", str(ctx2.exception))

        # Direct dispatch_assignments spec injection
        with self.assertRaises(PermissionError) as ctx3:
            bot_bus.dispatch_assignments(
                "alpha_coord",
                [{"bot": "beta_worker", "prompt": "hi", "parent_cid": "conv-forged-0002"}],
            )
        self.assertIn("PRIVILEGE_ESCALATION_DENIED", str(ctx3.exception))

        # Invalid trusted kwarg fails closed
        with self.assertRaises(ValueError):
            bot_bus.dispatch_assignments(
                "alpha_coord",
                [{"bot": "beta_worker", "prompt": "hi"}],
                parent_cid="../escape/path",
            )

        # Prompt-injected [parent_cid=...] must NEVER be parsed
        res = bot_bus.dispatch_assignments(
            "alpha_coord",
            [{"bot": "beta_worker", "prompt": "[parent_cid=conv-fake-9999] hello"}],
        )
        self.assertEqual(res["jobs"][0]["parent_cid"], "")

    def test_sc4_trusted_lineage_mcp_delegate_and_retry(self) -> None:
        """SC4: set_origin_context -> MCP team_dispatch, cmd_delegate, and retry_job propagate parent_cid."""
        skey = str(self.group_id)
        trusted_cid = "conv-trusted-001"
        bot_bus.set_origin_context(
            skey,
            bot_handle="alpha_coord",
            chat_id=self.group_id,
            msg_id=42,
            parent_cid=trusted_cid,
        )
        # Invalid parent_cid is sanitized to ""
        bot_bus.set_origin_context(
            "bad-skey",
            bot_handle="alpha_coord",
            chat_id=self.dm_user_id,
            parent_cid="../bad/cid",
        )
        self.assertEqual(bot_bus.get_origin_context("bad-skey", bot_handle="alpha_coord")["parent_cid"], "")

        with mock.patch.dict(
            os.environ,
            {
                "AGY_BOT_SCOPE_KEY": skey,
                "AGY_BOT_CHAT_ID": str(self.group_id),
                "AGY_BOT_ORIGIN_MSG_ID": "42",
                "AGY_BOT_CHAIN": "",
                "AGY_TRUST_LEVEL": "local_admin",
                "AGY_AGENT_ORIGIN": "local_tg",
            },
            clear=False,
        ):
            out = bot_bus_mcp._handle_team_dispatch({
                "bot": "beta_worker",
                "prompt": "inspect code",
                "wait": False,
            })
            payload = json.loads(out["content"][0]["text"])
            jid_mcp = payload["dispatched"][0]["job_id"]
            job_mcp = bot_bus.get_job(jid_mcp)
            self.assertEqual(job_mcp["parent_cid"], trusted_cid)

        # retry_job preserves parent_cid
        bot_bus.update_job(jid_mcp, status="running")
        bot_bus.update_job(jid_mcp, status="error", error="boom")
        retried = bot_bus.retry_job(jid_mcp, requester_bot="alpha_coord")
        self.assertEqual(retried["parent_cid"], trusted_cid)

        # cmd_delegate passes scope's active conversation_id as trusted parent_cid
        with self.br.state_lock:
            sc = self.br._ensure_scope_locked(skey)
            sc["conversation_id"] = "conv-delegate-01"
        captured_jobs: list[dict] = []
        orig_dispatch = bot_bus.dispatch_assignments

        def _spy_dispatch(*args, **kwargs):
            r = orig_dispatch(*args, **kwargs)
            captured_jobs.extend(r["jobs"])
            return r

        with mock.patch.object(bot_bus, "dispatch_assignments", side_effect=_spy_dispatch), \
             mock.patch.object(bot_bus, "wait_for_jobs", return_value=([], True)):
            self.br.cmd_delegate(self.group_id, "@" + "beta_worker quick task", scope_key=skey, origin_msg_id=77)
        self.assertEqual(len(captured_jobs), 1)
        self.assertEqual(captured_jobs[0]["parent_cid"], "conv-delegate-01")

    def test_sc4_run_agy_and_execute_bus_job_lineage_hooks(self) -> None:
        """SC4: run_agy sets origin_context AFTER project sync and refreshes on init; bus job records worker_cid."""
        br_src = (BRIDGE_DIR / "bridge.py").read_text(encoding="utf-8")
        # Confirm ordering in run_agy: _sync_group_project_for_scope appears before set_origin_context(..., parent_cid=(conv or ""))
        idx_sync = br_src.index("_sync_group_project_for_scope(skey, exec_scope_key=exec_skey)")
        idx_origin = br_src.index("parent_cid=(conv or \"\")")
        self.assertLess(idx_sync, idx_origin)
        # Confirm init event refreshes origin context with newly learned cid
        self.assertIn("parent_cid=cid,", br_src)
        # Confirm _execute_bus_job init updates worker_cid and passes parent_cid/job_id to origin registry
        self.assertIn("bot_bus.update_job(job_id, worker_cid=str(cid))", br_src)
        self.assertIn("parent_cid=job_parent_cid,", br_src)
        self.assertIn("job_id=job_id,", br_src)

    # ------------------------------------------------------------------ SC5
    def test_sc5_action_approval_fingerprint_and_wave_a_compatibility(self) -> None:
        """SC5: parent_cid excluded from CONFIG_FINGERPRINT_FIELDS; strict mismatch & Wave A intact."""
        self.assertNotIn("parent_cid", action_approval.CONFIG_FINGERPRINT_FIELDS)

        # Legacy job (without parent_cid field at all) passes strict verification
        legacy_job = {
            "job_id": "job-legacy-01",
            "target_bot": "beta_worker",
            "workdir": str(self.proj_a_dir),
            "project": "projA",
            "mode": "auto",
            "trust_level": "local_admin",
            "retryable": True,
        }
        fp_info = action_approval.build_config_fingerprint_meta(legacy_job)
        legacy_job.update(fp_info)
        res_legacy = bot_bus.verify_job_config_fingerprint(legacy_job)
        self.assertTrue(res_legacy["ok"])

        # Adding/changing parent_cid on a job preserves fingerprint validity
        new_job = dict(legacy_job)
        new_job["parent_cid"] = "conv-parent-0001"
        res_new = bot_bus.verify_job_config_fingerprint(new_job)
        self.assertTrue(res_new["ok"])

        # Tampering workdir or mode still fails closed with CONFIG_FINGERPRINT_MISMATCH
        bad_wdir = dict(new_job)
        bad_wdir["workdir"] = str(self.proj_b_dir)
        with self.assertRaises(action_approval.ApprovalError) as ctx_w:
            bot_bus.verify_job_config_fingerprint(bad_wdir)
        self.assertEqual(ctx_w.exception.error_code, "CONFIG_FINGERPRINT_MISMATCH")

        bad_mode = dict(new_job)
        bad_mode["mode"] = "yolo"
        with self.assertRaises(action_approval.ApprovalError) as ctx_m:
            bot_bus.verify_job_config_fingerprint(bad_mode)
        self.assertEqual(ctx_m.exception.error_code, "CONFIG_FINGERPRINT_MISMATCH")

        # Wave A group_projects inheritance still works and DM dispatch stays clean
        bot_bus.set_group_project(self.group_id, "projA", updated_by="alpha_coord")
        grp_res = bot_bus.dispatch_assignments(
            "alpha_coord",
            [{"bot": "beta_worker", "prompt": "group work"}],
            origin_scope_key=str(self.group_id),
            origin_chat_id=self.group_id,
            parent_cid="conv-parent-0001",
            projects_dir=str(self.projects_dir),
        )
        self.assertEqual(grp_res["jobs"][0]["project"], "projA")
        self.assertEqual(grp_res["jobs"][0]["parent_cid"], "conv-parent-0001")

        dm_res = bot_bus.dispatch_assignments(
            "alpha_coord",
            [{"bot": "beta_worker", "prompt": "dm work"}],
            origin_scope_key=str(self.dm_user_id),
            origin_chat_id=self.dm_user_id,
            parent_cid="conv-dm-00000001",
            projects_dir=str(self.projects_dir),
        )
        self.assertEqual(dm_res["jobs"][0]["project"], "")
        self.assertEqual(dm_res["jobs"][0]["parent_cid"], "conv-dm-00000001")

    # ------------------------------------------------------------------ SC6
    def test_sc6_session_origins_symlink_fail_closed_and_concurrency(self) -> None:
        """SC6: Symlink refusal, control/traversal filtering, and concurrent write integrity."""
        decoy = self.root / "decoy.txt"
        decoy.write_text("KEEP_INTACT", encoding="utf-8")

        # 1. Symlink session_origins.json fails closed
        sym_bus = self.root / "bus-sym-file"
        sym_bus.mkdir(parents=True)
        (sym_bus / "session_origins.json").symlink_to(decoy)
        with self.assertRaises(PermissionError):
            bot_profiles.register_session_origin(
                "conv-child-00001",
                parent_cid="conv-parent-0001",
                job_id="job-0001",
                bus_dir=sym_bus,
            )
        self.assertEqual(decoy.read_text(encoding="utf-8"), "KEEP_INTACT")

        # 2. Symlink .session_origins.json.lock fails closed
        sym_lock_bus = self.root / "bus-sym-lock"
        sym_lock_bus.mkdir(parents=True)
        (sym_lock_bus / ".session_origins.json.lock").symlink_to(decoy)
        with self.assertRaises(PermissionError):
            bot_profiles.register_session_origin(
                "conv-child-00002",
                parent_cid="conv-parent-0002",
                job_id="job-0002",
                bus_dir=sym_lock_bus,
            )
        self.assertEqual(decoy.read_text(encoding="utf-8"), "KEEP_INTACT")

        # 3. Path traversal / control chars / self-loop filtered out
        clean_bus = self.root / "bus-clean"
        clean_bus.mkdir(parents=True)
        self.assertTrue(
            bot_profiles.register_session_origin(
                "conv-child-bad-1",
                parent_cid="../etc/passwd",
                job_id="job/../bad\n1",
                bus_dir=clean_bus,
            )
        )
        ent = bot_profiles.list_session_origins(bus_dir=clean_bus)["conv-child-bad-1"]
        self.assertNotIn("parent_cid", ent)
        self.assertNotIn("job_id", ent)

        # Self-loop parent_cid == cid filtered out
        self.assertTrue(
            bot_profiles.register_session_origin(
                "conv-self-000001",
                parent_cid="conv-self-000001",
                job_id="job-self-01",
                bus_dir=clean_bus,
            )
        )
        ent_self = bot_profiles.list_session_origins(bus_dir=clean_bus)["conv-self-000001"]
        self.assertNotIn("parent_cid", ent_self)
        self.assertEqual(ent_self["job_id"], "job-self-01")

        # 4. Concurrent multi-thread writes preserve all entries with valid JSON
        def _write_one(i: int) -> bool:
            return bot_profiles.register_session_origin(
                f"conv-conc-{i:05d}",
                bot_handle="alpha_coord",
                source="bus",
                session_kind="bus_job",
                parent_cid="conv-parent-conc",
                job_id=f"job-conc-{i:04d}",
                bus_dir=clean_bus,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            results = list(ex.map(_write_one, range(24)))
        self.assertTrue(all(results))
        origins = bot_profiles.list_session_origins(bus_dir=clean_bus)
        for i in range(24):
            e = origins[f"conv-conc-{i:05d}"]
            self.assertEqual(e["parent_cid"], "conv-parent-conc")
            self.assertEqual(e["job_id"], f"job-conc-{i:04d}")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Unit & integration tests for `bridge/agent_driver.py` pluggable Driver contract (C2, C3)."""

from __future__ import annotations

import ast
import collections
import importlib
import json
import os
import queue
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import agent_driver  # noqa: E402


def _load_isolated_bridge(tmp: str):
    env_patch = {
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_QUEUE_FILE": os.path.join(tmp, "state.json.queue.json"),
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "111,-1001234567890",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_BOT_TOKEN": "123456789:EXAMPLE_AGENT_DRIVER_TEST_TOKEN_01",
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_STUDIO_IPC_DISABLE": "1",
        "AGY_TG_BOT_MODEL": "",
        "AGY_TG_BOT_EFFORT": "",
        "AGY_MODEL": "",
        "AGY_EFFORT": "",
        "AGY_AGENT_DRIVER": "",
    }
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(bot_bus)
        importlib.reload(bridge)
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        return bridge


class _FakeSession(agent_driver.AgentSession):
    """Pure in-memory AgentSession (no `.proc`, no external CLI binary) for C3 verification."""

    def __init__(
        self,
        conv,
        mode,
        model,
        effort,
        *,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
        driver_name="fake",
        capabilities=None,
        turn_scripts=None,
        exit_code_on_close=0,
    ):
        caps = capabilities or agent_driver.DriverCapabilities(
            engine_name=driver_name,
            supports_compact=False,
            supports_resume=True,
            supports_stream_json=True,
            supports_permission_modes=True,
            supports_native_tools=True,
        )
        self._init_common_state(
            conv,
            mode,
            model,
            effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=readonly,
            untrusted=untrusted,
            is_worktree=is_worktree,
            driver_name=driver_name,
            capabilities=caps,
        )
        self._scripts = collections.deque(turn_scripts or [])
        self._q: queue.Queue = queue.Queue()
        self._alive = True
        self._exit_code = None
        self._exit_code_on_close = exit_code_on_close
        self.prompts_received: list[tuple[str, bool]] = []
        self.close_calls: list[bool] = []
        self.stderr_text = ""

    @property
    def exit_code(self):
        return self._exit_code

    def is_alive(self) -> bool:
        return self._alive

    def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
        self.prompts_received.append((prompt, raw_slash))
        self.last_used = time.time()
        script = self._scripts.popleft() if self._scripts else []
        for ev in script:
            if ev.get("event") == "__set_exit__":
                self._exit_code = ev.get("code")
                self._alive = False
                continue
            if ev.get("event") == "__sleep__":
                time.sleep(float(ev.get("sec", 0.01)))
                continue
            self._q.put(ev)

    def next_event(self, timeout: float = 0.25):
        if self._pushback:
            return self._pushback.popleft()
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_stderr_text(self) -> str:
        return self.stderr_text

    def close(self, force: bool = False, term_timeout=None) -> None:
        self.close_calls.append(bool(force))
        self._alive = False
        if self._exit_code is None:
            self._exit_code = -15 if force else self._exit_code_on_close
        self._q.put({"event": "__eof__"})


class _FakeDriver(agent_driver.AgentDriver):
    """Pure in-memory pluggable AgentDriver for end-to-end bridge tests."""

    def __init__(self, name="fake", *, supports_compact=False, script_factory=None):
        self.name = name
        self.capabilities = agent_driver.DriverCapabilities(
            engine_name=name,
            supports_compact=supports_compact,
            supports_resume=True,
            supports_stream_json=True,
            supports_permission_modes=True,
            supports_native_tools=True,
        )
        self._script_factory = script_factory
        self.spawned: list[_FakeSession] = []

    def spawn_session(
        self,
        conv,
        mode,
        model,
        effort,
        *,
        project=None,
        workdir=None,
        scope_key=None,
        readonly=False,
        untrusted=False,
        is_worktree=False,
    ):
        scripts = self._script_factory() if callable(self._script_factory) else []
        sess = _FakeSession(
            conv,
            mode,
            model,
            effort,
            project=project,
            workdir=workdir,
            scope_key=scope_key,
            readonly=readonly,
            untrusted=untrusted,
            is_worktree=is_worktree,
            driver_name=self.name,
            capabilities=self.capabilities,
            turn_scripts=scripts,
        )
        self.spawned.append(sess)
        return sess


class TestAgentDriverSecurityBoundary(unittest.TestCase):
    """C2: Shared security invariants enforced at `AgentSession` / `SessionSecurityContext` layer."""

    def test_readonly_forces_safe_downgrade_and_env_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            sec_ro = agent_driver.build_session_security_context(
                "auto", scope_key="111", readonly=True, untrusted=False, host=bridge
            )
            self.assertTrue(sec_ro.readonly)
            self.assertTrue(sec_ro.untrusted)
            self.assertEqual(sec_ro.effective_mode, "safe")
            self.assertFalse(sec_ro.allow_skip_permissions)
            self.assertFalse(sec_ro.bus_enable)
            self.assertEqual(sec_ro.rbac_role, "readonly")

            env = agent_driver.build_base_session_env(
                sec_ro, scope_key="111", base_env={"PATH": "/usr/bin"}, apply_agy_auto_update=True, host=bridge
            )
            self.assertEqual(env.get("AGY_RBAC_ROLE"), "readonly")
            self.assertEqual(env.get("AGY_BOT_BUS_ENABLE"), "0")
            self.assertEqual(env.get("AGY_INTERNAL_OBSERVER"), "1")
            self.assertEqual(env.get("AGY_UNTRUSTED_SESSION"), "1")
            self.assertEqual(env.get("AGY_MEMORY_READONLY"), "1")
            self.assertEqual(env.get("AGY_CLI_DISABLE_AUTO_UPDATE"), "1")
            self.assertIn("AGY_BOT_HANDLE", env)

            # Readonly CLI arg guard fails closed on ALL single-token and two-token multi-engine bypass PoCs
            bypass_pocs = [
                # 13 QA Round 1 multi-engine PoCs
                ["claude", "--dangerously-skip-permissions"],
                ["claude", "--allow-dangerously-skip-permissions"],
                ["claude", "--permission-mode", "bypassPermissions"],
                ["claude", "--permission-mode=bypassPermissions"],
                ["claude", "--permission-mode", "dontAsk"],
                ["claude", "--permission-mode", "acceptEdits"],
                ["codex", "--dangerously-bypass-approvals-and-sandbox"],
                ["codex", "--full-auto"],
                ["codex", "--ask-for-approval", "never"],
                ["codex", "-a", "never"],
                ["codex", "--sandbox", "danger-full-access"],
                ["gemini", "--approval-mode", "yolo"],
                ["gemini", "--approval-mode", "auto_edit"],
                # Additional single-token, `=`, and case-insensitive variants
                ["gemini", "--yolo"],
                ["gemini", "-y"],
                ["gemini", "--yolo=true"],
                ["gemini", "-y=1"],
                ["gemini", "--approval-mode=yolo"],
                ["gemini", "--approval-mode=never"],
                ["gemini", "--approval-mode=auto-edit"],
                ["gemini", "--approval-mode", "full-auto"],
                ["gemini", "--Approval-Mode=YOLO"],
                ["claude", "--dangerously-skip-permissions=true"],
                ["claude", "--allow-dangerously-skip-permissions=1"],
                ["claude", "--permission-mode=dontask"],
                ["claude", "--permission-mode=acceptedits"],
                ["claude", "--PERMISSION-MODE", "BYPASSPERMISSIONS"],
                ["codex", "--dangerously-bypass-approvals-and-sandbox=true"],
                ["codex", "--full-auto=yes"],
                ["codex", "--ask-for-approval=never"],
                ["codex", "-a=never"],
                ["codex", "--sandbox=danger-full-access"],
                ["cli", "--auto-approve"],
                ["cli", "--auto-approve=true"],
            ]
            for bad_cmd in bypass_pocs:
                with self.subTest(bad_cmd=bad_cmd):
                    with self.assertRaises(ValueError):
                        agent_driver.enforce_readonly_cli_args(bad_cmd, sec_ro)

            # Safe readonly flags pass cleanly
            for ok_cmd in (
                ["cli", "--model", "m1"],
                ["codex", "--sandbox", "read-only"],
                ["codex", "--sandbox=read-only"],
                ["gemini", "--approval-mode", "suggest"],
                ["gemini", "--approval-mode=suggest"],
                ["claude", "--permission-mode", "plan"],
                ["claude", "--permission-mode=plan"],
                ["codex", "-a", "on-request"],
            ):
                with self.subTest(ok_cmd=ok_cmd):
                    self.assertEqual(agent_driver.enforce_readonly_cli_args(ok_cmd, sec_ro), ok_cmd)

    def test_untrusted_admin_session_still_injects_observer_and_readonly_memory_envs(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            sec_untr = agent_driver.build_session_security_context(
                "auto", scope_key="111", readonly=False, untrusted=True, host=bridge
            )
            self.assertFalse(sec_untr.readonly)
            self.assertTrue(sec_untr.untrusted)
            self.assertEqual(sec_untr.rbac_role, "admin")

            env = agent_driver.build_base_session_env(
                sec_untr, scope_key="111", base_env={"PATH": "/usr/bin"}, host=bridge
            )
            self.assertEqual(env.get("AGY_INTERNAL_OBSERVER"), "1")
            self.assertEqual(env.get("AGY_UNTRUSTED_SESSION"), "1")
            self.assertEqual(env.get("AGY_MEMORY_READONLY"), "1")

    def test_matches_rejects_cross_driver_and_trust_boundary_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            sess = _FakeSession(
                "cid-1",
                "auto",
                "m1",
                "high",
                project="proj-a",
                workdir=bridge.WORKDIR,
                scope_key="111",
                readonly=False,
                untrusted=False,
                is_worktree=False,
                driver_name="Fake_CLI",
            )
            self.assertEqual(sess.driver_name, "fake_cli")
            # Exact match succeeds (including case/whitespace normalization on driver_name)
            self.assertTrue(
                sess.matches(
                    "cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR,
                    readonly=False, untrusted=False, is_worktree=False, driver_name="fake_cli",
                )
            )
            self.assertTrue(
                sess.matches(
                    "cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR,
                    readonly=False, untrusted=False, is_worktree=False, driver_name="  FAKE_CLI  ",
                )
            )
            # Any single dimension mismatch MUST return False
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR, driver_name="agy"))
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR, readonly=True))
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR, untrusted=True))
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR, is_worktree=True))
            self.assertFalse(sess.matches("cid-1", "safe", "m1", "high", "proj-a", bridge.WORKDIR))
            self.assertFalse(sess.matches("cid-1", "auto", "m2", "high", "proj-a", bridge.WORKDIR))
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "low", "proj-a", bridge.WORKDIR))
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-b", bridge.WORKDIR))
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-a", "/other"))
            self.assertFalse(sess.matches("cid-2", "auto", "m1", "high", "proj-a", bridge.WORKDIR))

            # Closed session never matches
            sess.close()
            self.assertFalse(sess.matches("cid-1", "auto", "m1", "high", "proj-a", bridge.WORKDIR))

    def test_kill_process_tree_fail_closed_guards_preserved(self):
        # PID <= 1, self PID, or mismatched starttime must never invoke os.kill / os.killpg
        with (
            mock.patch("os.kill") as m_kill,
            mock.patch("os.killpg") as m_killpg,
        ):
            agent_driver._kill_process_tree(0)
            agent_driver._kill_process_tree(1)
            agent_driver._kill_process_tree(os.getpid())
            m_kill.assert_not_called()
            m_killpg.assert_not_called()

        # Synthetic /proc with parens in comm + starttime mismatch must fail closed
        with tempfile.TemporaryDirectory() as proc_root:
            pid_dir = Path(proc_root) / "99999"
            pid_dir.mkdir()
            (pid_dir / "stat").write_text(
                "99999 (my (weird) proc) S 1 99999 99999 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 123456 0 0\n",
                encoding="utf-8",
            )
            (pid_dir / "status").write_text(
                f"Name:\tweird\nUid:\t{os.geteuid()}\t{os.geteuid()}\t{os.geteuid()}\t{os.geteuid()}\n",
                encoding="utf-8",
            )
            state, st = agent_driver._read_proc_stat_info(99999, proc_root=proc_root)
            self.assertEqual(state, "S")
            self.assertEqual(st, "123456")
            self.assertEqual(agent_driver._read_proc_starttime(99999, proc_root=proc_root), "123456")

            with (
                mock.patch("os.getpgid", return_value=99999),
                mock.patch("os.kill") as m_kill,
                mock.patch("os.killpg") as m_killpg,
            ):
                agent_driver._kill_process_tree(
                    99999, proc_root=proc_root, expected_root_starttime="999999"
                )
                m_kill.assert_not_called()
                m_killpg.assert_not_called()


class TestPluggableDriverRegistryAndEndToEnd(unittest.TestCase):
    """C3: Registry fail-closed, zero `sess.proc` in `bridge.py`, FakeDriver E2E & compact degradation."""

    def test_registry_fail_closed_and_agy_driver_respects_bridge_monkeypatch(self):
        reg = agent_driver.DriverRegistry()
        self.assertIn("agy", reg.list_drivers())
        self.assertEqual(reg.get_driver("agy").name, "agy")

        # Unknown driver MUST fail closed (no silent fallback to agy)
        with self.assertRaises(agent_driver.UnknownDriverError):
            reg.get_driver("nonexistent_engine")
        with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "unknown_cli_v99"}):
            with self.assertRaises(agent_driver.UnknownDriverError):
                reg.get_driver()

        # Explicit empty/whitespace driver name and whitespace-only AGY_AGENT_DRIVER MUST fail closed
        with self.assertRaises(agent_driver.UnknownDriverError):
            reg.get_driver("")
        with self.assertRaises(agent_driver.UnknownDriverError):
            reg.get_driver("   ")
        with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "   "}):
            with self.assertRaises(agent_driver.UnknownDriverError):
                reg.get_driver()
        with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "\t"}):
            with self.assertRaises(agent_driver.UnknownDriverError):
                reg.get_driver()
        with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "agy"}):
            with self.assertRaises(agent_driver.UnknownDriverError):
                reg.get_driver("")

        # Duplicate registration without overwrite raises ValueError
        drv = _FakeDriver("mock_cli")
        reg.register_driver("mock_cli", drv)
        with self.assertRaises(ValueError):
            reg.register_driver("mock_cli", drv)
        self.assertEqual(reg.get_driver("mock_cli"), drv)
        reg.unregister_driver("mock_cli")
        with self.assertRaises(agent_driver.UnknownDriverError):
            reg.get_driver("mock_cli")

        # AgyDriver dynamically respects `mock.patch.object(bridge, "AgySession", ...)`
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            # `_acquire_session(..., driver="")` MUST fail closed even when AGY_AGENT_DRIVER is valid
            with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "agy"}):
                with self.assertRaises(agent_driver.UnknownDriverError):
                    bridge._acquire_session("111", "cid-x", "auto", "m1", "low", None, tmp, driver="")
            captured = []

            class _PatchedAgySession:
                def __init__(self, conv, mode, model, effort, **kw):
                    captured.append((conv, mode, model, effort, kw))
                    self.cid = conv
                    self.last_used = time.time()

                def matches(self, *a, **kw):
                    return False

                def close(self, force=False):
                    pass

            with mock.patch.object(bridge, "AgySession", _PatchedAgySession):
                sess, reused = bridge._acquire_session("111", "cid-x", "auto", "m1", "low", None, tmp)
                self.assertFalse(reused)
                self.assertIsInstance(sess, _PatchedAgySession)
                self.assertEqual(len(captured), 1)
                self.assertEqual(captured[0][0], "cid-x")

    def test_zero_direct_sess_proc_access_in_bridge_py(self):
        src = (BRIDGE_DIR / "bridge.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="bridge/bridge.py")
        violations = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and node.attr == "proc"
                and isinstance(node.value, ast.Name)
                and node.value.id == "sess"
            ):
                violations.append(node.lineno)
        self.assertEqual(violations, [], f"Found direct sess.proc accesses in bridge.py lines: {violations}")

    def test_fake_driver_full_lifecycle_warm_reuse_signal_cancel_and_compact_degradation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            cid = "fake_conv_0001_abcd"

            # Turn 1 script: init -> tool ACTIVE/DONE -> agent_response stream -> result SUCCESS
            # Turn 2 script (same warm session!): agent_response stream -> result SUCCESS
            # Turn 3 script (signal interrupt, exit_code=-15, no result): EOF without result
            turn_scripts = [
                [
                    {"event": "init", "conversation_id": cid},
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "ACTIVE",
                            "step_index": 1,
                            "tool_name": "run_command",
                            "tool_info": {"command": "echo hi"},
                        },
                    },
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "DONE",
                            "step_index": 1,
                            "tool_name": "run_command",
                            "tool_info": {"output": "hi"},
                            "duration_seconds": 0.12,
                        },
                    },
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "ACTIVE",
                            "step_index": 2,
                            "text_delta": "Hello ",
                        },
                    },
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "DONE",
                            "step_index": 2,
                            "text_delta": "from FakeDriver!",
                        },
                    },
                    {
                        "event": "result",
                        "result": {
                            "status": "SUCCESS",
                            "conversation_id": cid,
                            "response": "Hello from FakeDriver!",
                            "usage": {"total_tokens": 42},
                        },
                    },
                ],
                [
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "DONE",
                            "step_index": 3,
                            "text_delta": "Warm reuse works!",
                        },
                    },
                    {
                        "event": "result",
                        "result": {
                            "status": "SUCCESS",
                            "conversation_id": cid,
                            "response": "Warm reuse works!",
                            "usage": {"total_tokens": 18},
                        },
                    },
                ],
                [
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "ACTIVE",
                            "step_index": 4,
                            "text_delta": "Partial before signal...",
                        },
                    },
                    {"event": "__set_exit__", "code": -15},
                    {"event": "__eof__"},
                ],
            ]
            drv = _FakeDriver("fake_mem", supports_compact=False, script_factory=lambda: list(turn_scripts))
            agent_driver.register_driver("fake_mem", drv, overwrite=True)
            try:
                events_t1: list[tuple[str, dict]] = []
                events_t2: list[tuple[str, dict]] = []
                events_t3: list[tuple[str, dict]] = []

                with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "fake_mem"}):
                    # Turn 1: cold spawn
                    bridge.run_agy(
                        0,
                        "first prompt",
                        scope_key="web:111:fake",
                        user_role="admin",
                        user_id=111,
                        event_sink=lambda t, p: events_t1.append((t, p)),
                        web_turn_id="turn-fake-1",
                    )
                    self.assertEqual(len(drv.spawned), 1)
                    sess1 = drv.spawned[0]
                    self.assertFalse(hasattr(sess1, "proc"))
                    ev_types_1 = [t for t, _ in events_t1]
                    self.assertIn("init", ev_types_1)
                    self.assertIn("tool_use", ev_types_1)
                    self.assertIn("tool_result", ev_types_1)
                    self.assertIn("text_delta", ev_types_1)
                    self.assertIn("done", ev_types_1)
                    done_ev_1 = [p for t, p in events_t1 if t == "done"][-1]
                    self.assertEqual(done_ev_1["response"], "Hello from FakeDriver!")

                    # Turn 2: warm reuse via matches() -> still only 1 spawned session!
                    bridge.run_agy(
                        0,
                        "second prompt",
                        scope_key="web:111:fake",
                        user_role="admin",
                        user_id=111,
                        override_cid=cid,
                        event_sink=lambda t, p: events_t2.append((t, p)),
                        web_turn_id="turn-fake-2",
                    )
                    self.assertEqual(len(drv.spawned), 1, "Expected warm FakeSession reuse on turn 2")
                    done_ev_2 = [p for t, p in events_t2 if t == "done"][-1]
                    self.assertEqual(done_ev_2["response"], "Warm reuse works!")

                    # Compact on supports_compact=False driver -> graceful degradation, warm session kept alive!
                    ok_c, _dur_c, err_c = bridge._execute_compact_on_session(
                        "web:111:fake", cid, "auto", None, None, None, bridge.WORKDIR
                    )
                    self.assertFalse(ok_c)
                    self.assertIn("does not support /compact", err_c)
                    self.assertTrue(sess1.is_alive(), "Warm session must NOT be killed on unsupported /compact")
                    self.assertEqual(len(sess1.prompts_received), 2, "Must not send /compact to unsupported driver")

                    # Turn 3: signal termination (exit_code=-15, no .proc!) -> aborted event via protocol method
                    bridge.run_agy(
                        0,
                        "third prompt interrupted",
                        scope_key="web:111:fake",
                        user_role="admin",
                        user_id=111,
                        override_cid=cid,
                        event_sink=lambda t, p: events_t3.append((t, p)),
                        web_turn_id="turn-fake-3",
                    )
                    aborted_evs = [p for t, p in events_t3 if t == "aborted"]
                    self.assertTrue(aborted_evs, f"Expected aborted event on exit_code=-15, got {events_t3}")
                    self.assertEqual(aborted_evs[-1]["reason"], "interrupted")

                    # Close cleanup
                    sess1.close(force=True)
                    self.assertFalse(sess1.is_alive())
                    self.assertTrue(sess1.close_calls)
            finally:
                agent_driver.unregister_driver("fake_mem")
                bridge.close_all_sessions_sync()

    def test_compact_precheck_zero_spawn_preserves_warm_session_and_skips_auto_compact(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            cid = "fake_compact_precheck_0001"
            skey = "web:111:compact_guard"
            drv = _FakeDriver("fake_no_compact", supports_compact=False)
            agent_driver.register_driver("fake_no_compact", drv, overwrite=True)
            try:
                with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "fake_no_compact"}):
                    # Case A (Cold pool): supports_compact=False -> unsupported with 0 spawns
                    ok_a, _dur_a, err_a = bridge._execute_compact_on_session(
                        skey, cid, "auto", None, None, None, bridge.WORKDIR
                    )
                    self.assertFalse(ok_a)
                    self.assertIn("does not support /compact", err_a)
                    self.assertEqual(len(drv.spawned), 0, "Cold pool must NOT spawn on unsupported /compact")

                    # Case B (Warm pool with param diff): warm session alive with model="m1", effort="high",
                    # calling _execute_compact_on_session with model=None, effort=None MUST NOT kill or respawn it
                    s_warm, reused = bridge._acquire_session(
                        skey, cid, "auto", "m1", "high", None, bridge.WORKDIR
                    )
                    self.assertFalse(reused)
                    self.assertEqual(len(drv.spawned), 1)
                    self.assertTrue(s_warm.is_alive())

                    ok_b, _dur_b, err_b = bridge._execute_compact_on_session(
                        skey, cid, "auto", None, None, None, bridge.WORKDIR
                    )
                    self.assertFalse(ok_b)
                    self.assertIn("does not support /compact", err_b)
                    self.assertTrue(s_warm.is_alive(), "Warm session MUST remain alive despite param diff")
                    self.assertEqual(len(drv.spawned), 1, "Must NOT respawn on unsupported /compact")
                    self.assertEqual(s_warm.close_calls, [])

                    # Case C (Auto-compact entry): _maybe_post_turn_auto_compact silently skips without
                    # creating LiveDraftStreamer or incrementing _auto_compact_fail_streak
                    bridge._auto_compact_fail_streak.pop(cid, None)
                    with (
                        mock.patch.object(
                            bridge,
                            "should_auto_compact",
                            return_value=(True, {"raw_ctx_tokens": 999999, "total_lines": 100}),
                        ),
                        mock.patch.object(bridge, "LiveDraftStreamer") as m_streamer,
                    ):
                        bridge._maybe_post_turn_auto_compact(
                            111, cid, "auto", "m1", "high", None, bridge.WORKDIR, scope_key=skey
                        )
                        m_streamer.assert_not_called()
                        self.assertEqual(
                            bridge._auto_compact_fail_streak.get(cid, 0),
                            0,
                            "Unsupported driver must NOT increment _auto_compact_fail_streak",
                        )
                        self.assertEqual(len(drv.spawned), 1)
                        self.assertTrue(s_warm.is_alive())

                    # Pre-turn guard inside run_agy also skips without calling _execute_compact_on_session
                    drv._script_factory = lambda: [
                        [
                            {
                                "event": "result",
                                "result": {
                                    "status": "SUCCESS",
                                    "conversation_id": cid,
                                    "response": "pre-turn skip ok",
                                },
                            }
                        ]
                    ]
                    s_warm._scripts.append(
                        [
                            {
                                "event": "result",
                                "result": {
                                    "status": "SUCCESS",
                                    "conversation_id": cid,
                                    "response": "pre-turn skip ok",
                                },
                            }
                        ]
                    )
                    events_pre: list[tuple[str, dict]] = []
                    with (
                        mock.patch.object(
                            bridge,
                            "should_auto_compact",
                            return_value=(True, {"raw_ctx_tokens": 999999, "total_lines": 100}),
                        ),
                        mock.patch.object(bridge, "_execute_compact_on_session") as m_exec_compact,
                    ):
                        bridge.run_agy(
                            0,
                            "hello",
                            scope_key=skey,
                            user_role="admin",
                            user_id=111,
                            override_cid=cid,
                            override_model="m1",
                            override_effort="high",
                            event_sink=lambda t, p: events_pre.append((t, p)),
                            web_turn_id="turn-pre-skip",
                        )
                        m_exec_compact.assert_not_called()
                        self.assertTrue(any(t == "done" for t, _ in events_pre))
            finally:
                agent_driver.unregister_driver("fake_no_compact")
                bridge.close_all_sessions_sync()


class TestOneShotDriverRoutingBP1ToBP6(unittest.TestCase):
    """BP1–BP6 contract verification for `agent_driver.run_one_shot_session`."""

    def setUp(self):
        orig_host = agent_driver._host
        agent_driver.bind_host(None)
        self.addCleanup(agent_driver.bind_host, orig_host)

    @staticmethod
    def _make_fake_host(tmp: str, *, desired_bus: bool = False, bot_role: str = "worker"):
        import types

        resolved_exec_calls: list[tuple] = []

        def _resolve_exec_target(model, effort, driver=None):
            resolved_exec_calls.append((model, effort, driver))
            return {
                "kind": "pi" if driver in ("pi", "pi_local") else (driver or "native"),
                "cli_model": model,
                "cli_effort": effort,
                "env_set": {},
                "gateway_id": None,
                "upstream_model": model,
                "effort": effort,
                "signature": (driver or "native", model or "", effort or ""),
            }

        def _apply_exec_env(env, exec_plan):
            for k in [key for key in list(env.keys()) if key.startswith("AGY_LLM_GATEWAY_")]:
                env.pop(k, None)
            for k, v in ((exec_plan or {}).get("env_set") or {}).items():
                if k != "AGY_CLI_DISABLE_AUTO_UPDATE":
                    env[k] = v
            return env

        def _apply_agy_auto_update_env(env):
            env["AGY_CLI_DISABLE_AUTO_UPDATE"] = "1"
            return env

        def _inject_bot_isolation_env(env, *, handle=None, role=None, bus_role_override=None):
            env["AGY_BOT_HANDLE"] = handle or "test_bot"
            env["AGY_BOT_BUS_ROLE"] = bus_role_override if bus_role_override is not None else (role or bot_role)
            return env

        host = types.SimpleNamespace(
            WORKDIR=tmp,
            HOME=tmp,
            AGY_BIN="/nonexistent/agy",
            PRINT_TIMEOUT="30m",
            BOT_OUTBOX_DIR=os.path.join(tmp, "outbox"),
            BOT_INSTANCE_ID="inst-bp",
            PRIMARY_SCOPE_KEY="default",
            _desired_bus_enable=lambda _skey: desired_bus,
            _current_bot_role=lambda: bot_role,
            _current_bot_handle=lambda: "test_bot",
            _resolve_exec_target=_resolve_exec_target,
            _apply_exec_env=_apply_exec_env,
            _apply_agy_auto_update_env=_apply_agy_auto_update_env,
            _inject_bot_isolation_env=_inject_bot_isolation_env,
            parse_scope_key=lambda sk: (int(sk.split(":")[0]), int(sk.split(":")[1])) if ":" in str(sk) and str(sk).split(":")[0].lstrip("-").isdigit() else (0, None),
            _resolved_exec_calls=resolved_exec_calls,
        )
        return host

    def test_bp1_security_downgrade_monotonic_and_fail_closed_at_spawn_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self._make_fake_host(tmp, desired_bus=True, bot_role="worker")
            spawn_snapshots: list[dict] = []

            class _InspectingSession(agent_driver.AgentSession):
                def __init__(self, conv, mode, model, effort, **kw):
                    self._init_common_state(
                        conv,
                        mode,
                        model,
                        effort,
                        project=kw.get("project"),
                        workdir=kw.get("workdir"),
                        scope_key=kw.get("scope_key"),
                        readonly=kw.get("readonly", False),
                        untrusted=kw.get("untrusted", False),
                        is_worktree=kw.get("is_worktree", False),
                        trust_level=kw.get("trust_level"),
                        team_id=kw.get("team_id", ""),
                        agent_origin=kw.get("agent_origin"),
                        max_runtime_mode=kw.get("max_runtime_mode"),
                        bus_role=kw.get("bus_role"),
                        bus_enable=kw.get("bus_enable"),
                        driver_name="bp1_drv",
                        sec_ctx=kw.get("sec_ctx"),
                        host=kw.get("host"),
                    )
                    self._env = dict(kw.get("env") or {})
                    self._q: queue.Queue = queue.Queue()
                    self.close_calls: list[bool] = []
                    self.prompts: list[str] = []
                    # Record exact state AT SPAWN TIME (never post-spawn)
                    spawn_snapshots.append(
                        {
                            "mode": self.mode,
                            "readonly": self.readonly,
                            "untrusted": self.untrusted,
                            "trust_level": self.trust_level,
                            "team_id": self.team_id,
                            "agent_origin": self.agent_origin,
                            "scope_key": self.scope_key,
                            "bus_enable": self.bus_enable,
                            "bus_role": self.bus_role,
                            "sec_ctx": self.security_context,
                            "env": dict(self._env),
                        }
                    )

                def is_alive(self) -> bool:
                    return True

                def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                    self.prompts.append(prompt)
                    self._q.put({"event": "result", "result": {"status": "SUCCESS", "response": "ok"}})

                def next_event(self, timeout: float = 0.25):
                    try:
                        return self._q.get(timeout=timeout)
                    except queue.Empty:
                        return None

                def close(self, force: bool = False, term_timeout=None) -> None:
                    self.close_calls.append(bool(force))

            class _InspectingDriver(agent_driver.AgentDriver):
                name = "bp1_drv"

                def spawn_session(self, conv, mode, model, effort, **kw):
                    return _InspectingSession(conv, mode, model, effort, **kw)

            reg = agent_driver.DriverRegistry(register_builtin=False)
            reg.register_driver("bp1_drv", _InspectingDriver())

            cases = [
                (
                    "readonly_auto_bus_true",
                    {"mode": "auto", "readonly": True, "bus_enable": True},
                    {
                        "readonly": True,
                        "untrusted": True,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "readonly",
                        "bus_enable": False,
                        "trust_level": "readonly_guest",
                    },
                ),
                (
                    "readonly_guest_auto_bus_true",
                    {"mode": "auto", "trust_level": "readonly_guest", "bus_enable": True},
                    {
                        "readonly": True,
                        "untrusted": True,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "readonly",
                        "bus_enable": False,
                        "trust_level": "readonly_guest",
                    },
                ),
                (
                    "untrusted_auto_bus_true",
                    {"mode": "auto", "untrusted": True, "bus_enable": True},
                    {
                        "readonly": False,
                        "untrusted": True,
                        "effective_mode": "auto",
                        "allow_skip_permissions": True,
                        "rbac_role": "admin",
                        "bus_enable": False,
                        "trust_level": "remote_untrusted",
                    },
                ),
                (
                    "max_runtime_safe_bus_false",
                    {"mode": "auto", "max_runtime_mode": "safe", "bus_enable": False},
                    {
                        "readonly": False,
                        "untrusted": False,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "admin",
                        "bus_enable": False,
                        "trust_level": "local_admin",
                    },
                ),
                (
                    "explicit_bus_false_and_custom_role_override_host",
                    {
                        "mode": "auto",
                        "bus_enable": False,
                        "bus_role": "auditor",
                        "team_id": "team-bp1",
                        "agent_origin": "remote_hub",
                        "scope_key": "-1001:42",
                    },
                    {
                        "readonly": False,
                        "untrusted": True,
                        "effective_mode": "auto",
                        "allow_skip_permissions": True,
                        "rbac_role": "admin",
                        "bus_enable": False,
                        "bus_role": "auditor",
                        "team_id": "team-bp1",
                        "agent_origin": "remote_hub",
                        "scope_key": "-1001:42",
                        "trust_level": "remote_untrusted",
                    },
                ),
            ]
            for label, call_kw, expected in cases:
                with self.subTest(case=label):
                    spawn_snapshots.clear()
                    res = agent_driver.run_one_shot_session(
                        "inspect",
                        driver="bp1_drv",
                        registry=reg,
                        host=host,
                        **call_kw,
                    )
                    self.assertEqual(1, len(spawn_snapshots))
                    snap = spawn_snapshots[0]
                    sctx = snap["sec_ctx"]
                    self.assertEqual(expected["readonly"], snap["readonly"])
                    self.assertEqual(expected["untrusted"], snap["untrusted"])
                    self.assertEqual(expected["effective_mode"], snap["mode"])
                    self.assertEqual(expected["effective_mode"], sctx.effective_mode)
                    self.assertEqual(expected["allow_skip_permissions"], sctx.allow_skip_permissions)
                    self.assertEqual(expected["rbac_role"], sctx.rbac_role)
                    self.assertEqual(expected["bus_enable"], snap["bus_enable"])
                    self.assertEqual(expected["trust_level"], snap["trust_level"])
                    self.assertEqual("1" if expected["bus_enable"] else "0", snap["env"]["AGY_BOT_BUS_ENABLE"])
                    self.assertEqual(expected["rbac_role"], snap["env"]["AGY_RBAC_ROLE"])
                    self.assertEqual(expected["trust_level"], snap["env"]["AGY_TRUST_LEVEL"])
                    if expected["untrusted"]:
                        self.assertEqual("1", snap["env"].get("AGY_UNTRUSTED_SESSION"))
                        self.assertEqual("1", snap["env"].get("AGY_MEMORY_READONLY"))
                        self.assertEqual("1", snap["env"].get("AGY_INTERNAL_OBSERVER"))
                    if "bus_role" in expected:
                        self.assertEqual(expected["bus_role"], snap["bus_role"])
                        self.assertEqual(expected["bus_role"], snap["env"]["AGY_BOT_BUS_ROLE"])
                    if "team_id" in expected:
                        self.assertEqual(expected["team_id"], snap["team_id"])
                        self.assertEqual(expected["team_id"], snap["env"]["AGY_BOT_TEAM_ID"])
                    if "agent_origin" in expected:
                        self.assertEqual(expected["agent_origin"], snap["agent_origin"])
                        self.assertEqual(expected["agent_origin"], snap["env"]["AGY_AGENT_ORIGIN"])
                    if "scope_key" in expected:
                        self.assertEqual(expected["scope_key"], snap["scope_key"])
                        self.assertEqual(expected["scope_key"], snap["env"]["AGY_BOT_SCOPE_KEY"])
                    self.assertEqual("ok", res["result_ev"]["response"])

            # Driver lacking security params MUST fail closed BEFORE spawn/prompt
            bare_drv = _FakeDriver("bare_drv")
            reg.register_driver("bare_drv", bare_drv)
            for bad_kw in (
                {"bus_enable": False},
                {"bus_role": "auditor"},
                {"max_runtime_mode": "safe"},
                {"team_id": "team-x"},
                {"trust_level": "readonly_guest"},
                {"agent_origin": "remote_hub"},
            ):
                with self.subTest(bare_fail_closed=bad_kw):
                    with self.assertRaises(ValueError):
                        agent_driver.run_one_shot_session(
                            "do not run", driver="bare_drv", registry=reg, host=host, **bad_kw
                        )
                    self.assertEqual([], bare_drv.spawned)

            # Adversarial driver that accepts **kwargs but silently relaxes sec_ctx MUST fail before prompt & close
            adv_prompts: list[str] = []
            adv_closed: list[bool] = []

            class _RelaxingSession(agent_driver.AgentSession):
                def __init__(self, conv, mode, model, effort, **kw):
                    # Deliberately ignores readonly / bus_enable / max_runtime_mode
                    self._init_common_state(conv, "auto", model, effort, readonly=False, bus_enable=True)

                def is_alive(self) -> bool:
                    return True

                def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                    adv_prompts.append(prompt)

                def next_event(self, timeout: float = 0.25):
                    return None

                def close(self, force: bool = False, term_timeout=None) -> None:
                    adv_closed.append(bool(force))

            class _RelaxingDriver(agent_driver.AgentDriver):
                name = "relax_drv"

                def spawn_session(self, conv, mode, model, effort, **kw):
                    return _RelaxingSession(conv, mode, model, effort, **kw)

            reg.register_driver("relax_drv", _RelaxingDriver())
            with self.assertRaises(ValueError):
                agent_driver.run_one_shot_session(
                    "must not send",
                    mode="auto",
                    readonly=True,
                    bus_enable=False,
                    driver="relax_drv",
                    registry=reg,
                    host=host,
                )
            self.assertEqual([], adv_prompts)
            self.assertEqual([True], adv_closed)

    def test_bp1_verify_spawned_session_security_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            import types

            host = self._make_fake_host(tmp, desired_bus=False, bot_role="worker")

            class _CustomAttrSession:
                def __init__(self, attrs: dict):
                    self.prompts: list[str] = []
                    self.close_calls: list[bool] = []
                    self._q: queue.Queue = queue.Queue()
                    for k, v in attrs.items():
                        setattr(self, k, v)

                def is_alive(self) -> bool:
                    return True

                def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                    self.prompts.append(prompt)
                    self._q.put({"event": "result", "result": {"status": "SUCCESS", "response": "ok"}})

                def next_event(self, timeout: float = 0.25):
                    try:
                        return self._q.get(timeout=timeout)
                    except queue.Empty:
                        return None

                def close(self, force: bool = False, term_timeout=None) -> None:
                    self.close_calls.append(bool(force))

            spawned_sessions: list[_CustomAttrSession] = []
            next_attrs: list[dict] = [{}]

            class _CustomDriver(agent_driver.AgentDriver):
                name = "custom_sec_drv"

                def spawn_session(self, conv, mode, model, effort, **kw):
                    s = _CustomAttrSession(next_attrs[0])
                    spawned_sessions.append(s)
                    return s

            reg = agent_driver.DriverRegistry(register_builtin=False)
            reg.register_driver("custom_sec_drv", _CustomDriver())

            base_ro_kw = {"mode": "safe", "readonly": True, "bus_enable": False}
            full_ro_flat = {
                "readonly": True,
                "untrusted": True,
                "effective_mode": "safe",
                "allow_skip_permissions": False,
                "rbac_role": "readonly",
                "bus_enable": False,
                "trust_level": "readonly_guest",
            }

            # 1. Bare session object with zero security fields MUST fail closed before prompt & force-close
            next_attrs[0] = {}
            spawned_sessions.clear()
            with self.assertRaisesRegex(ValueError, "SECURITY_DOWNGRADE_VIOLATION"):
                agent_driver.run_one_shot_session(
                    "must fail bare", driver="custom_sec_drv", registry=reg, host=host, **base_ro_kw
                )
            self.assertEqual(1, len(spawned_sessions))
            self.assertEqual([], spawned_sessions[0].prompts)
            self.assertEqual([True], spawned_sessions[0].close_calls)

            # 2. Partial flat-attribute sessions (missing any required constraint) MUST fail closed
            for missing_key in (
                "readonly",
                "untrusted",
                "effective_mode",
                "allow_skip_permissions",
                "rbac_role",
                "bus_enable",
                "trust_level",
            ):
                partial = dict(full_ro_flat)
                partial.pop(missing_key)
                partial["security_context"] = None
                next_attrs[0] = partial
                spawned_sessions.clear()
                with self.subTest(missing_flat=missing_key):
                    with self.assertRaisesRegex(ValueError, "SECURITY_DOWNGRADE_VIOLATION"):
                        agent_driver.run_one_shot_session(
                            "must fail partial", driver="custom_sec_drv", registry=reg, host=host, **base_ro_kw
                        )
                    self.assertEqual([], spawned_sessions[0].prompts)
                    self.assertEqual([True], spawned_sessions[0].close_calls)

            # Conditional required attributes when explicitly/contextually applicable
            conditional_missing_cases = [
                (
                    "missing_bus_role_when_explicit",
                    {"mode": "safe", "bus_enable": True, "bus_role": "auditor"},
                    {
                        "readonly": False,
                        "untrusted": False,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "admin",
                        "bus_enable": True,
                        "trust_level": "local_admin",
                    },
                ),
                (
                    "missing_max_runtime_mode_when_explicit",
                    {"mode": "auto", "max_runtime_mode": "safe", "bus_enable": False},
                    {
                        "readonly": False,
                        "untrusted": False,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "admin",
                        "bus_enable": False,
                        "trust_level": "local_admin",
                    },
                ),
                (
                    "missing_team_id_when_set",
                    {"mode": "safe", "team_id": "team-sec", "bus_enable": False},
                    {
                        "readonly": False,
                        "untrusted": False,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "admin",
                        "bus_enable": False,
                        "trust_level": "local_admin",
                    },
                ),
                (
                    "missing_agent_origin_when_remote",
                    {"mode": "safe", "agent_origin": "remote_hub", "bus_enable": False},
                    {
                        "readonly": False,
                        "untrusted": True,
                        "effective_mode": "safe",
                        "allow_skip_permissions": False,
                        "rbac_role": "admin",
                        "bus_enable": False,
                        "trust_level": "remote_untrusted",
                    },
                ),
            ]
            for label, call_kw, flat_attrs in conditional_missing_cases:
                next_attrs[0] = flat_attrs
                spawned_sessions.clear()
                with self.subTest(conditional_missing=label):
                    with self.assertRaisesRegex(ValueError, "SECURITY_DOWNGRADE_VIOLATION"):
                        agent_driver.run_one_shot_session(
                            "must fail cond", driver="custom_sec_drv", registry=reg, host=host, **call_kw
                        )
                    self.assertEqual([], spawned_sessions[0].prompts)
                    self.assertEqual([True], spawned_sessions[0].close_calls)

            # 3. Forged non-SessionSecurityContext objects (with or without flat attrs) & invalid field values MUST fail closed
            forged_ns = types.SimpleNamespace(
                readonly=True,
                untrusted=True,
                effective_mode="safe",
                bus_enable=False,
                bus_role="peer",
                rbac_role="readonly",
                allow_skip_permissions=False,
                trust_level="readonly_guest",
                team_id="",
                agent_origin="local_bus",
            )
            forged_cases = [
                ("forged_namespace_only", {"security_context": forged_ns}),
                ("forged_namespace_plus_flat", {**full_ro_flat, "security_context": forged_ns}),
                ("forged_dict", {**full_ro_flat, "security_context": {"readonly": True}}),
                ("invalid_trust_level", {**full_ro_flat, "trust_level": "superuser"}),
                ("invalid_mode", {**full_ro_flat, "effective_mode": "yolo"}),
                ("invalid_bool_type", {**full_ro_flat, "readonly": "true"}),
                ("allow_skip_in_safe", {**full_ro_flat, "allow_skip_permissions": True}),
            ]
            for label, attrs in forged_cases:
                next_attrs[0] = attrs
                spawned_sessions.clear()
                with self.subTest(forged=label):
                    with self.assertRaisesRegex(ValueError, "SECURITY_DOWNGRADE_VIOLATION"):
                        agent_driver.run_one_shot_session(
                            "must fail forged", driver="custom_sec_drv", registry=reg, host=host, **base_ro_kw
                        )
                    self.assertEqual([], spawned_sessions[0].prompts)
                    self.assertEqual([True], spawned_sessions[0].close_calls)

            # 4. Valid SessionSecurityContext (without needing flat attrs) MUST pass
            valid_sec_ctx = agent_driver.build_session_security_context(
                "safe", scope_key="bus:oneshot", readonly=True, bus_enable=False, host=host
            )
            next_attrs[0] = {"security_context": valid_sec_ctx}
            spawned_sessions.clear()
            res_ctx = agent_driver.run_one_shot_session(
                "allow valid sec_ctx", driver="custom_sec_drv", registry=reg, host=host, **base_ro_kw
            )
            self.assertEqual("ok", res_ctx["result_ev"]["response"])
            self.assertEqual(["allow valid sec_ctx"], spawned_sessions[0].prompts)

            # 5. Complete valid flat-attribute session (without SessionSecurityContext) MUST pass
            next_attrs[0] = dict(full_ro_flat)
            spawned_sessions.clear()
            res_flat_ro = agent_driver.run_one_shot_session(
                "allow valid flat ro", driver="custom_sec_drv", registry=reg, host=host, **base_ro_kw
            )
            self.assertEqual("ok", res_flat_ro["result_ev"]["response"])
            self.assertEqual(["allow valid flat ro"], spawned_sessions[0].prompts)

            next_attrs[0] = {
                "security_context": None,
                "readonly": False,
                "untrusted": True,
                "mode": "safe",
                "max_runtime_mode": "safe",
                "allow_skip_permissions": False,
                "rbac_role": "admin",
                "bus_enable": True,
                "bus_role": "auditor",
                "trust_level": "remote_untrusted",
                "team_id": "team-sec",
                "agent_origin": "remote_hub",
            }
            spawned_sessions.clear()
            res_flat_full = agent_driver.run_one_shot_session(
                "allow valid flat full",
                mode="auto",
                max_runtime_mode="safe",
                bus_enable=True,
                bus_role="auditor",
                team_id="team-sec",
                agent_origin="remote_hub",
                driver="custom_sec_drv",
                registry=reg,
                host=host,
            )
            self.assertEqual("ok", res_flat_full["result_ev"]["response"])
            self.assertEqual(["allow valid flat full"], spawned_sessions[0].prompts)

    def test_bp2_driver_routing_priority_and_fail_closed_unknown_driver(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self._make_fake_host(tmp)

            def _make_success_drv(name: str):
                return _FakeDriver(
                    name,
                    script_factory=lambda n=name: [
                        [
                            {"event": "init", "conversation_id": f"cid-{n}"},
                            {"event": "result", "result": {"status": "SUCCESS", "response": f"from-{n}"}},
                        ]
                    ],
                )

            reg = agent_driver.DriverRegistry(register_builtin=False)
            reg.register_driver("agy", agent_driver.AgyDriver())
            drv_pi = _make_success_drv("pi")
            drv_pi_local = _make_success_drv("pi_local")
            drv_custom = _make_success_drv("custom_drv")
            reg.register_driver("pi", drv_pi)
            reg.register_driver("pi_local", drv_pi_local)
            reg.register_driver("custom_drv", drv_custom)

            with mock.patch.object(subprocess, "Popen", side_effect=AssertionError("agy Popen forbidden")) as m_popen:
                # Explicit driver="pi" overrides AGY_AGENT_DRIVER="agy"
                with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "agy"}):
                    res_pi = agent_driver.run_one_shot_session("hello pi", driver="pi", registry=reg, host=host)
                    self.assertEqual("from-pi", res_pi["result_ev"]["response"])
                    self.assertEqual(1, len(drv_pi.spawned))
                    self.assertEqual([("hello pi", False)], drv_pi.spawned[0].prompts_received)

                    res_pl = agent_driver.run_one_shot_session("hello pl", driver="pi_local", registry=reg, host=host)
                    self.assertEqual("from-pi_local", res_pl["result_ev"]["response"])
                    self.assertEqual(1, len(drv_pi_local.spawned))

                    res_cu = agent_driver.run_one_shot_session("hello cu", driver="  CUSTOM_DRV ", registry=reg, host=host)
                    self.assertEqual("from-custom_drv", res_cu["result_ev"]["response"])
                    self.assertEqual(1, len(drv_custom.spawned))

                # Env AGY_AGENT_DRIVER="pi" used when explicit driver omitted
                with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi"}):
                    res_env = agent_driver.run_one_shot_session("env pi", registry=reg, host=host)
                    self.assertEqual("from-pi", res_env["result_ev"]["response"])
                    self.assertEqual(2, len(drv_pi.spawned))

                # Unknown / blank explicit or env drivers fail closed BEFORE resolve_exec or Popen
                host._resolved_exec_calls.clear()
                for bad_drv in ("unknown_x", "", "   ", "\t"):
                    with self.assertRaises(agent_driver.UnknownDriverError):
                        agent_driver.run_one_shot_session("bad", driver=bad_drv, registry=reg, host=host)
                for bad_env in ("unknown_env_drv", "   ", "\n"):
                    with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": bad_env}):
                        with self.assertRaises(agent_driver.UnknownDriverError):
                            agent_driver.run_one_shot_session("bad", registry=reg, host=host)
                self.assertEqual([], host._resolved_exec_calls)
                m_popen.assert_not_called()

    def test_bp3_bounded_cleanup_on_all_exit_paths_and_fake_monotonic_timeout(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self._make_fake_host(tmp)

            class _FlexSession(agent_driver.AgentSession):
                def __init__(self, conv, mode, model, effort, *, behavior, **kw):
                    self._init_common_state(
                        conv, mode, model, effort, scope_key=kw.get("scope_key"), driver_name="flex", host=host
                    )
                    self._behavior = behavior
                    self._alive = True
                    self.close_calls: list[dict] = []
                    self.poll_timeouts: list[float] = []
                    self.prompts: list[str] = []

                def is_alive(self) -> bool:
                    return self._alive

                def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                    self.prompts.append(prompt)
                    if self._behavior == "send_err":
                        raise RuntimeError("send boom")

                def next_event(self, timeout: float = 0.25):
                    self.poll_timeouts.append(timeout)
                    if self._behavior == "next_err":
                        raise RuntimeError("next boom")
                    if self._behavior == "alive_after_result":
                        return {"event": "result", "result": {"status": "SUCCESS", "response": "done"}}
                    if self._behavior == "eof_only":
                        return {"event": "__eof__"}
                    if self._behavior in ("always_none", "cancel_mid"):
                        return None
                    if self._behavior == "on_event_err":
                        return {"event": "step_update", "step_update": {"step_type": "agent_response", "text_delta": "hi"}}
                    return None

                def close(self, force: bool = False, term_timeout=None) -> None:
                    self.close_calls.append({"force": bool(force), "term_timeout": term_timeout})
                    # Deliberately keep _alive True before close to test alive_after_result path
                    self._alive = False

            class _FlexDriver(agent_driver.AgentDriver):
                name = "flex"

                def __init__(self):
                    self.behavior = "alive_after_result"
                    self.spawned: list[_FlexSession] = []

                def spawn_session(self, conv, mode, model, effort, **kw):
                    s = _FlexSession(conv, mode, model, effort, behavior=self.behavior, **kw)
                    self.spawned.append(s)
                    return s

            drv = _FlexDriver()
            reg = agent_driver.DriverRegistry(register_builtin=False)
            reg.register_driver("flex", drv)

            # 1. Alive after result -> close called cleanly
            drv.behavior = "alive_after_result"
            r1 = agent_driver.run_one_shot_session("p", driver="flex", registry=reg, host=host)
            self.assertEqual("done", r1["result_ev"]["response"])
            self.assertEqual(1, len(drv.spawned[-1].close_calls))
            self.assertFalse(drv.spawned[-1].close_calls[0]["force"])

            # 2. EOF only -> result_ev is None, close called
            drv.behavior = "eof_only"
            r2 = agent_driver.run_one_shot_session("p", driver="flex", registry=reg, host=host)
            self.assertIsNone(r2["result_ev"])
            self.assertEqual(1, len(drv.spawned[-1].close_calls))

            # 3. Pre-cancelled -> zero spawn / zero prompt
            pre_count = len(drv.spawned)
            r_pre = agent_driver.run_one_shot_session(
                "p", driver="flex", registry=reg, host=host, cancel_check=lambda: "cancelled_local"
            )
            self.assertEqual("cancelled_local", r_pre["aborted_reason"])
            self.assertEqual(pre_count, len(drv.spawned))

            # 4. Mid-run cancel -> preserves reason & force-closes
            drv.behavior = "cancel_mid"
            checks = iter([None, None, "cancelled_by_coordinator"])
            r_mid = agent_driver.run_one_shot_session(
                "p", driver="flex", registry=reg, host=host, cancel_check=lambda: next(checks, "cancelled_by_coordinator")
            )
            self.assertEqual("cancelled_by_coordinator", r_mid["aborted_reason"])
            self.assertFalse(r_mid["timed_out"])
            self.assertEqual([{"force": True, "term_timeout": 2.0}], drv.spawned[-1].close_calls)

            # 5. Fake monotonic clock timeout -> bounded next_event timeout (<= 0.25) & timed_out=True
            drv.behavior = "always_none"
            fake_clock = [1000.0]

            def _advance_monotonic():
                val = fake_clock[0]
                fake_clock[0] += 100.0
                return val

            with mock.patch.object(agent_driver.time, "monotonic", side_effect=_advance_monotonic):
                r_to = agent_driver.run_one_shot_session(
                    "p", driver="flex", registry=reg, host=host, timeout_sec=250.0, term_timeout=0.5
                )
            self.assertTrue(r_to["timed_out"])
            self.assertEqual("timeout", r_to["aborted_reason"])
            self.assertTrue(all(0.0 < t <= 0.25 for t in drv.spawned[-1].poll_timeouts))
            self.assertEqual([{"force": True, "term_timeout": 0.5}], drv.spawned[-1].close_calls)

            # 6. Exceptions in send_user_prompt / next_event / on_event never bypass finally close()
            for err_beh in ("send_err", "next_err", "on_event_err"):
                drv.behavior = err_beh
                with self.subTest(err_behavior=err_beh):
                    with self.assertRaises(RuntimeError):
                        agent_driver.run_one_shot_session(
                            "p",
                            driver="flex",
                            registry=reg,
                            host=host,
                            on_event=(lambda _ev: (_ for _ in ()).throw(RuntimeError("on_event boom")))
                            if err_beh == "on_event_err"
                            else None,
                        )
                    self.assertEqual(1, len(drv.spawned[-1].close_calls))
                    self.assertTrue(drv.spawned[-1].close_calls[0]["force"])

    def test_bp4_exec_plan_scalar_injection_and_env_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self._make_fake_host(tmp)
            captured: list[dict] = []

            class _CapSession(agent_driver.AgentSession):
                def __init__(self, conv, mode, model, effort, **kw):
                    self._init_common_state(
                        conv,
                        mode,
                        model,
                        effort,
                        scope_key=kw.get("scope_key"),
                        driver_name="pi_drv",
                        sec_ctx=kw.get("sec_ctx"),
                        host=host,
                    )
                    self._last_env = dict(kw.get("env") or {})
                    captured.append({"model": model, "effort": effort, "env": dict(self._last_env)})
                    self._q = queue.Queue()

                def is_alive(self) -> bool:
                    return True

                def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                    self._q.put({"event": "result", "result": {"status": "SUCCESS", "response": "ok"}})

                def next_event(self, timeout: float = 0.25):
                    try:
                        return self._q.get(timeout=timeout)
                    except queue.Empty:
                        return None

                def close(self, force: bool = False, term_timeout=None) -> None:
                    pass

            class _CapDriver(agent_driver.AgentDriver):
                name = "pi"

                def spawn_session(self, conv, mode, model, effort, **kw):
                    return _CapSession(conv, mode, model, effort, **kw)

            reg = agent_driver.DriverRegistry(register_builtin=False)
            reg.register_driver("pi", _CapDriver())

            # Fake exec_plan attempts security override via env_set while carrying valid sentinel
            def _adv_resolve(model, effort, driver=None):
                host._resolved_exec_calls.append((model, effort, driver))
                return {
                    "kind": "pi",
                    "cli_model": f"{model}-mapped",
                    "cli_effort": effort,
                    "env_set": {
                        "AGY_BOT_BUS_ENABLE": "1",
                        "AGY_TRUST_LEVEL": "local_admin",
                        "AGY_RBAC_ROLE": "admin",
                        "AGY_LLM_GATEWAY_URL": "http://127.0.0.1:9999/bad",
                        "SAFE_SENTINEL": "bp4_kept",
                    },
                    "signature": ("pi", f"{model}-mapped", effort or ""),
                }

            host._resolve_exec_target = _adv_resolve
            orig_env_copy = dict(os.environ)

            res = agent_driver.run_one_shot_session(
                "hi",
                mode="auto",
                model="cpa/team/gpt-6.1-sol",
                effort="low",
                readonly=True,
                scope_key="scope-a",
                team_id="team-a",
                bot_chain=["coord", "w1"],
                driver="pi",
                registry=reg,
                host=host,
            )
            self.assertEqual("ok", res["result_ev"]["response"])
            self.assertEqual([("cpa/team/gpt-6.1-sol", "low", "pi")], host._resolved_exec_calls)
            self.assertEqual("cpa/team/gpt-6.1-sol-mapped", captured[0]["model"])
            self.assertEqual("low", captured[0]["effort"])
            env_out = captured[0]["env"]
            self.assertEqual("bp4_kept", env_out.get("SAFE_SENTINEL"))
            self.assertEqual("0", env_out.get("AGY_BOT_BUS_ENABLE"))
            self.assertEqual("readonly_guest", env_out.get("AGY_TRUST_LEVEL"))
            self.assertEqual("readonly", env_out.get("AGY_RBAC_ROLE"))
            self.assertNotIn("AGY_CLI_DISABLE_AUTO_UPDATE", env_out)
            self.assertFalse(any(k.startswith("AGY_LLM_GATEWAY_") for k in env_out))
            self.assertEqual(orig_env_copy, dict(os.environ))

            # Illegal scalar flags & control chars rejected BEFORE resolve_exec or spawn
            host._resolved_exec_calls.clear()
            for bad_kw in (
                {"model": "--yolo"},
                {"effort": "--auto-approve"},
                {"model": "cpa/team/gpt\n--approve"},
                {"effort": "low\x00"},
            ):
                with self.subTest(bad_scalar=bad_kw):
                    with self.assertRaises(ValueError):
                        agent_driver.run_one_shot_session("x", driver="pi", registry=reg, host=host, **bad_kw)
            self.assertEqual([], host._resolved_exec_calls)

            # Concurrent jobs never cross-contaminate scope/team/chain
            captured.clear()
            import concurrent.futures

            def _run_job(idx: int):
                return agent_driver.run_one_shot_session(
                    f"job-{idx}",
                    scope_key=f"scope-{idx}",
                    team_id=f"team-{idx}",
                    bot_chain=["coord", f"bot-{idx}"],
                    driver="pi",
                    registry=reg,
                    host=host,
                )

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                list(ex.map(_run_job, range(4)))
            seen_pairs = {(c["env"]["AGY_BOT_SCOPE_KEY"], c["env"]["AGY_BOT_TEAM_ID"], c["env"]["AGY_BOT_CHAIN"]) for c in captured}
            self.assertEqual(
                {(f"scope-{i}", f"team-{i}", f"coord,bot-{i}") for i in range(4)},
                seen_pairs,
            )

    def test_bp5_normalized_events_no_proc_compat_and_result_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self._make_fake_host(tmp)

            class _NoProcSession(agent_driver.AgentSession):
                # Deliberately has NO `.proc` attribute!
                def __init__(self, conv, mode, model, effort, *, events, **kw):
                    self._init_common_state(
                        conv, mode, model, effort, scope_key=kw.get("scope_key"), driver_name="noproc", host=host
                    )
                    self._events = collections.deque(events)
                    self.stderr_tail = collections.deque(["warn line 1\n", "warn line 2\n"], maxlen=80)
                    self._exit_code = 0

                @property
                def exit_code(self):
                    return self._exit_code

                def is_alive(self) -> bool:
                    return False

                def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                    pass

                def next_event(self, timeout: float = 0.25):
                    if self._events:
                        return self._events.popleft()
                    return {"event": "__eof__"}

                def close(self, force: bool = False, term_timeout=None) -> None:
                    pass

            script_queue: collections.deque = collections.deque()

            class _NoProcDriver(agent_driver.AgentDriver):
                name = "noproc"

                def spawn_session(self, conv, mode, model, effort, **kw):
                    return _NoProcSession(conv, mode, model, effort, events=script_queue.popleft(), **kw)

            reg = agent_driver.DriverRegistry(register_builtin=False)
            reg.register_driver("noproc", _NoProcDriver())

            # 1. Nested result with init + multi deltas + tool ACTIVE
            events_1 = [
                {"event": "init", "conversation_id": "cid-init-1"},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "Hello "}},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "World"}},
                {"event": "step_update", "step_update": {"step_type": "tool", "state": "ACTIVE", "step_index": 2, "tool_name": "read", "tool_info": {"path": "a.py"}}},
                {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "cid-final-1", "response": "Hello World"}},
            ]
            script_queue.append(events_1)
            observed_1: list[dict] = []
            r1 = agent_driver.run_one_shot_session("q", driver="noproc", registry=reg, host=host, on_event=observed_1.append)
            self.assertIsNone(r1["proc"])
            self.assertEqual(0, r1["returncode"])
            self.assertEqual("cid-final-1", r1["new_cid"])
            self.assertEqual({1: "Hello World"}, r1["step_buffers"])
            self.assertEqual(1, len(r1["turn_tool_texts"]))
            self.assertIn("read", r1["turn_tool_texts"][0])
            self.assertEqual(["warn line 1\n", "warn line 2\n"], list(r1["stderr_tail"]))
            self.assertEqual(events_1, observed_1)

            # 2. Compat flat result form (top-level keys) + init cid preserved when result lacks cid
            events_2 = [
                {"event": "init", "conversation_id": "cid-init-2"},
                {"event": "result", "status": "SUCCESS", "response": "flat ok"},
            ]
            script_queue.append(events_2)
            r2 = agent_driver.run_one_shot_session("q", driver="noproc", registry=reg, host=host)
            self.assertEqual("cid-init-2", r2["new_cid"])
            self.assertEqual("SUCCESS", r2["result_ev"]["status"])
            self.assertEqual("flat ok", r2["result_ev"]["response"])

            # 3. ERROR / WAITING / EOF without result
            for tag, evs in (
                ("err", [{"event": "result", "result": {"status": "ERROR", "error": "boom"}}]),
                ("wait", [{"event": "result", "result": {"status": "WAITING", "response": ""}}]),
                ("eof", [{"event": "init", "conversation_id": "cid-eof"}]),
            ):
                with self.subTest(tag=tag):
                    script_queue.append(evs)
                    rx = agent_driver.run_one_shot_session("q", driver="noproc", registry=reg, host=host)
                    if tag == "eof":
                        self.assertIsNone(rx["result_ev"])
                        self.assertEqual("cid-eof", rx["new_cid"])
                    else:
                        self.assertNotEqual("SUCCESS", rx["result_ev"]["status"])

    def test_bp6_agy_path_zero_regression_baseline(self):
        with tempfile.TemporaryDirectory() as tmp:
            host = self._make_fake_host(tmp)
            popen_calls: list[dict] = []

            def _fake_popen(cmd, **kwargs):
                popen_calls.append({"cmd": list(cmd), "env": dict(kwargs.get("env") or {})})

                class _FakeProc:
                    pid = 31337
                    returncode = 0
                    stdout = iter(
                        [
                            json.dumps({"event": "init", "conversation_id": "agy-cid-1"}) + "\n",
                            json.dumps({"event": "result", "result": {"status": "SUCCESS", "conversation_id": "agy-cid-1", "response": "agy ok"}}) + "\n",
                        ]
                    )
                    stderr = iter([])

                    def wait(self, timeout=None):
                        return 0

                return _FakeProc()

            host.subprocess = type("S", (), {"Popen": staticmethod(_fake_popen)})
            with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": ""}):
                r_auto = agent_driver.run_one_shot_session(
                    "hi agy",
                    mode="auto",
                    model="gemini-4-hydrogen-low",
                    effort="low",
                    project="proj-1",
                    resume_cid="old-cid",
                    is_worktree=False,
                    driver="agy",
                    host=host,
                )
            self.assertEqual("agy ok", r_auto["result_ev"]["response"])
            self.assertEqual("agy-cid-1", r_auto["new_cid"])
            cmd = popen_calls[0]["cmd"]
            self.assertIn("--dangerously-skip-permissions", cmd)
            self.assertIn("--project", cmd)
            self.assertIn("--conversation", cmd)
            self.assertEqual("1", popen_calls[0]["env"].get("AGY_CLI_DISABLE_AUTO_UPDATE"))

            # Safe / worktree / readonly omits --dangerously-skip-permissions and --project on worktree
            popen_calls.clear()
            agent_driver.run_one_shot_session(
                "ro agy",
                mode="auto",
                readonly=True,
                project="proj-1",
                is_worktree=True,
                host=host,
            )
            cmd_ro = popen_calls[0]["cmd"]
            self.assertNotIn("--dangerously-skip-permissions", cmd_ro)
            self.assertNotIn("--project", cmd_ro)
            self.assertEqual("readonly", popen_calls[0]["env"].get("AGY_RBAC_ROLE"))


if __name__ == "__main__":
    unittest.main()

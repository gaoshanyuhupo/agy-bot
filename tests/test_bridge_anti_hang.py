#!/usr/bin/env python3
"""Offline unit & integration tests for Bridge Anti-Hang hardening (C1–C8):

- C1: Descendant process tree cleanup (`_kill_process_tree`) + pipe EOF & zero ResourceWarning
- C2: Anti-mis-kill guards (PID 1/self/own-PGID, cross-UID, PID-reuse starttime check, spaces/parens comm)
- C3: Dual-layer watchdog config boundaries & active multi-step turn anti-false-positive
- C4: Dual-layer watchdog timeout recovery, strict no-failover, RBAC retry button & group redaction
- C5: Same-scope preemption 4 negative security guardrails
- C6: Same-scope admin preemption, M2/M3 double-send race, turn generation isolation
- C7: Cancel button RBAC closure, `/cancel` + `action:cancel` fail-closed, `/status` DM scope redaction, Draft UX
- C8: Isolated env loader & core-public desensitization compliance
"""

from __future__ import annotations

import collections
import gc
import importlib
import json
import os
import queue
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import warnings
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

# Dynamically assembled synthetic IDs & credentials (RFC2606 / desensitization-safe)
ADMIN_UID = 810_000 + 11
READONLY_UID = ADMIN_UID + 1
DENIED_UID = ADMIN_UID + 2
GROUP_CHAT_ID = -(100_000_000_0000 + 7319)
OTHER_GROUP_CHAT_ID = GROUP_CHAT_ID - 1
TOPIC_A = 41
TOPIC_B = TOPIC_A + 1
SYNTH_TOKEN = f"{ADMIN_UID}:EXAMPLE_" + "ANTI_HANG_TEST_TOKEN_01"
SYNTH_EMAIL = "tester" + "@example.invalid"


def _load_isolated_bridge(tmp: str, extra_env: dict[str, str] | None = None):
    """Reload `access_control`, `bot_bus`, and `bridge` with every ambient `AGY_*` var explicitly isolated."""
    env_patch = {
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_QUEUE_FILE": os.path.join(tmp, "state.json.queue.json"),
        "AGY_TG_RELOAD_FILE": os.path.join(tmp, "reload.trigger"),
        "AGY_TG_QUEUE_TTL_SEC": "3600",
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": f"{GROUP_CHAT_ID},{OTHER_GROUP_CHAT_ID},{ADMIN_UID}",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_ADMIN_USERS": str(ADMIN_UID),
        "AGY_TG_READONLY_USERS": str(READONLY_UID),
        "AGY_TG_ALLOW_GROUP_READONLY": "0",
        "AGY_TG_BOT_TOKEN": SYNTH_TOKEN,
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_TG_BOT_MODEL": "",
        "AGY_TG_BOT_EFFORT": "",
        "AGY_TG_BOT_ROLE": "",
        "AGY_TG_BOT_PROJECT": "",
        "AGY_TG_FALLBACK_MODELS": "",
        "AGY_TG_BUS_CHAT_MODE": "",
        "AGY_BUS_CHAT_MODE": "conversational",
        "AGY_BUS_FAST_CHAT": "1",
        "AGY_BG_WAIT_TIMEOUT": "300",
        "AGY_TURN_SILENCE_TIMEOUT": "420",
        "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "1800",
        "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
        "AGY_AGENT_DRIVER": "agy",
        "AGY_PREEMPT_WAITING_BG": "1",
        "AGY_PREEMPT_BG_GRACE_SEC": "5",
        "AGY_BOT_CHAIN": "",
        "AGY_BOT_ORIGIN_MSG_ID": "0",
        "AGY_BOT_MENTION_HOP": "0",
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import access_control  # noqa: E402
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(access_control)
        importlib.reload(bot_bus)
        importlib.reload(bridge)
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        bridge.BOT_META.update({"bot_id": 1001, "handle": "test_anti_hang_bot", "resolved": True})
        return bridge


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _make_stat_line(pid: int, comm: str, state: str, starttime: str) -> str:
    """Build a valid Linux `/proc/<pid>/stat` line where index 19 after `') '` is `starttime`."""
    # Fields after ') ': state(0), ppid(1)..itrealvalue(18), starttime(19), vsize(20), rss(21)
    fields = [state] + ["0"] * 18 + [str(starttime), "4096", "128"]
    return f"{pid} ({comm}) " + " ".join(fields) + "\n"


def _write_fake_proc_entry(
    proc_root: Path,
    pid: int,
    *,
    comm: str = "worker",
    state: str = "S",
    starttime: str = "100001",
    euid: int | None = None,
    children: list[int] | None = None,
):
    pdir = proc_root / str(pid)
    tdir = pdir / "task" / str(pid)
    tdir.mkdir(parents=True, exist_ok=True)
    (pdir / "stat").write_text(_make_stat_line(pid, comm, state, starttime), encoding="utf-8")
    uid_val = os.geteuid() if euid is None else euid
    (pdir / "status").write_text(
        f"Name:\t{comm}\nUid:\t{uid_val}\t{uid_val}\t{uid_val}\t{uid_val}\n",
        encoding="utf-8",
    )
    (tdir / "children").write_text(" ".join(str(c) for c in (children or [])), encoding="utf-8")


class _FakeAgySession:
    """Deterministic fake `AgySession` for watchdog & preemption tests."""

    def __init__(
        self,
        events=None,
        *,
        cid="conv-test-001",
        stderr_text="",
        block_until_closed=False,
        capabilities=None,
        driver_name=None,
    ):
        self.cid = cid
        if capabilities is not None:
            self.capabilities = capabilities
        if driver_name is not None:
            self.driver_name = driver_name
        self.last_used = time.time()
        self.eof_reached = False
        self.close_calls: list[bool] = []
        self._stderr_text = stderr_text
        self._pushback = collections.deque()
        self._event_q: queue.Queue = queue.Queue()
        self._block_until_closed = block_until_closed
        self.proc = mock.Mock()
        self.proc.returncode = None
        self.proc.poll.return_value = None
        for ev in (events or []):
            self._event_q.put(ev)

    def send_user_prompt(self, prompt, raw_slash=False):
        self.last_prompt = prompt

    def push_event(self, ev):
        self._event_q.put(ev)

    def next_event(self, timeout=0.25):
        if self._pushback:
            return self._pushback.popleft()
        try:
            item = self._event_q.get(timeout=min(timeout, 0.05))
        except queue.Empty:
            return None
        if isinstance(item, tuple) and item[0] == "__SLEEP__":
            time.sleep(item[1])
            return None
        return item

    def peek_immediate_result(self, timeout=0.065):
        ev = self.next_event(timeout=min(timeout, 0.02))
        if ev is None:
            return None, "waiting"
        if ev.get("event") == "result":
            return (ev.get("result") or ev), None
        self._pushback.append(ev)
        return None, "more_steps"

    def get_stderr_text(self):
        return self._stderr_text

    def is_alive(self):
        return not self.eof_reached

    def close(self, force=False, term_timeout=None):
        self.close_calls.append(bool(force))
        self.eof_reached = True
        self.proc.returncode = -9 if force else 0
        self.proc.poll.return_value = self.proc.returncode
        self._event_q.put({"event": "__eof__"})


class TestC1ProcessTreeAndPipeEOF(unittest.TestCase):
    """C1: Real child + detached SIGTERM-ignoring grandchild holding stdout; zero ResourceWarning."""

    def test_close_force_kills_detached_sigterm_ignoring_grandchild_and_delivers_eof_zero_warnings(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)

            grandchild_script = (
                "import signal, time; "
                "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                "time.sleep(60)"
            )
            child_script = (
                "import json, subprocess, sys, time; "
                f"gc = subprocess.Popen([sys.executable, '-c', {grandchild_script!r}], "
                "start_new_session=True, stdin=subprocess.DEVNULL, stdout=sys.stdout, stderr=sys.stderr, close_fds=False); "
                "print(json.dumps({'event': 'init', 'conversation_id': 'conv-tree', 'gc_pid': gc.pid}), flush=True); "
                "time.sleep(60)"
            )

            with warnings.catch_warnings():
                warnings.simplefilter("error", ResourceWarning)

                sess = bridge.AgySession.__new__(bridge.AgySession)
                sess.cid = None
                sess.event_q = queue.Queue()
                sess._pushback = collections.deque()
                sess.stderr_tail = collections.deque(maxlen=200)
                sess.eof_reached = False
                sess._close_lock = threading.Lock()
                sess._closed = False
                sess.proc = subprocess.Popen(
                    [sys.executable, "-c", child_script],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
                sess._stdout_thread = threading.Thread(target=sess._drain_stdout, daemon=True)
                sess._stderr_thread = threading.Thread(target=sess._drain_stderr, daemon=True)
                sess._stdout_thread.start()
                sess._stderr_thread.start()

                gc_pid = None
                child_pid = sess.proc.pid
                try:
                    init_ev = sess.next_event(timeout=5.0)
                    self.assertIsNotNone(init_ev, "Expected init event with grandchild PID")
                    gc_pid = int(init_ev["gc_pid"])
                    self.assertTrue(_pid_exists(child_pid))
                    self.assertTrue(_pid_exists(gc_pid))
                    # Confirm grandchild truly detached into its own session/PGID
                    self.assertNotEqual(os.getpgid(child_pid), os.getpgid(gc_pid))

                    sess.close(force=True, term_timeout=0.25)

                    # Both child and detached SIGTERM-ignoring grandchild must be dead
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline and (_pid_exists(child_pid) or _pid_exists(gc_pid)):
                        time.sleep(0.05)
                    self.assertFalse(_pid_exists(child_pid), f"Child {child_pid} still alive")
                    self.assertFalse(_pid_exists(gc_pid), f"Detached grandchild {gc_pid} still alive")

                    # Drain queue and confirm __eof__ was delivered
                    eof_seen = False
                    for _ in range(10):
                        ev = sess.next_event(timeout=0.2)
                        if ev and ev.get("event") == "__eof__":
                            eof_seen = True
                            break
                    self.assertTrue(eof_seen, "Expected {'event': '__eof__'} after close(force=True)")
                    self.assertTrue(sess.eof_reached)
                    self.assertTrue(sess.proc.stdin.closed)
                    self.assertTrue(sess.proc.stdout.closed)
                    self.assertTrue(sess.proc.stderr.closed)
                finally:
                    if gc_pid and _pid_exists(gc_pid):
                        try:
                            os.kill(gc_pid, signal.SIGKILL)
                        except OSError:
                            pass
                    sess.close(force=True, term_timeout=0.1)
                    sess.proc = None
                    gc.collect()

    def test_close_graceful_force_false_closes_pipes_zero_resource_warning(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            quick_script = (
                "import json, sys; "
                "print(json.dumps({'event': 'init', 'conversation_id': 'conv-clean'}), flush=True); "
                "sys.stdin.read()"
            )
            with warnings.catch_warnings():
                warnings.simplefilter("error", ResourceWarning)

                sess = bridge.AgySession.__new__(bridge.AgySession)
                sess.cid = None
                sess.event_q = queue.Queue()
                sess._pushback = collections.deque()
                sess.stderr_tail = collections.deque(maxlen=200)
                sess.eof_reached = False
                sess._close_lock = threading.Lock()
                sess._closed = False
                sess.proc = subprocess.Popen(
                    [sys.executable, "-c", quick_script],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
                sess._stdout_thread = threading.Thread(target=sess._drain_stdout, daemon=True)
                sess._stderr_thread = threading.Thread(target=sess._drain_stderr, daemon=True)
                sess._stdout_thread.start()
                sess._stderr_thread.start()

                init_ev = sess.next_event(timeout=5.0)
                self.assertEqual("conv-clean", (init_ev or {}).get("conversation_id"))

                sess.close(force=False)
                self.assertTrue(sess.proc.stdin.closed)
                self.assertTrue(sess.proc.stdout.closed)
                self.assertTrue(sess.proc.stderr.closed)
                eof_ev = sess.next_event(timeout=1.0)
                self.assertEqual({"event": "__eof__"}, eof_ev)
                sess.proc = None
                gc.collect()

    def test_close_does_not_deadlock_when_double_fork_orphan_holds_stdout(self):
        """P0 C1: Double-forked orphan reparented to PID 1 holding stdout must not deadlock close()."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            # Parent spawns an intermediate child that setsid()+forks an orphan holding stdout/stderr,
            # writes orphan PID back via pipe, and immediately exits so orphan is reparented to PID 1.
            orphan_parent_script = (
                "import json, os, sys, time\n"
                "r_fd, w_fd = os.pipe()\n"
                "mid = os.fork()\n"
                "if mid == 0:\n"
                "    os.close(r_fd)\n"
                "    os.setsid()\n"
                "    orphan = os.fork()\n"
                "    if orphan == 0:\n"
                "        os.close(w_fd)\n"
                "        time.sleep(60)\n"
                "        os._exit(0)\n"
                "    os.write(w_fd, str(orphan).encode())\n"
                "    os.close(w_fd)\n"
                "    os._exit(0)\n"
                "os.close(w_fd)\n"
                "os.waitpid(mid, 0)\n"
                "orphan_pid = int(os.read(r_fd, 64).decode().strip())\n"
                "os.close(r_fd)\n"
                "print(json.dumps({'event': 'init', 'conversation_id': 'conv-orphan', 'orphan_pid': orphan_pid}), flush=True)\n"
                "if sys.argv[1] == 'exit_on_stdin':\n"
                "    sys.stdin.read()\n"
                "else:\n"
                "    time.sleep(60)\n"
            )

            for force_flag, mode_arg in ((True, "sleep"), (False, "exit_on_stdin")):
                with self.subTest(force=force_flag):
                    with warnings.catch_warnings():
                        warnings.simplefilter("error", ResourceWarning)

                        sess = bridge.AgySession.__new__(bridge.AgySession)
                        sess.cid = None
                        sess.event_q = queue.Queue()
                        sess._pushback = collections.deque()
                        sess.stderr_tail = collections.deque(maxlen=200)
                        sess.eof_reached = False
                        sess._close_lock = threading.Lock()
                        sess._closed = False
                        sess._eof_lock = threading.Lock()
                        sess._eof_emitted = False
                        sess.proc = subprocess.Popen(
                            [sys.executable, "-c", orphan_parent_script, mode_arg],
                            stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE,
                            text=True,
                            bufsize=1,
                            start_new_session=True,
                        )
                        sess._proc_starttime = bridge._read_proc_starttime(sess.proc.pid)
                        sess._stdout_thread = threading.Thread(target=sess._drain_stdout, daemon=True)
                        sess._stderr_thread = threading.Thread(target=sess._drain_stderr, daemon=True)
                        sess._stdout_thread.start()
                        sess._stderr_thread.start()

                        orphan_pid = None
                        try:
                            init_ev = sess.next_event(timeout=5.0)
                            self.assertIsNotNone(init_ev, f"Expected init event for force={force_flag}")
                            orphan_pid = int(init_ev["orphan_pid"])
                            self.assertTrue(_pid_exists(orphan_pid))

                            t0 = time.monotonic()
                            sess.close(force=force_flag, term_timeout=0.2)
                            elapsed = time.monotonic() - t0
                            self.assertLess(
                                elapsed,
                                2.5,
                                f"close(force={force_flag}) deadlocked or exceeded bounded return ({elapsed:.2f}s)",
                            )
                            self.assertTrue(sess.eof_reached)
                            self.assertTrue(
                                sess._stdout_thread.is_alive(),
                                "Expected _stdout_thread still alive while reparented orphan holds stdout",
                            )
                            eof_ev = sess.next_event(timeout=0.5)
                            self.assertEqual({"event": "__eof__"}, eof_ev)
                            self.assertTrue(sess.proc.stdin.closed)
                        finally:
                            if orphan_pid and _pid_exists(orphan_pid):
                                try:
                                    os.kill(orphan_pid, signal.SIGKILL)
                                except OSError:
                                    pass
                            sess._stdout_thread.join(timeout=2.0)
                            sess._stderr_thread.join(timeout=2.0)
                            self.assertFalse(sess._stdout_thread.is_alive())
                            self.assertFalse(sess._stderr_thread.is_alive())
                            self.assertTrue(sess.proc.stdout.closed)
                            self.assertTrue(sess.proc.stderr.closed)
                            # No duplicate __eof__ emitted when reader thread exits later
                            self.assertIsNone(sess.next_event(timeout=0.05))
                            sess.proc = None
                            gc.collect()


class TestC2KillProcessTreeSafetyGuards(unittest.TestCase):
    """C2: Anti-mis-kill guards & PID reuse protection via `/proc` parsing."""

    def test_parse_proc_stat_with_spaces_and_parens_in_comm(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            fake_proc = Path(tmp) / "fake_proc"
            _write_fake_proc_entry(
                fake_proc,
                42001,
                comm="foo ) bar (baz)",
                state="S",
                starttime="987654321",
            )
            state, st = bridge._read_proc_stat_info(42001, proc_root=str(fake_proc))
            self.assertEqual("S", state)
            self.assertEqual("987654321", st)
            self.assertEqual("987654321", bridge._read_proc_starttime(42001, proc_root=str(fake_proc)))

    def test_excludes_dangerous_targets_and_blocks_pid_reuse_before_sigkill(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            fake_proc = Path(tmp) / "fake_proc"
            my_pid = os.getpid()
            my_pgid = os.getpgrp()
            my_euid = os.geteuid()

            root_pid = 51000
            valid_detached = 51001
            other_uid_pid = 51002
            same_pgid_pid = 51003
            reused_pid = 51004

            _write_fake_proc_entry(
                fake_proc,
                root_pid,
                comm="agy ) root",
                starttime="10010",
                euid=my_euid,
                children=[1, my_pid, valid_detached, other_uid_pid, same_pgid_pid, reused_pid],
            )
            _write_fake_proc_entry(fake_proc, 1, comm="systemd", starttime="1", euid=0)
            _write_fake_proc_entry(fake_proc, my_pid, comm="python3", starttime="500", euid=my_euid)
            _write_fake_proc_entry(fake_proc, valid_detached, comm="sub (worker) 1", starttime="10011", euid=my_euid)
            _write_fake_proc_entry(fake_proc, other_uid_pid, comm="other", starttime="10012", euid=my_euid + 1)
            _write_fake_proc_entry(fake_proc, same_pgid_pid, comm="peer", starttime="10013", euid=my_euid)
            _write_fake_proc_entry(fake_proc, reused_pid, comm="reuse_me", starttime="10014", euid=my_euid)

            pgid_map = {
                1: 1,
                my_pid: my_pgid,
                root_pid: root_pid,
                valid_detached: valid_detached,
                other_uid_pid: other_uid_pid,
                same_pgid_pid: my_pgid,
                reused_pid: reused_pid,
            }
            kill_calls: list[tuple[int, int]] = []
            killpg_calls: list[tuple[int, int]] = []

            def fake_getpgid(pid):
                if pid not in pgid_map:
                    raise ProcessLookupError(pid)
                return pgid_map[pid]

            def fake_kill(pid, sig):
                kill_calls.append((pid, sig))
                # Simulate PID reuse right after SIGTERM on `reused_pid`
                if pid == reused_pid and sig == signal.SIGTERM:
                    _write_fake_proc_entry(
                        fake_proc, reused_pid, comm="unrelated_new_proc", starttime="99999", euid=my_euid
                    )

            def fake_killpg(pgid, sig):
                killpg_calls.append((pgid, sig))

            with (
                mock.patch.object(os, "getpgid", side_effect=fake_getpgid),
                mock.patch.object(os, "kill", side_effect=fake_kill),
                mock.patch.object(os, "killpg", side_effect=fake_killpg),
            ):
                bridge._kill_process_tree(root_pid, term_timeout=0.05, proc_root=str(fake_proc))

            targeted_pids = {pid for pid, _ in kill_calls} | {pgid for pgid, _ in killpg_calls}
            for forbidden in (1, my_pid, my_pgid, other_uid_pid, same_pgid_pid):
                self.assertNotIn(forbidden, targeted_pids, f"Forbidden target {forbidden} must never be signalled")

            self.assertIn((root_pid, signal.SIGTERM), killpg_calls)
            self.assertIn((root_pid, signal.SIGKILL), killpg_calls)
            self.assertIn((valid_detached, signal.SIGTERM), kill_calls)
            self.assertIn((valid_detached, signal.SIGKILL), kill_calls)
            # Reused PID may get initial SIGTERM before reuse, MUST NOT receive SIGKILL after starttime changed
            self.assertIn((reused_pid, signal.SIGTERM), kill_calls)
            self.assertNotIn((reused_pid, signal.SIGKILL), kill_calls)

    def test_close_force_idempotent_and_skips_kill_on_already_exited_proc(self):
        """P1 C2: Calling close(force=True) twice invokes _kill_process_tree once with expected_root_starttime;
        already-exited procs never trigger _kill_process_tree.
        """
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            real_kill = bridge._kill_process_tree

            with warnings.catch_warnings():
                warnings.simplefilter("error", ResourceWarning)

                # Part 1: Live process closed twice -> _kill_process_tree called exactly once with starttime
                sess = bridge.AgySession.__new__(bridge.AgySession)
                sess.cid = None
                sess.event_q = queue.Queue()
                sess._pushback = collections.deque()
                sess.stderr_tail = collections.deque(maxlen=200)
                sess.eof_reached = False
                sess._close_lock = threading.Lock()
                sess._closed = False
                sess._eof_lock = threading.Lock()
                sess._eof_emitted = False
                sess.proc = subprocess.Popen(
                    [sys.executable, "-c", "import time; time.sleep(30)"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
                expected_st = bridge._read_proc_starttime(sess.proc.pid)
                self.assertIsNotNone(expected_st)
                sess._proc_starttime = expected_st
                sess._stdout_thread = threading.Thread(target=sess._drain_stdout, daemon=True)
                sess._stderr_thread = threading.Thread(target=sess._drain_stderr, daemon=True)
                sess._stdout_thread.start()
                sess._stderr_thread.start()

                kill_invocations = []

                def spy_kill(*args, **kwargs):
                    kill_invocations.append((args, kwargs))
                    return real_kill(*args, **kwargs)

                try:
                    with mock.patch.object(bridge, "_kill_process_tree", side_effect=spy_kill):
                        sess.close(force=True, term_timeout=0.2)
                        sess.close(force=True, term_timeout=0.2)

                    self.assertEqual(1, len(kill_invocations))
                    self.assertEqual(expected_st, kill_invocations[0][1].get("expected_root_starttime"))
                finally:
                    sess.proc = None
                    gc.collect()

                # Part 2: Already-reaped process (poll() is not None) -> zero _kill_process_tree calls
                sess2 = bridge.AgySession.__new__(bridge.AgySession)
                sess2.cid = None
                sess2.event_q = queue.Queue()
                sess2._pushback = collections.deque()
                sess2.stderr_tail = collections.deque(maxlen=200)
                sess2.eof_reached = False
                sess2._close_lock = threading.Lock()
                sess2._closed = False
                sess2._eof_lock = threading.Lock()
                sess2._eof_emitted = False
                sess2.proc = subprocess.Popen(
                    [sys.executable, "-c", "pass"],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1,
                    start_new_session=True,
                )
                sess2._proc_starttime = bridge._read_proc_starttime(sess2.proc.pid)
                sess2._stdout_thread = threading.Thread(target=sess2._drain_stdout, daemon=True)
                sess2._stderr_thread = threading.Thread(target=sess2._drain_stderr, daemon=True)
                sess2._stdout_thread.start()
                sess2._stderr_thread.start()
                sess2.proc.wait(timeout=3.0)
                self.assertIsNotNone(sess2.proc.poll())

                kill_mock = mock.Mock()
                try:
                    with mock.patch.object(bridge, "_kill_process_tree", kill_mock):
                        sess2.close(force=True, term_timeout=0.2)
                    self.assertEqual(0, kill_mock.call_count)
                finally:
                    sess2.proc = None
                    gc.collect()

    def test_kill_process_tree_rejects_root_starttime_mismatch_and_non_leader_killpg(self):
        """P1 C2: _kill_process_tree aborts on root starttime mismatch and never calls killpg if root_pgid != root_pid."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            fake_proc = Path(tmp) / "fake_proc"
            my_euid = os.geteuid()
            my_pgid = os.getpgrp()

            # Case 1: root_pid starttime mismatch -> zero kill/killpg calls (even with children present)
            root_mismatch = 52000
            child_of_mismatch = 52001
            _write_fake_proc_entry(
                fake_proc,
                root_mismatch,
                comm="reused_root",
                starttime="10010",
                euid=my_euid,
                children=[child_of_mismatch],
            )
            _write_fake_proc_entry(
                fake_proc,
                child_of_mismatch,
                comm="reused_child",
                starttime="10011",
                euid=my_euid,
            )

            # Case 2: root_pid is NOT its own PGID leader (root_pgid != root_pid and != my_pgid) -> zero killpg
            root_non_leader = 52010
            shared_pgid = 52999 if 52999 != my_pgid else 52998
            _write_fake_proc_entry(
                fake_proc,
                root_non_leader,
                comm="non_leader",
                starttime="20020",
                euid=my_euid,
            )

            pgid_map = {
                root_mismatch: root_mismatch,
                child_of_mismatch: child_of_mismatch,
                root_non_leader: shared_pgid,
            }
            kill_calls: list[tuple[int, int]] = []
            killpg_calls: list[tuple[int, int]] = []

            def fake_getpgid(pid):
                if pid not in pgid_map:
                    raise ProcessLookupError(pid)
                return pgid_map[pid]

            with (
                mock.patch.object(os, "getpgid", side_effect=fake_getpgid),
                mock.patch.object(os, "kill", side_effect=lambda p, s: kill_calls.append((p, s))),
                mock.patch.object(os, "killpg", side_effect=lambda g, s: killpg_calls.append((g, s))),
            ):
                bridge._kill_process_tree(
                    root_mismatch,
                    term_timeout=0.05,
                    proc_root=str(fake_proc),
                    expected_root_starttime="99999",
                )
                self.assertEqual([], kill_calls, "Mismatched root starttime must produce zero os.kill calls")
                self.assertEqual([], killpg_calls, "Mismatched root starttime must produce zero os.killpg calls")

                bridge._kill_process_tree(
                    root_non_leader,
                    term_timeout=0.05,
                    proc_root=str(fake_proc),
                    expected_root_starttime="20020",
                )
                self.assertEqual([], killpg_calls, "Non-leader root_pgid != root_pid must NEVER call os.killpg")
                self.assertIn((root_non_leader, signal.SIGTERM), kill_calls)
                self.assertIn((root_non_leader, signal.SIGKILL), kill_calls)


class TestC3WatchdogConfigAndNoFalsePositive(unittest.TestCase):
    """C3: Config boundary parsing & active multi-step turn anti-false-positive."""

    def test_watchdog_env_parsing_defaults_zero_and_invalid_values(self):
        with tempfile.TemporaryDirectory() as tmp:
            b_def = _load_isolated_bridge(tmp)
            self.assertEqual(300.0, b_def.BG_WAIT_TIMEOUT)
            self.assertEqual(420.0, b_def.TURN_SILENCE_TIMEOUT)
            self.assertTrue(b_def.PREEMPT_WAITING_BG)
            self.assertEqual(5.0, b_def.PREEMPT_BG_GRACE_SEC)

            b_zero = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "0",
                    "AGY_PREEMPT_WAITING_BG": "off",
                    "AGY_PREEMPT_BG_GRACE_SEC": "0",
                },
            )
            self.assertEqual(0.0, b_zero.BG_WAIT_TIMEOUT)
            self.assertEqual(0.0, b_zero.TURN_SILENCE_TIMEOUT)
            self.assertFalse(b_zero.PREEMPT_WAITING_BG)
            self.assertEqual(0.0, b_zero.PREEMPT_BG_GRACE_SEC)

            b_bad = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "not_a_number",
                    "AGY_TURN_SILENCE_TIMEOUT": "-15",
                    "AGY_PREEMPT_WAITING_BG": "false",
                    "AGY_PREEMPT_BG_GRACE_SEC": "nan",
                },
            )
            self.assertEqual(300.0, b_bad.BG_WAIT_TIMEOUT)
            self.assertEqual(420.0, b_bad.TURN_SILENCE_TIMEOUT)
            self.assertFalse(b_bad.PREEMPT_WAITING_BG)
            self.assertEqual(5.0, b_bad.PREEMPT_BG_GRACE_SEC)

    def test_active_multistep_turn_exceeding_silence_timeout_succeeds_and_clears_waiting_bg(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0.25",
                    "AGY_TURN_SILENCE_TIMEOUT": "0.25",
                },
            )
            # Advance virtual time instead of sleeping: CI scheduling must not turn
            # an active stream into a silent one. Total time is 0.44s (> both 0.25s limits).
            events = [
                {"event": "init", "conversation_id": "conv-active-1"},
                ("__ADVANCE_TIME__", 0.11),
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "Step 1 milestone"}},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                None,  # Immediate-result peek is empty; enter waiting_bg before the next gap.
                ("__ADVANCE_TIME__", 0.11),
                {"event": "step_update", "step_update": {"step_type": "tool", "state": "ACTIVE", "step_index": 2, "tool_name": "run_cmd", "tool_info": {}}},
                ("__ADVANCE_TIME__", 0.11),
                {"event": "step_update", "step_update": {"step_type": "tool", "state": "DONE", "step_index": 2, "tool_name": "run_cmd", "duration_seconds": 0.1}},
                ("__ADVANCE_TIME__", 0.11),
                {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-active-1", "response": "All done!"}},
            ]
            fake_sess = _FakeAgySession(events, cid="conv-active-1")
            sent_msgs = []
            web_events = []
            clock_start = 1000.0
            clock = [clock_start]
            waiting_bg_before_tool = []
            waiting_bg_after_tool = []

            def fake_next_event(timeout=0.25):
                if fake_sess._pushback:
                    item = fake_sess._pushback.popleft()
                else:
                    item = fake_sess._event_q.get_nowait()
                if isinstance(item, tuple) and item[0] == "__ADVANCE_TIME__":
                    clock[0] += item[1]
                    return None
                if isinstance(item, dict):
                    su = item.get("step_update") or {}
                    if su.get("step_type") == "tool" and su.get("state") == "ACTIVE":
                        waiting_bg_before_tool.append((bridge.turn_waiting_bg, bridge.turn_waiting_bg_since))
                return item

            def record_event(kind, payload):
                web_events.append((kind, payload))
                if kind == "tool_use":
                    waiting_bg_after_tool.append((bridge.turn_waiting_bg, bridge.turn_waiting_bg_since))

            with (
                mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                mock.patch.object(fake_sess, "next_event", side_effect=fake_next_event),
                mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append((a, kw)) or 101),
                mock.patch.object(bridge, "send_rich", side_effect=lambda *a, **kw: sent_msgs.append((a, kw)) or (102, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
            ):
                bridge.run_agy(
                    ADMIN_UID,
                    "long active task",
                    user_role="admin",
                    user_id=ADMIN_UID,
                    event_sink=record_event,
                )

            self.assertGreater(clock[0] - clock_start, bridge.TURN_SILENCE_TIMEOUT)
            self.assertGreater(clock[0] - clock_start, bridge.BG_WAIT_TIMEOUT)
            self.assertEqual(1, len(waiting_bg_before_tool))
            self.assertTrue(waiting_bg_before_tool[0][0])
            self.assertAlmostEqual(clock_start + 0.11, waiting_bg_before_tool[0][1])
            self.assertEqual([(False, None)], waiting_bg_after_tool)
            self.assertEqual([], fake_sess.close_calls)
            self.assertFalse(bridge.turn_running)
            self.assertFalse(bridge.turn_waiting_bg)
            self.assertIsNone(bridge.turn_waiting_bg_since)
            self.assertTrue(any(ev_t == "done" and pl.get("status") == "SUCCESS" for ev_t, pl in web_events))

    def test_empty_polls_and_push_step_images_never_refresh_last_activity_at(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "5",
                },
            )
            fake_sess = _FakeAgySession([], cid="conv-silent-1")
            img_scans = []
            sent_msgs = []
            # Controlled clock: advances 2.5s per idle poll so push_step_images fires >=2 times before 5s silence triggers
            clock = [1000.0]

            def fake_next_event(timeout=0.25):
                clock[0] += 2.5
                return None

            fake_sess.next_event = fake_next_event

            with (
                mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append((a, kw)) or 201),
                mock.patch.object(bridge, "push_step_images", side_effect=lambda *a, **kw: img_scans.append(1)),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
            ):
                bridge.run_agy(ADMIN_UID, "silent hang", user_role="admin", user_id=ADMIN_UID)

            self.assertGreaterEqual(len(img_scans), 2, "push_step_images must have run during idle polls")
            self.assertEqual([True], fake_sess.close_calls)
            self.assertTrue(any("静默超时" in str(a[1]) for a, _kw in sent_msgs))


class TestC4WatchdogTimeoutRecoveryNoFailover(unittest.TestCase):
    """C4: Dual-layer timeout recovery, no failover, RBAC retry button & group desensitization."""

    def test_bg_wait_timeout_aborts_without_failover_releases_lease_and_gives_admin_retry_button(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0.16",
                    "AGY_TURN_SILENCE_TIMEOUT": "60",
                    "AGY_TG_FALLBACK_MODELS": "fallback-m1,fallback-m2",
                },
            )
            events = [
                {"event": "init", "conversation_id": "conv-bg-hang"},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "Starting bg work"}},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
            ]
            fake_sess = _FakeAgySession(events, cid="conv-bg-hang")
            acq_calls = []
            sent_calls = []
            fake_lease = mock.Mock()

            with (
                mock.patch.object(bridge, "_acquire_session", side_effect=lambda *a, **kw: (acq_calls.append((a, kw)) or (fake_sess, False))),
                mock.patch.object(bridge.studio_ipc.ConversationLease, "try_acquire", return_value=fake_lease),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_calls.append((a, kw)) or 301),
                mock.patch.object(bridge, "send_rich", side_effect=lambda *a, **kw: (302, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
            ):
                bridge.run_agy(ADMIN_UID, "run bg wait", user_role="admin", user_id=ADMIN_UID)

            self.assertEqual(1, len(acq_calls), "Watchdog timeout must NEVER trigger retry or model failover")
            self.assertEqual([True], fake_sess.close_calls)
            self.assertFalse(bridge.turn_running)
            self.assertFalse(bridge.turn_waiting_bg)
            self.assertIsNone(bridge.turn_waiting_bg_since)
            fake_lease.release.assert_called_once()

            sc = bridge.get_scope_state(str(ADMIN_UID))
            self.assertEqual("TIMEOUT", (sc.get("last_turn") or {}).get("status"))

            timeout_msgs = [(a, kw) for a, kw in sent_calls if "后台等待超时" in str(a[1])]
            self.assertEqual(1, len(timeout_msgs))
            _args, kw = timeout_msgs[0]
            self.assertNotIn("agy produced no result", str(_args[1]))
            rm = kw.get("reply_markup")
            self.assertIsInstance(rm, dict)
            self.assertIn("action:retry", json.dumps(rm))

    def test_turn_silence_timeout_zero_steps_no_failover_and_group_readonly_redacted(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "0.16",
                    "AGY_TG_FALLBACK_MODELS": "fallback-m1,fallback-m2",
                },
            )
            secret_stderr = f"FATAL stderr path={tmp}/private.key email={SYNTH_EMAIL} quota exceeded"
            fake_sess = _FakeAgySession([], cid=None, stderr_text=secret_stderr)
            acq_calls = []
            sent_calls = []

            with (
                mock.patch.object(bridge, "_acquire_session", side_effect=lambda *a, **kw: (acq_calls.append((a, kw)) or (fake_sess, False))),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_calls.append((a, kw)) or 401),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
            ):
                bridge.run_agy(GROUP_CHAT_ID, "hello from readonly", user_role="readonly", user_id=READONLY_UID)

            # Even with 0 delivered_steps and 0 tools, watchdog MUST NOT fall into failover
            self.assertEqual(1, len(acq_calls))
            self.assertEqual([True], fake_sess.close_calls)
            self.assertFalse(bridge.turn_running)

            timeout_msgs = [(a, kw) for a, kw in sent_calls if "静默超时" in str(a[1])]
            self.assertEqual(1, len(timeout_msgs))
            msg_text = str(timeout_msgs[0][0][1])
            msg_kw = timeout_msgs[0][1]
            self.assertIsNone(msg_kw.get("reply_markup"), "Readonly user must NEVER get retry button")
            self.assertNotIn(tmp, msg_text)
            self.assertNotIn(SYNTH_EMAIL, msg_text)
            self.assertNotIn("FATAL stderr", msg_text)
            self.assertNotIn("agy produced no result", msg_text)

    def test_dm_readonly_watchdog_notice_omits_retry_button_copy(self):
        """P2: DM watchdog timeout notice only mentions retry button when `wd_kb is not None`."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "0.14",
                },
            )
            fake_sess = _FakeAgySession([], cid=None)
            sent_calls = []

            with (
                mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_calls.append((a, kw)) or 402),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
            ):
                bridge.run_agy(READONLY_UID, "readonly dm hang", user_role="readonly", user_id=READONLY_UID)

            timeout_msgs = [(a, kw) for a, kw in sent_calls if "静默超时" in str(a[1])]
            self.assertEqual(1, len(timeout_msgs))
            msg_text = str(timeout_msgs[0][0][1])
            self.assertIsNone(timeout_msgs[0][1].get("reply_markup"))
            self.assertNotIn("或点击下方按钮重试上一轮", msg_text)


class TestC5PreemptionNegativeGuardrails(unittest.TestCase):
    """C5: All 4 negative guardrails must strictly reject preemption."""

    def test_four_negative_guardrails_reject_preemption(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_PREEMPT_BG_GRACE_SEC": "5", "AGY_BUS_FAST_CHAT": "0"})
            active_scope = f"{GROUP_CHAT_ID}:{TOPIC_A}"
            orig_sess = _FakeAgySession([], cid="conv-active")

            def _seed_state(*, waiting_bg=True, waited_sec=30.0):
                with bridge.session_lock:
                    bridge.turn_running = True
                    bridge.turn_running_scope = active_scope
                    bridge.turn_running_chat = GROUP_CHAT_ID
                    bridge.turn_gen = 7
                    bridge.turn_waiting_bg = waiting_bg
                    bridge.turn_waiting_bg_since = (time.time() - waited_sec) if waiting_bg else None
                    bridge.turn_preempted_gen = None
                    bridge.cancel_requested = False
                    bridge._session_pool[active_scope] = orig_sess

            def _assert_rejected(desc, call_fn):
                close_mock = mock.Mock()
                with (
                    mock.patch.object(bridge, "close_session_async", close_mock),
                    mock.patch.object(bridge, "send", return_value=501),
                ):
                    call_fn()
                self.assertFalse(bridge.cancel_requested, desc)
                self.assertIsNone(bridge.turn_preempted_gen, desc)
                self.assertEqual(0, close_mock.call_count, desc)
                self.assertIs(orig_sess, bridge._session_pool.get(active_scope), desc)
                item = bridge.job_q.get()
                bridge.job_q.task_done()
                payload = item[3]
                prompt_val = payload[1]["prompt"] if isinstance(payload, tuple) else payload
                self.assertNotIn("[BRIDGE_NOTICE]", prompt_val, desc)

            # 1. Readonly user (same scope, waiting_bg past grace) -> MUST reject
            _seed_state(waiting_bg=True, waited_sec=30.0)
            _assert_rejected(
                "readonly same scope",
                lambda: bridge.enqueue(GROUP_CHAT_ID, "guest msg", thread_id=TOPIC_A, user_role="readonly", user_id=READONLY_UID),
            )

            # 2a. Admin cross-scope: DM while group active -> MUST reject
            _seed_state(waiting_bg=True, waited_sec=30.0)
            _assert_rejected(
                "admin DM vs group",
                lambda: bridge.enqueue(ADMIN_UID, "dm msg", user_role="admin", user_id=ADMIN_UID),
            )

            # 2b. Admin cross-scope: Topic B while Topic A active -> MUST reject
            _seed_state(waiting_bg=True, waited_sec=30.0)
            _assert_rejected(
                "admin topic B vs topic A",
                lambda: bridge.enqueue(GROUP_CHAT_ID, "topic b msg", thread_id=TOPIC_B, user_role="admin", user_id=ADMIN_UID),
            )

            # 3. Same scope admin while actively executing (turn_waiting_bg is False) -> MUST reject
            _seed_state(waiting_bg=False, waited_sec=0.0)
            _assert_rejected(
                "same scope active not waiting_bg",
                lambda: bridge.enqueue(GROUP_CHAT_ID, "active msg", thread_id=TOPIC_A, user_role="admin", user_id=ADMIN_UID),
            )

            # 4a. Same scope admin within grace period (< 5s) -> MUST reject
            _seed_state(waiting_bg=True, waited_sec=1.0)
            _assert_rejected(
                "within grace period",
                lambda: bridge.enqueue(GROUP_CHAT_ID, "too early", thread_id=TOPIC_A, user_role="admin", user_id=ADMIN_UID),
            )

            # 4b. Same scope admin when AGY_PREEMPT_WAITING_BG=0 -> MUST reject
            bridge.PREEMPT_WAITING_BG = False
            _seed_state(waiting_bg=True, waited_sec=30.0)
            _assert_rejected(
                "preempt flag disabled",
                lambda: bridge.enqueue(GROUP_CHAT_ID, "disabled preempt", thread_id=TOPIC_A, user_role="admin", user_id=ADMIN_UID),
            )

    def test_allow_preempt_false_and_internal_bus_wakes_reject_preemption(self):
        """P1 C5/C6: allow_preempt=False and Bot Bus wakes (group_mention / scheduled_handoff) never preempt waiting_bg."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_PREEMPT_BG_GRACE_SEC": "5", "AGY_BUS_FAST_CHAT": "0"})
            active_scope = f"{GROUP_CHAT_ID}:{TOPIC_A}"
            orig_sess = _FakeAgySession([], cid="conv-bus-active")

            def _seed_waiting():
                with bridge.session_lock:
                    bridge.turn_running = True
                    bridge.turn_running_scope = active_scope
                    bridge.turn_running_chat = GROUP_CHAT_ID
                    bridge.turn_gen = 11
                    bridge.turn_waiting_bg = True
                    bridge.turn_waiting_bg_since = time.time() - 45.0
                    bridge.turn_preempted_gen = None
                    bridge.cancel_requested = False
                    bridge._session_pool[active_scope] = orig_sess

            def _verify_no_preempt(label, trigger_fn):
                _seed_waiting()
                close_mock = mock.Mock()
                with (
                    mock.patch.object(bridge, "close_session_async", close_mock),
                    mock.patch.object(bridge, "send", return_value=509),
                ):
                    trigger_fn()
                self.assertEqual(0, close_mock.call_count, label)
                self.assertIsNone(bridge.turn_preempted_gen, label)
                self.assertTrue(bridge.turn_waiting_bg, label)
                self.assertIs(orig_sess, bridge._session_pool.get(active_scope), label)
                item = bridge.job_q.get()
                bridge.job_q.task_done()
                payload = item[3]
                prompt_val = payload[1]["prompt"] if isinstance(payload, tuple) else payload
                self.assertNotIn("[BRIDGE_NOTICE]", prompt_val, label)

            # 1. Explicit allow_preempt=False with same scope + admin + waiting_bg past grace
            _verify_no_preempt(
                "direct allow_preempt=False",
                lambda: bridge.enqueue(
                    GROUP_CHAT_ID,
                    "internal wake",
                    thread_id=TOPIC_A,
                    user_role="admin",
                    user_id=ADMIN_UID,
                    allow_preempt=False,
                ),
            )

            # 2. Bot Bus `group_mention` packet
            _verify_no_preempt(
                "bot bus group_mention",
                lambda: bridge._handle_bot_bus_packet(
                    {
                        "type": "group_mention",
                        "chat_id": GROUP_CHAT_ID,
                        "thread_id": TOPIC_A,
                        "from_bot": "peer_bot",
                        "hop": 1,
                        "msg_id": 9001,
                        "text_excerpt": "please check status",
                    }
                ),
            )

            # 3. Bot Bus `scheduled_handoff` packet
            _verify_no_preempt(
                "bot bus scheduled_handoff",
                lambda: bridge._handle_bot_bus_packet(
                    {
                        "type": "scheduled_handoff",
                        "chat_id": GROUP_CHAT_ID,
                        "thread_id": TOPIC_A,
                        "from_bot": "scheduler_bot",
                        "task_id": "t-1",
                        "task_name": "nightly_check",
                        "msg_id": 9002,
                        "text_excerpt": "cron summary",
                    }
                ),
            )


class TestC6SameScopePreemptionAndRace(unittest.TestCase):
    """C6: Same-scope admin preemption, M2/M3 double-send race, silent Turn A exit, gen isolation."""

    def test_preempt_waiting_bg_double_send_m2_m3_and_silent_turn_a_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={"AGY_PREEMPT_BG_GRACE_SEC": "1", "AGY_BUS_FAST_CHAT": "0"},
            )
            skey = str(ADMIN_UID)
            turn_a_events = [
                {"event": "init", "conversation_id": "conv-preempt-1"},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "Milestone sent"}},
                {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
            ]
            sess_a = _FakeAgySession(turn_a_events, cid="conv-preempt-1")
            sent_messages = []
            close_async_calls = []

            def fake_acquire(sk, *a, **kw):
                with bridge.session_lock:
                    bridge._session_pool[sk] = sess_a
                return sess_a, False

            def fake_close_async(sess, force=False):
                close_async_calls.append((sess, force))
                sess.close(force=force)

            with (
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire),
                mock.patch.object(bridge, "close_session_async", side_effect=fake_close_async),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_messages.append((a, kw)) or 601),
                mock.patch.object(bridge, "send_rich", side_effect=lambda *a, **kw: (602, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
            ):
                t_a = threading.Thread(
                    target=bridge.run_agy,
                    args=(ADMIN_UID, "Turn A prompt"),
                    kwargs={"user_role": "admin", "user_id": ADMIN_UID},
                    daemon=True,
                )
                t_a.start()

                # Wait until Turn A enters waiting_bg
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    with bridge.session_lock:
                        if bridge.turn_waiting_bg:
                            bridge.turn_waiting_bg_since = time.time() - 10.0
                            break
                    time.sleep(0.02)
                self.assertTrue(bridge.turn_waiting_bg, "Turn A should enter waiting_bg")

                # Rapid double-send M2 and M3 while Turn A is still unwinding
                bridge.enqueue(ADMIN_UID, "M2 urgent", user_role="admin", user_id=ADMIN_UID)
                bridge.enqueue(ADMIN_UID, "M3 follow-up", user_role="admin", user_id=ADMIN_UID)

                t_a.join(timeout=3.0)
                self.assertFalse(t_a.is_alive(), "Turn A must exit cleanly after preemption")

            # Only M2 triggered preemption once
            self.assertEqual(1, len(close_async_calls))
            self.assertEqual((sess_a, True), close_async_calls[0])

            # Turn A exited cleanly without polluting global cancel_requested or leaving stale gen state
            self.assertFalse(bridge.turn_running)
            self.assertFalse(bridge.turn_waiting_bg)
            self.assertIsNone(bridge.turn_waiting_bg_since)
            self.assertIsNone(bridge.turn_preempted_gen)
            self.assertFalse(bridge.cancel_requested)

            # Turn A MUST NOT send error or cancelled messages
            all_texts = [str(a[1]) for a, _kw in sent_messages]
            for txt in all_texts:
                self.assertNotIn("agy produced no result", txt)
                self.assertNotIn("Task cancelled", txt)

            # Verify queued items: M2 has [BRIDGE_NOTICE], M3 does NOT
            item_m2 = bridge.job_q.get()
            bridge.job_q.task_done()
            item_m3 = bridge.job_q.get()
            bridge.job_q.task_done()
            p_m2 = item_m2[3][1]["prompt"] if isinstance(item_m2[3], tuple) else item_m2[3]
            p_m3 = item_m3[3][1]["prompt"] if isinstance(item_m3[3], tuple) else item_m3[3]
            self.assertIn("[BRIDGE_NOTICE]", p_m2)
            self.assertIn("M2 urgent", p_m2)
            self.assertNotIn("[BRIDGE_NOTICE]", p_m3)
            self.assertEqual("M3 follow-up", p_m3)

            # M2 notice was NOT a "queued" notice
            self.assertTrue(any("已切换处理你的新消息" in t for t in all_texts))
            self.assertEqual("PREEMPTED", (bridge.get_scope_state(skey).get("last_turn") or {}).get("status"))

    def test_preempted_turn_a_with_interrupted_result_is_silent_and_m2_succeeds(self):
        """P1 C6: Real `agy` emitting interrupted `result` on SIGTERM during preemption must stay silent,
        record last_turn=PREEMPTED, emit Web aborted(preempted), and allow M2 to run to SUCCESS.
        """
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={"AGY_PREEMPT_BG_GRACE_SEC": "1", "AGY_BUS_FAST_CHAT": "0"},
            )
            skey = str(ADMIN_UID)

            class _InterruptedOnCloseSession(_FakeAgySession):
                def close(self, force=False, term_timeout=None):
                    self.close_calls.append(bool(force))
                    if not self.eof_reached:
                        # Simulate real `agy` catching SIGTERM and emitting an interrupted ERROR result before EOF
                        self._event_q.put(
                            {
                                "event": "result",
                                "result": {
                                    "status": "ERROR",
                                    "finished_reason": "interrupted",
                                    "conversation_id": self.cid,
                                },
                            }
                        )
                        self.eof_reached = True
                        self.proc.returncode = -15
                        self.proc.poll.return_value = -15
                        self._event_q.put({"event": "__eof__"})

            sess_a = _InterruptedOnCloseSession(
                [
                    {"event": "init", "conversation_id": "conv-preempt-int"},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "Started bg"}},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                ],
                cid="conv-preempt-int",
            )
            sess_m2 = _FakeAgySession(
                [
                    {"event": "init", "conversation_id": "conv-preempt-int"},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "M2 done"}},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                    {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-preempt-int", "response": "M2 done"}},
                ],
                cid="conv-preempt-int",
            )

            sent_messages = []
            web_events_a = []
            web_events_m2 = []
            acq_seq = [sess_a, sess_m2]

            def fake_acquire(sk, *a, **kw):
                s = acq_seq.pop(0)
                with bridge.session_lock:
                    bridge._session_pool[sk] = s
                return s, False

            def fake_close_async(sess, force=False):
                sess.close(force=force)

            with (
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire),
                mock.patch.object(bridge, "close_session_async", side_effect=fake_close_async),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_messages.append((a, kw)) or 611),
                mock.patch.object(bridge, "send_rich", side_effect=lambda *a, **kw: (612, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
            ):
                t_a = threading.Thread(
                    target=bridge.run_agy,
                    args=(ADMIN_UID, "Turn A bg"),
                    kwargs={
                        "user_role": "admin",
                        "user_id": ADMIN_UID,
                        "event_sink": lambda t, p: web_events_a.append((t, p)),
                    },
                    daemon=True,
                )
                t_a.start()

                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    with bridge.session_lock:
                        if bridge.turn_waiting_bg:
                            bridge.turn_waiting_bg_since = time.time() - 10.0
                            break
                    time.sleep(0.02)
                self.assertTrue(bridge.turn_waiting_bg)

                bridge.enqueue(ADMIN_UID, "M2 urgent after interrupted", user_role="admin", user_id=ADMIN_UID)
                t_a.join(timeout=3.0)
                self.assertFalse(t_a.is_alive())

                # Verify Turn A stayed completely silent and recorded PREEMPTED
                self.assertEqual("PREEMPTED", (bridge.get_scope_state(skey).get("last_turn") or {}).get("status"))
                self.assertFalse(bridge.cancel_requested)
                self.assertTrue(
                    any(t == "aborted" and p.get("reason") == "preempted" for t, p in web_events_a),
                    f"Expected Web aborted(preempted), got {web_events_a}",
                )
                for a, _kw in sent_messages:
                    txt = str(a[1])
                    self.assertNotIn("Task cancelled", txt)
                    self.assertNotIn("🛑", txt)
                    self.assertNotIn("⚠️", txt)

                # Now run dequeued M2 and assert it succeeds cleanly
                item_m2 = bridge.job_q.get()
                bridge.job_q.task_done()
                m2_payload = item_m2[3]
                m2_prompt = m2_payload[1]["prompt"] if isinstance(m2_payload, tuple) else m2_payload
                self.assertIn("[BRIDGE_NOTICE]", m2_prompt)

                bridge.run_agy(
                    ADMIN_UID,
                    m2_prompt,
                    user_role="admin",
                    user_id=ADMIN_UID,
                    event_sink=lambda t, p: web_events_m2.append((t, p)),
                )
                self.assertEqual("SUCCESS", (bridge.get_scope_state(skey).get("last_turn") or {}).get("status"))
                self.assertTrue(any(t == "done" and p.get("status") == "SUCCESS" for t, p in web_events_m2))

    def test_preempt_enqueues_m2_before_sending_switch_notice(self):
        """P2: Preemption path puts M2 into job_q BEFORE invoking network send()."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_PREEMPT_BG_GRACE_SEC": "1", "AGY_BUS_FAST_CHAT": "0"})
            skey = str(ADMIN_UID)
            sess_a = _FakeAgySession([], cid="conv-order")
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = skey
                bridge.turn_running_chat = ADMIN_UID
                bridge.turn_gen = 5
                bridge.turn_waiting_bg = True
                bridge.turn_waiting_bg_since = time.time() - 12.0
                bridge.turn_preempted_gen = None
                bridge._session_pool[skey] = sess_a

            qsize_during_send = []

            def spy_send(*a, **kw):
                qsize_during_send.append(bridge.job_q.qsize())
                return 620

            with (
                mock.patch.object(bridge, "close_session_async", return_value=None),
                mock.patch.object(bridge, "send", side_effect=spy_send),
            ):
                bridge.enqueue(ADMIN_UID, "M2 priority", user_role="admin", user_id=ADMIN_UID)

            self.assertEqual([1], qsize_during_send, "M2 must already be in job_q before send() executes")
            item = bridge.job_q.get()
            bridge.job_q.task_done()
            p_m2 = item[3][1]["prompt"] if isinstance(item[3], tuple) else item[3]
            self.assertIn("M2 priority", p_m2)


class TestC7CancelRbacStatusRedactionAndDraftUx(unittest.TestCase):
    """C7: Busy cancel button RBAC, fail-closed cancel handlers, `/status` redaction, LiveDraftStreamer UX."""

    def test_busy_queue_notice_cancel_button_rbac_in_conversational_and_status_modes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = str(ADMIN_UID)
                bridge.turn_running_chat = ADMIN_UID
                bridge.turn_waiting_bg = False

            for mode in ("conversational", "status"):
                bridge.BUS_CHAT_MODE = mode
                sent = []
                with mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent.append((a, kw)) or 701):
                    bridge.enqueue(ADMIN_UID, f"admin-{mode}", user_role="admin", user_id=ADMIN_UID)
                    bridge.enqueue(GROUP_CHAT_ID, f"ro-{mode}", user_role="readonly", user_id=READONLY_UID)

                self.assertEqual(2, len(sent))
                admin_rm = sent[0][1].get("reply_markup")
                ro_rm = sent[1][1].get("reply_markup")
                self.assertIsInstance(admin_rm, dict, f"Admin must get cancel keyboard in mode={mode}")
                self.assertIn("action:cancel", json.dumps(admin_rm))
                self.assertIsNone(ro_rm, f"Readonly must NEVER get cancel keyboard in mode={mode}")

                # Drain queue
                while not bridge.job_q.empty():
                    bridge.job_q.get()
                    bridge.job_q.task_done()

    def test_action_cancel_callback_and_slash_cancel_rbac_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = str(GROUP_CHAT_ID)
                bridge.turn_running_chat = GROUP_CHAT_ID
                bridge.cancel_requested = False

            cb_answers = []
            sent_texts = []
            cancel_mock = mock.Mock()

            with (
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: cb_answers.append((m, kw))),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_texts.append(a[1]) or 702),
                mock.patch.object(bridge, "cancel_current_task", cancel_mock),
            ):
                # Forged action:cancel from readonly and denied users
                for uid in (READONLY_UID, DENIED_UID):
                    bridge.handle_callback(
                        {
                            "id": f"cb-{uid}",
                            "from": {"id": uid},
                            "message": {"chat": {"id": GROUP_CHAT_ID}, "message_id": 88},
                            "data": "action:cancel",
                        }
                    )
                self.assertEqual(0, cancel_mock.call_count)
                self.assertFalse(bridge.cancel_requested)
                self.assertEqual(2, len(cb_answers))
                self.assertTrue(all(kw.get("show_alert") is True for _m, kw in cb_answers))

                # Forged /cancel and /stop from readonly and denied users
                for uid in (READONLY_UID, DENIED_UID):
                    bridge.handle_message(
                        {
                            "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                            "from": {"id": uid},
                            "message_id": 89,
                            "text": "/cancel",
                        }
                    )
                self.assertEqual(0, cancel_mock.call_count)
                self.assertFalse(bridge.cancel_requested)

                # Authorized admin callback succeeds
                bridge.handle_callback(
                    {
                        "id": "cb-admin",
                        "from": {"id": ADMIN_UID},
                        "message": {"chat": {"id": GROUP_CHAT_ID}, "message_id": 90},
                        "data": "action:cancel",
                    }
                )
                self.assertEqual(1, cancel_mock.call_count)

    def test_cmd_status_redacts_private_dm_scope_in_group_and_displays_waiting_bg(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = str(ADMIN_UID)
                bridge.turn_running_chat = ADMIN_UID
                bridge.turn_waiting_bg = True
                bridge.turn_waiting_bg_since = time.time() - 37.0

            sent = []
            with mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent.append((a, kw)) or 801):
                bridge.cmd_status(GROUP_CHAT_ID)
                bridge.cmd_status(ADMIN_UID)

            group_status = str(sent[0][0][1])
            dm_status = str(sent[1][0][1])

            self.assertIn("其他私聊任务（已隔离上下文）", group_status)
            self.assertIn("waiting_bg", group_status)
            self.assertNotIn(str(ADMIN_UID), group_status, "Group /status must NEVER expose private DM chat_id")

            self.assertIn("waiting_bg", dm_status)
            self.assertIn("37s", dm_status)

    def test_live_draft_streamer_clears_waiting_bg_on_thinking_and_text_delta(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            streamer = bridge.LiveDraftStreamer(ADMIN_UID, time.time(), enabled=False)
            streamer.start_next_segment(0)
            self.assertTrue(streamer.waiting_bg)

            with streamer.lock:
                _did, payload = streamer._build_status_payload_locked()
            self.assertIn("等待后台任务响应", payload)
            self.assertIn("打断", payload)
            self.assertIn("/cancel", payload)

            streamer.on_thinking("inspecting next result")
            self.assertFalse(streamer.waiting_bg)

            streamer.start_next_segment(1)
            self.assertTrue(streamer.waiting_bg)
            streamer.on_text_delta("Resumed output text")
            self.assertFalse(streamer.waiting_bg)


class TestUrgentPreemptionAndDequeueRace(unittest.TestCase):
    """Explicit urgent preemption (`/urgent`, `! <msg>`, `action:preempt:<qid>`) & enqueue<->cancel/urgent race (C1-C7)."""

    def test_c1_rbac_fail_closed_urgent_bang_and_preempt_card_zero_mutation(self):
        """C1: readonly/denied users blocked on /urgent, ! <msg>, mentions & forged callbacks; 0 state mutation."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.BOT_META.update({"bot_id": 1001, "handle": "example_main_bot", "resolved": True})
            skey = str(GROUP_CHAT_ID)
            active_sess = _FakeAgySession([], cid="conv-c1-active")
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = skey
                bridge.turn_running_chat = GROUP_CHAT_ID
                bridge.turn_gen = 15
                bridge.turn_waiting_bg = False
                bridge.turn_preempted_gen = None
                bridge.cancel_requested = False
                bridge._session_pool[skey] = active_sess

            existing_qid = bridge.job_q.put((GROUP_CHAT_ID, None, skey, "existing queued"))
            sent_calls = []
            cb_answers = []
            close_mock = mock.Mock()

            with (
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_calls.append((a, kw)) or 901),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: cb_answers.append((m, kw))),
                mock.patch.object(bridge, "close_session_async", close_mock),
            ):
                for uid, expect_reply in ((READONLY_UID, True), (DENIED_UID, False)):
                    for text in (
                        "/urgent 新任务",
                        "! 新任务",
                        "/urgent@example_main_bot 新任务",
                        "@example_main_bot /urgent 新任务",
                        "@example_main_bot ! 新任务",
                    ):
                        sent_calls.clear()
                        bridge.handle_message({
                            "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                            "from": {"id": uid},
                            "message_id": 201,
                            "text": text,
                        })
                        if expect_reply:
                            self.assertTrue(
                                any("权限不足" in str(a[1]) for a, _kw in sent_calls),
                                f"readonly {text!r} must receive RBAC denial, got {sent_calls}",
                            )
                        else:
                            self.assertEqual([], sent_calls, f"denied {text!r} must be silently rejected")

                    # Forged callbacks action:preempt:<qid> & action:cancel
                    for cb_data in (f"action:preempt:{existing_qid}", "action:cancel"):
                        cb_answers.clear()
                        bridge.handle_callback({
                            "id": f"cb-{uid}-{cb_data}",
                            "from": {"id": uid},
                            "message": {"chat": {"id": GROUP_CHAT_ID}, "message_id": 202},
                            "data": cb_data,
                        })
                        self.assertEqual(1, len(cb_answers))
                        self.assertTrue(cb_answers[0][1].get("show_alert") is True)
                        if uid == READONLY_UID:
                            self.assertIn("权限不足", cb_answers[0][1].get("text", ""))
                        else:
                            self.assertEqual("Unauthorized", cb_answers[0][1].get("text", ""))

                # Readonly queued card MUST NOT include action:preempt or action:cancel buttons
                sent_calls.clear()
                bridge.enqueue(GROUP_CHAT_ID, "ro queued q", user_role="readonly", user_id=READONLY_UID)
                self.assertEqual(1, len(sent_calls))
                self.assertIsNone(sent_calls[0][1].get("reply_markup"))

            # Zero mutation to active session, turn flags, or original queue head
            self.assertEqual(0, close_mock.call_count)
            self.assertIsNone(bridge.turn_preempted_gen)
            self.assertFalse(bridge.cancel_requested)
            self.assertIs(active_sess, bridge._session_pool.get(skey))
            self.assertEqual(2, bridge.job_q.qsize())
            first_item = bridge.job_q.get()
            bridge.job_q.task_done()
            self.assertEqual("existing queued", first_item[3])

    def test_c2_prefix_mention_parsing_group_isolation_and_punctuation_guards(self):
        """C2: Pure punctuation / no-space / empty /urgent / @bot_two ignored; @example_main_bot stripped cleanly."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.BOT_META.update({"bot_id": 1001, "handle": "example_main_bot", "resolved": True})

            normal_enqueued = []
            urgent_enqueued = []
            sent_texts = []

            with (
                mock.patch.object(bridge, "enqueue", side_effect=lambda *a, **kw: normal_enqueued.append((a, kw))),
                mock.patch.object(bridge, "enqueue_urgent", side_effect=lambda *a, **kw: urgent_enqueued.append((a, kw))),
                mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: sent_texts.append(txt) or 911),
            ):
                # 1a. Pure punctuation or missing space after ! -> normal text, NOT urgent
                for plain_txt in ("!", "!!!", "!?", "!   ", "!无空格"):
                    normal_enqueued.clear()
                    urgent_enqueued.clear()
                    bridge.handle_message({
                        "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                        "from": {"id": ADMIN_UID},
                        "message_id": 301,
                        "text": plain_txt,
                    })
                    self.assertEqual([], urgent_enqueued, f"{plain_txt!r} must NOT trigger urgent")
                    self.assertEqual(1, len(normal_enqueued), f"{plain_txt!r} must route to normal enqueue")

                # 1b. Empty /urgent -> usage hint only, zero enqueue, zero interrupt
                normal_enqueued.clear()
                urgent_enqueued.clear()
                sent_texts.clear()
                for empty_cmd in ("/urgent", "/urgent   ", "/urgent@example_main_bot", "@example_main_bot /urgent"):
                    sent_texts.clear()
                    bridge.handle_message({
                        "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                        "from": {"id": ADMIN_UID},
                        "message_id": 302,
                        "text": empty_cmd,
                    })
                    self.assertEqual([], urgent_enqueued, empty_cmd)
                    self.assertEqual([], normal_enqueued, empty_cmd)
                    self.assertTrue(any("/urgent" in t for t in sent_texts), f"Expected usage hint for {empty_cmd!r}")

                # 2. Group messages targeting @bot_two -> completely ignored
                for other_txt in (
                    "/urgent@bot_two 任务",
                    "@bot_two /urgent 任务",
                    "@bot_two ! 任务",
                ):
                    normal_enqueued.clear()
                    urgent_enqueued.clear()
                    sent_texts.clear()
                    bridge.handle_message({
                        "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                        "from": {"id": ADMIN_UID},
                        "message_id": 303,
                        "text": other_txt,
                    })
                    self.assertEqual([], urgent_enqueued, other_txt)
                    self.assertEqual([], normal_enqueued, other_txt)
                    self.assertEqual([], sent_texts, other_txt)

                # 3. Group messages targeting @example_main_bot -> stripped cleanly to body "紧急修bug"
                for my_txt in (
                    "/urgent@example_main_bot 紧急修bug",
                    "@example_main_bot /urgent 紧急修bug",
                    "@example_main_bot ! 紧急修bug",
                    "! 紧急修bug",
                ):
                    normal_enqueued.clear()
                    urgent_enqueued.clear()
                    bridge.handle_message({
                        "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                        "from": {"id": ADMIN_UID},
                        "message_id": 304,
                        "text": my_txt,
                    })
                    self.assertEqual([], normal_enqueued, my_txt)
                    self.assertEqual(1, len(urgent_enqueued), my_txt)
                    self.assertEqual("紧急修bug", urgent_enqueued[0][0][1], my_txt)

                # 4. `/urgent` and `! ` with `reply_to_message` preserve quoted reply context
                for reply_cmd, expected_body in (
                    ("/urgent 马上核查这段报错", "马上核查这段报错"),
                    ("! 立刻修复这个引用问题", "立刻修复这个引用问题"),
                ):
                    normal_enqueued.clear()
                    urgent_enqueued.clear()
                    bridge.handle_message({
                        "chat": {"id": GROUP_CHAT_ID, "type": "supergroup"},
                        "from": {"id": ADMIN_UID},
                        "message_id": 305,
                        "text": reply_cmd,
                        "reply_to_message": {
                            "message_id": 299,
                            "from": {"first_name": "Alice", "username": "alice_dev"},
                            "text": "Traceback: KeyError('session_id')",
                        },
                    })
                    self.assertEqual([], normal_enqueued, reply_cmd)
                    self.assertEqual(1, len(urgent_enqueued), reply_cmd)
                    prompt_passed = urgent_enqueued[0][0][1]
                    self.assertIn("Traceback: KeyError('session_id')", prompt_passed, reply_cmd)
                    self.assertIn(expected_body, prompt_passed, reply_cmd)

    def test_c3_active_non_waiting_bg_preemption_order_preservation_and_idle_path(self):
        """C3: Preempt active non-waiting_bg turn, kill AgySession, preserve [M_urgent, Q1, Q2], and handle idle."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload.flag")
            skey = str(ADMIN_UID)

            # Active session stuck mid-tool (turn_waiting_bg=False!) until force-closed
            m_old_started = threading.Event()
            sess_old = _FakeAgySession(
                [
                    {"event": "init", "conversation_id": "conv-c3-active"},
                    {"event": "step_update", "step_update": {"step_type": "tool", "state": "ACTIVE", "step_index": 1, "tool_name": "run_command", "tool_info": {}}},
                ],
                cid="conv-c3-active",
            )
            executed_order = []
            all_done = threading.Event()
            close_async_calls = []

            def make_quick_sess(label):
                return _FakeAgySession(
                    [
                        {"event": "init", "conversation_id": "conv-c3-active"},
                        {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-c3-active", "response": f"ok:{label}"}},
                    ],
                    cid="conv-c3-active",
                )

            def fake_acquire(sk, *a, **kw):
                # First call is M_old; subsequent calls are M_urgent, Q1, Q2
                if not m_old_started.is_set():
                    with bridge.session_lock:
                        bridge._session_pool[sk] = sess_old
                    m_old_started.set()
                    return sess_old, False
                s = make_quick_sess(len(executed_order))
                with bridge.session_lock:
                    bridge._session_pool[sk] = s
                return s, False

            orig_run_agy = bridge.run_agy

            def spy_run_agy(chat_id, prompt, **kw):
                executed_order.append(prompt)
                try:
                    return orig_run_agy(chat_id, prompt, **kw)
                finally:
                    if prompt == "Q2":
                        all_done.set()

            def fake_close_async(sess, force=False):
                close_async_calls.append((sess, force))
                sess.close(force=force)

            sent_msgs = []
            with (
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire),
                mock.patch.object(bridge, "close_session_async", side_effect=fake_close_async),
                mock.patch.object(bridge, "run_agy", side_effect=spy_run_agy),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append(str(a[1])) or 921),
                mock.patch.object(bridge, "send_rich", return_value=(922, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                t_worker = threading.Thread(target=bridge.worker, daemon=True)
                t_worker.start()

                bridge.job_q.put((ADMIN_UID, None, skey, "M_old"))
                self.assertTrue(m_old_started.wait(timeout=3.0))
                # Confirm M_old is actively running with turn_waiting_bg == False
                self.assertTrue(bridge.turn_running)
                self.assertFalse(bridge.turn_waiting_bg)

                # Queue normal Q1 and Q2 behind M_old
                bridge.job_q.put((ADMIN_UID, None, skey, "Q1"))
                bridge.job_q.put((ADMIN_UID, None, skey, "Q2"))

                # Send explicit urgent preemption while M_old is non-waiting_bg!
                bridge.enqueue_urgent(ADMIN_UID, "M_urgent", user_role="admin", user_id=ADMIN_UID)

                self.assertTrue(all_done.wait(timeout=5.0), f"Expected Q2 done; executed={executed_order}")

                # Verify idle /urgent executes cleanly with zero spurious interrupt message
                sent_msgs.clear()
                idle_done = threading.Event()
                orig_spy = spy_run_agy

                def idle_wrapper(chat_id, prompt, **kw):
                    res = orig_spy(chat_id, prompt, **kw)
                    if prompt == "M_idle":
                        idle_done.set()
                    return res

                with mock.patch.object(bridge, "run_agy", side_effect=idle_wrapper):
                    bridge.enqueue_urgent(ADMIN_UID, "M_idle", user_role="admin", user_id=ADMIN_UID)
                    self.assertTrue(idle_done.wait(timeout=3.0))

                bridge.job_q.put((ADMIN_UID, None, skey, "__RELOAD__"))
                t_worker.join(timeout=3.0)

            self.assertEqual(["M_old", "M_urgent", "Q1", "Q2", "M_idle"], executed_order)
            self.assertIn((sess_old, True), close_async_calls)
            self.assertFalse(any("已中断当前任务" in m for m in sent_msgs), f"Idle urgent must not claim interrupt: {sent_msgs}")

    def test_c4_cross_scope_isolation_never_kills_other_group_topic_bus_or_web(self):
        """C4: Urgent in scope_B never kills scope_A (other group / topic / bus / web); queues at front with notice."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            scope_b = f"{GROUP_CHAT_ID}:{TOPIC_B}"

            for active_scope, label in (
                (str(OTHER_GROUP_CHAT_ID), "other_group"),
                (f"{GROUP_CHAT_ID}:{TOPIC_A}", "other_topic"),
                ("bus:job-9981", "bus_job"),
                (f"web:{ADMIN_UID}:conv-web-1", "web_studio"),
            ):
                with self.subTest(active_scope=label):
                    sess_a = _FakeAgySession([], cid=f"conv-{label}")
                    with bridge.session_lock:
                        bridge.turn_running = True
                        bridge.turn_running_scope = active_scope
                        bridge.turn_running_chat = OTHER_GROUP_CHAT_ID
                        bridge.turn_gen = 21
                        bridge.turn_waiting_bg = False
                        bridge.turn_preempted_gen = None
                        bridge.cancel_requested = False
                        bridge._session_pool[active_scope] = sess_a

                    # Pre-populate a normal queued item so we verify put_front places urgent ahead of it
                    bridge.job_q.put((GROUP_CHAT_ID, TOPIC_B, scope_b, "normal_b1"))

                    sent_msgs = []
                    close_mock = mock.Mock()
                    with (
                        mock.patch.object(bridge, "close_session_async", close_mock),
                        mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append(str(a[1])) or 931),
                    ):
                        bridge.enqueue_urgent(
                            GROUP_CHAT_ID,
                            f"urgent_for_{label}",
                            thread_id=TOPIC_B,
                            scope_key=scope_b,
                            user_role="admin",
                            user_id=ADMIN_UID,
                        )

                    self.assertEqual(0, close_mock.call_count, f"{label} must never be killed")
                    self.assertIsNone(bridge.turn_preempted_gen, f"{label} turn_preempted_gen must remain untouched")
                    self.assertFalse(bridge.cancel_requested, f"{label} cancel_requested must remain False")
                    self.assertIs(sess_a, bridge._session_pool.get(active_scope))
                    self.assertTrue(
                        any("其他会话正在占用" in m and "未中断其他会话" in m for m in sent_msgs),
                        f"Expected clear cross-scope notice for {label}, got {sent_msgs}",
                    )

                    # Urgent item must be at queue head ahead of normal_b1
                    it1 = bridge.job_q.get()
                    bridge.job_q.task_done()
                    it2 = bridge.job_q.get()
                    bridge.job_q.task_done()
                    p1 = it1[3][1]["prompt"] if isinstance(it1[3], tuple) else it1[3]
                    self.assertEqual(f"urgent_for_{label}", p1)
                    self.assertEqual("normal_b1", it2[3])

    def test_c5_preempt_card_scope_check_stale_qid_double_click_len_and_429_cooldown(self):
        """C5: action:preempt:<qid> cross-scope guard, stale/dispatched guard, concurrent double-click, <=64B, 429 safe."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            scope_a = f"{GROUP_CHAT_ID}:{TOPIC_A}"

            sess_a = _FakeAgySession([], cid="conv-c5-a")
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = scope_a
                bridge.turn_running_chat = GROUP_CHAT_ID
                bridge.turn_gen = 30
                bridge.turn_waiting_bg = False
                bridge.turn_preempted_gen = None
                bridge.cancel_requested = False
                bridge._session_pool[scope_a] = sess_a

            # Queue items via enqueue() and verify callback_data <= 64 bytes
            enq_cards = []
            with mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: enq_cards.append((a, kw)) or 940):
                qid_a1 = bridge.enqueue(GROUP_CHAT_ID, "A1", thread_id=TOPIC_A, user_role="admin", user_id=ADMIN_UID)
                qid_b1 = bridge.enqueue(GROUP_CHAT_ID, "B1", thread_id=TOPIC_B, user_role="admin", user_id=ADMIN_UID)
                qid_a2 = bridge.enqueue(GROUP_CHAT_ID, "A2", thread_id=TOPIC_A, user_role="admin", user_id=ADMIN_UID)

            self.assertEqual(3, len(enq_cards))
            for qid_val, (_a, kw) in zip((qid_a1, qid_b1, qid_a2), enq_cards):
                kb = kw.get("reply_markup")
                self.assertIsInstance(kb, dict)
                preempt_cb = kb["inline_keyboard"][0][0]["callback_data"]
                self.assertEqual(f"action:preempt:{qid_val}", preempt_cb)
                self.assertLessEqual(len(preempt_cb.encode("utf-8")), 64)

            # 1. Cross-scope forgery: scope_a clicks qid_b1 -> rejected, 0 kills
            close_mock = mock.Mock()
            cb_answers = []
            with (
                mock.patch.object(bridge, "close_session_async", close_mock),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: cb_answers.append((m, kw))),
                mock.patch.object(bridge, "send", return_value=941),
            ):
                bridge.handle_callback({
                    "id": "cb-xscope",
                    "from": {"id": ADMIN_UID},
                    "message": {
                        "chat": {"id": GROUP_CHAT_ID, "is_forum": True},
                        "message_thread_id": TOPIC_A,
                        "is_topic_message": True,
                        "message_id": 500,
                    },
                    "data": f"action:preempt:{qid_b1}",
                })
            self.assertEqual(0, close_mock.call_count)
            self.assertIsNone(bridge.turn_preempted_gen)
            self.assertTrue(any("已过期" in kw.get("text", "") for m, kw in cb_answers if m == "answerCallbackQuery"))

            # 2. Stale / already-dispatched / nonexistent qid -> 0 kills (never kills running target itself!)
            popped_qid, _popped_item = bridge.job_q.get_entry()  # pops qid_a1 into _dispatched
            self.assertEqual(qid_a1, popped_qid)
            with (
                mock.patch.object(bridge, "close_session_async", close_mock),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: cb_answers.append((m, kw))),
                mock.patch.object(bridge, "send", return_value=942),
            ):
                for bad_qid in (qid_a1, "000000000000"):
                    bridge.handle_callback({
                        "id": f"cb-stale-{bad_qid}",
                        "from": {"id": ADMIN_UID},
                        "message": {
                            "chat": {"id": GROUP_CHAT_ID, "is_forum": True},
                            "message_thread_id": TOPIC_A,
                            "is_topic_message": True,
                            "message_id": 501,
                        },
                        "data": f"action:preempt:{bad_qid}",
                    })
            self.assertEqual(0, close_mock.call_count)
            self.assertIsNone(bridge.turn_preempted_gen)
            bridge.job_q.task_done(popped_qid)

            # 3. Concurrent double-click on valid qid_a2 -> at most 1 interrupt, 0 duplicates, 0 lost items
            barrier = threading.Barrier(2)
            double_close = []
            double_answers = []

            def click_worker(idx):
                barrier.wait(timeout=3.0)
                bridge.handle_callback({
                    "id": f"cb-dbl-{idx}",
                    "from": {"id": ADMIN_UID},
                    "message": {
                        "chat": {"id": GROUP_CHAT_ID, "is_forum": True},
                        "message_thread_id": TOPIC_A,
                        "is_topic_message": True,
                        "message_id": 502,
                    },
                    "data": f"action:preempt:{qid_a2}",
                })

            with (
                mock.patch.object(bridge, "close_session_async", side_effect=lambda s, force=False: double_close.append((s, force))),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: double_answers.append((m, kw))),
                mock.patch.object(bridge, "send", return_value=943),
            ):
                t1 = threading.Thread(target=click_worker, args=(1,))
                t2 = threading.Thread(target=click_worker, args=(2,))
                t1.start()
                t2.start()
                t1.join(timeout=3.0)
                t2.join(timeout=3.0)

            self.assertEqual(1, len(double_close), "Concurrent double-click must trigger at most one kill")
            self.assertEqual(2, bridge.job_q.qsize(), "Queue must retain both qid_a2 and qid_b1 with 0 dupes/loss")
            q_first_id, _ = bridge.job_q.get_entry()
            bridge.job_q.task_done(q_first_id)
            q_second_id, _ = bridge.job_q.get_entry()
            bridge.job_q.task_done(q_second_id)
            self.assertEqual([qid_a2, qid_b1], [q_first_id, q_second_id])

            # 4. 429 FloodWait cooldown -> zero outbound HTTP posts on enqueue card & preempt callback
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_scope = scope_a
                bridge.turn_gen = 31
                bridge.turn_preempted_gen = None
                bridge._session_pool[scope_a] = _FakeAgySession([], cid="conv-c5-429")
            bridge._tg_record_flood_wait(60, chat_id=GROUP_CHAT_ID, method="sendMessage")
            try:
                post_mock = mock.Mock()
                with (
                    mock.patch.object(bridge.http_session, "post", post_mock),
                    mock.patch.object(bridge, "close_session_async", return_value=None),
                ):
                    qid_429 = bridge.enqueue(GROUP_CHAT_ID, "A429", thread_id=TOPIC_A, user_role="admin", user_id=ADMIN_UID)
                    bridge.handle_callback({
                        "id": "cb-429",
                        "from": {"id": ADMIN_UID},
                        "message": {
                            "chat": {"id": GROUP_CHAT_ID, "is_forum": True},
                            "message_thread_id": TOPIC_A,
                            "is_topic_message": True,
                            "message_id": 503,
                        },
                        "data": f"action:preempt:{qid_429}",
                    })
                self.assertEqual(0, post_mock.call_count, "429 cooldown must short-circuit all outbound Telegram HTTP calls")
                self.assertEqual(31, bridge.turn_preempted_gen, "Preemption state transition must still succeed during 429 cooldown")
            finally:
                bridge._tg_clear_flood_wait()

    def test_c6_enqueue_cancel_and_urgent_dequeue_window_race_and_lock_stress(self):
        """C6: Deterministic dequeue->run_agy window interception for /cancel & /urgent + multi-thread deadlock stress."""
        with tempfile.TemporaryDirectory() as tmp:
            # Part 1: Deterministic barrier between job_q.get_entry() and worker() claiming session_lock -> /cancel
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_c6a.flag")
            skey = str(ADMIN_UID)

            m1_popped = threading.Event()
            release_worker = threading.Event()
            run_agy_called = []
            sent_cancel = []
            orig_get_entry = bridge.job_q.get_entry

            def gated_get_entry():
                qid, item = orig_get_entry()
                if item[3] == "M1_cancel_window":
                    m1_popped.set()
                    release_worker.wait(timeout=5.0)
                return qid, item

            with (
                mock.patch.object(bridge.job_q, "get_entry", side_effect=gated_get_entry),
                mock.patch.object(bridge, "run_agy", side_effect=lambda *a, **kw: run_agy_called.append(a[1])),
                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_cancel.append(str(a[1])) or 951),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                bridge.job_q.put((ADMIN_UID, None, skey, "M1_cancel_window"))
                self.assertTrue(m1_popped.wait(timeout=3.0), "Worker should have popped M1 into _dispatched")
                self.assertFalse(bridge.turn_running, "M1 must be in pre-session_lock window")

                # Fire /cancel right in the empty window!
                bridge.cancel_current_task(ADMIN_UID, scope_key=skey)
                release_worker.set()

                # Terminate worker cleanly
                bridge.job_q.put((ADMIN_UID, None, skey, "__RELOAD__"))
                tw.join(timeout=3.0)
                self.assertFalse(tw.is_alive())

            self.assertEqual([], run_agy_called, "M1 caught in dequeue window must NEVER start run_agy/AgySession")
            self.assertTrue(any("已终止当前任务" in m for m in sent_cancel), f"Expected cancel ack, got {sent_cancel}")
            self.assertFalse(bridge.turn_running)

        with tempfile.TemporaryDirectory() as tmp:
            # Part 2: Deterministic barrier in dequeue window -> /urgent M2 intercepts M1 and runs M2 immediately
            bridge2 = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0"})
            bridge2.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_c6b.flag")
            skey = str(ADMIN_UID)

            m1_popped = threading.Event()
            release_worker = threading.Event()
            m2_done = threading.Event()
            executed = []
            orig_get_entry2 = bridge2.job_q.get_entry

            def gated_get_entry2():
                qid, item = orig_get_entry2()
                if item[3] == "M1_urgent_window":
                    m1_popped.set()
                    release_worker.wait(timeout=5.0)
                return qid, item

            def fake_run2(chat_id, prompt, **kw):
                executed.append(prompt)
                if prompt == "M2_urgent":
                    m2_done.set()

            with (
                mock.patch.object(bridge2.job_q, "get_entry", side_effect=gated_get_entry2),
                mock.patch.object(bridge2, "run_agy", side_effect=fake_run2),
                mock.patch.object(bridge2, "send", return_value=952),
                mock.patch.object(bridge2, "perform_hot_reload", return_value=True),
            ):
                tw2 = threading.Thread(target=bridge2.worker, daemon=True)
                tw2.start()
                bridge2.job_q.put((ADMIN_UID, None, skey, "M1_urgent_window"))
                self.assertTrue(m1_popped.wait(timeout=3.0))

                bridge2.enqueue_urgent(ADMIN_UID, "M2_urgent", user_role="admin", user_id=ADMIN_UID)
                release_worker.set()
                self.assertTrue(m2_done.wait(timeout=3.0), f"M2_urgent should execute immediately; executed={executed}")

                bridge2.job_q.put((ADMIN_UID, None, skey, "__RELOAD__"))
                tw2.join(timeout=3.0)
                self.assertFalse(tw2.is_alive())

            self.assertEqual(["M2_urgent"], executed, "M1 must be skipped and M2_urgent run immediately")

        with tempfile.TemporaryDirectory() as tmp:
            # Part 3: Pre-acquire window inside run_agy (after worker claims turn_gen, before _acquire_session)
            bridge3 = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0"})
            bridge3.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_c6c.flag")
            skey = str(ADMIN_UID)

            in_setup = threading.Event()
            release_setup = threading.Event()
            acq_mock = mock.Mock()

            def gated_snapshot(**kw):
                in_setup.set()
                release_setup.wait(timeout=5.0)
                return {}

            with (
                mock.patch.object(bridge3, "snapshot_workspace_files", side_effect=gated_snapshot),
                mock.patch.object(bridge3, "_acquire_session", acq_mock),
                mock.patch.object(bridge3, "send", return_value=953),
                mock.patch.object(bridge3, "tg", return_value=None),
                mock.patch.object(bridge3, "perform_hot_reload", return_value=True),
            ):
                tw3 = threading.Thread(target=bridge3.worker, daemon=True)
                tw3.start()
                bridge3.job_q.put((ADMIN_UID, None, skey, "M1_pre_acquire"))
                self.assertTrue(in_setup.wait(timeout=3.0))

                bridge3.cancel_current_task(ADMIN_UID, scope_key=skey)
                release_setup.set()

                bridge3.job_q.put((ADMIN_UID, None, skey, "__RELOAD__"))
                tw3.join(timeout=3.0)
                self.assertFalse(tw3.is_alive())

            self.assertEqual(0, acq_mock.call_count, "Cancelled pre-claimed turn must abort before _acquire_session")
            self.assertFalse(bridge3.turn_running)

        with tempfile.TemporaryDirectory() as tmp:
            # Part 4: Multi-threaded concurrency stress (worker + cancel + urgent + promote_to_front) -> 0 deadlocks
            bridge4 = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0"})
            bridge4.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_c6d.flag")
            skey = str(ADMIN_UID)
            errors = []

            def fast_run(chat_id, prompt, **kw):
                time.sleep(0.002)

            with (
                mock.patch.object(bridge4, "run_agy", side_effect=fast_run),
                mock.patch.object(bridge4, "close_session_async", return_value=None),
                mock.patch.object(bridge4, "send", return_value=954),
                mock.patch.object(bridge4, "tg", return_value=None),
                mock.patch.object(bridge4, "perform_hot_reload", return_value=True),
            ):
                tw4 = threading.Thread(target=bridge4.worker, daemon=True)
                tw4.start()

                def stress_actor(actor_id):
                    try:
                        for i in range(20):
                            qid = bridge4.enqueue(ADMIN_UID, f"s-{actor_id}-{i}", user_role="admin", user_id=ADMIN_UID)
                            if i % 3 == 0:
                                bridge4.job_q.promote_to_front(qid, skey)
                            elif i % 3 == 1:
                                bridge4.enqueue_urgent(ADMIN_UID, f"u-{actor_id}-{i}", user_role="admin", user_id=ADMIN_UID)
                            else:
                                bridge4.cancel_current_task(ADMIN_UID, scope_key=skey)
                    except Exception as exc:
                        errors.append(exc)

                actors = [threading.Thread(target=stress_actor, args=(k,)) for k in range(4)]
                for t in actors:
                    t.start()
                for t in actors:
                    t.join(timeout=8.0)
                    self.assertFalse(t.is_alive(), "Deadlock detected in stress actor thread")

                bridge4.job_q.clear_all()
                bridge4.job_q.put((ADMIN_UID, None, skey, "__RELOAD__"))
                tw4.join(timeout=5.0)
                self.assertFalse(tw4.is_alive(), "Deadlock detected in worker thread")
                self.assertEqual([], errors)

    def test_c7_command_registration_worker_menu_hiding_and_help_docs(self):
        """C7: /urgent registered in _KNOWN_BRIDGE_COMMANDS, DM & group menus, /help; worker keeps group menu deleted."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            self.assertIn("/urgent", bridge._KNOWN_BRIDGE_COMMANDS)
            self.assertIn("urgent", [c["command"] for c in bridge._PRIVATE_COMMANDS])
            self.assertIn("urgent", [c["command"] for c in bridge._GROUP_TEAM_COMMANDS])

            fake_ok = mock.MagicMock()
            fake_ok.status_code = 200
            fake_ok.json.return_value = {"ok": True, "result": True}

            # Coordinator with groups enabled -> registers _GROUP_TEAM_COMMANDS (including urgent)
            tg_calls_coord = []
            with (
                mock.patch.object(bridge, "_current_bot_role", return_value="coordinator"),
                mock.patch.object(bridge, "_is_groups_enabled", return_value=True),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: tg_calls_coord.append((m, kw)) or fake_ok),
            ):
                self.assertTrue(bridge.register_bot_commands(force=True))
            grp_set = [kw for m, kw in tg_calls_coord if m == "setMyCommands" and kw.get("scope") == {"type": "all_group_chats"}]
            self.assertEqual(1, len(grp_set))
            self.assertIn("urgent", [c["command"] for c in grp_set[0]["commands"]])

            # Worker with groups enabled -> calls deleteMyCommands on all_group_chats (menu stays hidden!)
            tg_calls_worker = []
            with (
                mock.patch.object(bridge, "_current_bot_role", return_value="worker"),
                mock.patch.object(bridge, "_is_groups_enabled", return_value=True),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: tg_calls_worker.append((m, kw)) or fake_ok),
            ):
                self.assertTrue(bridge.register_bot_commands(force=True))
            grp_del = [kw for m, kw in tg_calls_worker if m == "deleteMyCommands" and kw.get("scope") == {"type": "all_group_chats"}]
            self.assertEqual(1, len(grp_del))
            grp_set_w = [kw for m, kw in tg_calls_worker if m == "setMyCommands" and kw.get("scope") == {"type": "all_group_chats"}]
            self.assertEqual([], grp_set_w)

            # DM and Group /help both document /urgent and !
            help_outputs = []
            with mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: help_outputs.append((cid, txt)) or 961):
                bridge.handle_message({"chat": {"id": ADMIN_UID, "type": "private"}, "from": {"id": ADMIN_UID}, "message_id": 1, "text": "/help"})
                bridge.handle_message({"chat": {"id": GROUP_CHAT_ID, "type": "supergroup"}, "from": {"id": ADMIN_UID}, "message_id": 2, "text": "/help"})
            self.assertEqual(2, len(help_outputs))
            dm_help, grp_help = help_outputs[0][1], help_outputs[1][1]
            self.assertIn("/urgent", dm_help)
            self.assertIn("!", dm_help)
            self.assertIn("/urgent", grp_help)
            self.assertIn("!", grp_help)

    def test_c3_c6_studio_ipc_interrupt_idle_no_self_suicide_and_active_preemption(self):
        """Blocker #1 regression: Web Studio tg_group_send, room_turn, and enqueue_turn interrupt_current=True."""
        # --- Part A: _studio_ipc_tg_group_send idle + worker races into Step W1 -> NO self-suicide ---
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_b1a.flag")
            skey = bridge.scope_key_for(GROUP_CHAT_ID, TOPIC_A)

            worker_in_step_w1 = threading.Event()
            release_run = threading.Event()
            done_ev = threading.Event()
            prompts_sent = []
            close_calls = []

            def fake_acquire(sk, *a, **kw):
                sess = _FakeAgySession(
                    [
                        {"event": "init", "conversation_id": "conv-b1-tg-idle"},
                        {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-b1-tg-idle", "response": "tg-idle-ok"}},
                    ],
                    cid="conv-b1-tg-idle",
                )
                orig_send_prompt = sess.send_user_prompt

                def spy_prompt(p, raw_slash=False):
                    prompts_sent.append(p)
                    orig_send_prompt(p, raw_slash=raw_slash)
                    done_ev.set()

                sess.send_user_prompt = spy_prompt
                with bridge.session_lock:
                    bridge._session_pool[sk] = sess
                return sess, False

            orig_put_front_preempt = bridge.job_q.put_front_and_mark_dispatched_preempt

            def racing_put_front_preempt(item, scope_key, **kw):
                qid, marked = orig_put_front_preempt(item, scope_key, **kw)
                # Force deterministic race: wait until worker() has ALREADY popped `qid` and entered Step W1!
                self.assertTrue(worker_in_step_w1.wait(timeout=3.0), "worker must claim new_qid in Step W1 first")
                return qid, marked

            def gated_snapshot(**kw):
                worker_in_step_w1.set()
                release_run.wait(timeout=3.0)
                return {}

            with (
                mock.patch.object(bridge, "_resolve_studio_mirror_target", return_value=(GROUP_CHAT_ID, TOPIC_A)),
                mock.patch.object(bridge.job_q, "put_front_and_mark_dispatched_preempt", side_effect=racing_put_front_preempt),
                mock.patch.object(bridge, "snapshot_workspace_files", side_effect=gated_snapshot),
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire),
                mock.patch.object(bridge, "close_session_async", side_effect=lambda s, force=False: close_calls.append((s, force))),
                mock.patch.object(bridge, "send", return_value=701),
                mock.patch.object(bridge, "send_rich", return_value=(702, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                try:
                    sc, body = bridge._studio_ipc_tg_group_send({
                        "user_id": ADMIN_UID,
                        "actor_username": "admin",
                        "content": "idle_web_tg_urgent",
                        "priority": "urgent",
                        "interrupt_current": True,
                        "mirror_human_to_tg": False,
                    })
                    release_run.set()
                    self.assertEqual(202, sc)
                    self.assertTrue(body["ok"])
                    self.assertFalse(body["interrupted_current"], "Idle interrupt_current must NOT self-preempt")
                    self.assertTrue(done_ev.wait(timeout=3.0), "New tg_group_send message must execute instead of self-suiciding")
                    self.assertEqual([], close_calls)
                    self.assertTrue(any("idle_web_tg_urgent" in p for p in prompts_sent), f"prompts={prompts_sent}")
                finally:
                    bridge.job_q.put((GROUP_CHAT_ID, TOPIC_A, skey, "__RELOAD__"))
                    tw.join(timeout=3.0)
                    self.assertFalse(tw.is_alive())

        # --- Part B: _studio_ipc_tg_group_send with active old turn in same scope -> interrupts old & runs new ---
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_b1b.flag")
            skey = bridge.scope_key_for(GROUP_CHAT_ID, TOPIC_A)

            old_started = threading.Event()
            new_done = threading.Event()
            sess_old = _FakeAgySession(
                [
                    {"event": "init", "conversation_id": "conv-b1-tg-old"},
                    {"event": "step_update", "step_update": {"step_type": "tool", "state": "ACTIVE", "step_index": 1, "tool_name": "run_command", "tool_info": {}}},
                ],
                cid="conv-b1-tg-old",
            )
            executed_prompts = []
            close_calls = []

            def fake_acquire_b(sk, *a, **kw):
                if not old_started.is_set():
                    with bridge.session_lock:
                        bridge._session_pool[sk] = sess_old
                    old_started.set()
                    return sess_old, False
                s_new = _FakeAgySession(
                    [
                        {"event": "init", "conversation_id": "conv-b1-tg-old"},
                        {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-b1-tg-old", "response": "new-done"}},
                    ],
                    cid="conv-b1-tg-old",
                )
                with bridge.session_lock:
                    bridge._session_pool[sk] = s_new
                return s_new, False

            orig_run = bridge.run_agy

            def spy_run(chat_id, prompt, **kw):
                executed_prompts.append(prompt)
                try:
                    return orig_run(chat_id, prompt, **kw)
                finally:
                    if prompt == "active_web_tg_urgent":
                        new_done.set()

            def fake_close_async(sess, force=False):
                close_calls.append((sess, force))
                sess.close(force=force)

            with (
                mock.patch.object(bridge, "_resolve_studio_mirror_target", return_value=(GROUP_CHAT_ID, TOPIC_A)),
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire_b),
                mock.patch.object(bridge, "close_session_async", side_effect=fake_close_async),
                mock.patch.object(bridge, "run_agy", side_effect=spy_run),
                mock.patch.object(bridge, "send", return_value=703),
                mock.patch.object(bridge, "send_rich", return_value=(704, "ok")),
                mock.patch.object(bridge, "push_step_images", return_value=None),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                try:
                    bridge.job_q.put((GROUP_CHAT_ID, TOPIC_A, skey, "old_tg_turn"))
                    self.assertTrue(old_started.wait(timeout=3.0))
                    sc, body = bridge._studio_ipc_tg_group_send({
                        "user_id": ADMIN_UID,
                        "actor_username": "admin",
                        "content": "active_web_tg_urgent",
                        "priority": "urgent",
                        "interrupt_current": True,
                        "mirror_human_to_tg": False,
                    })
                    self.assertEqual(202, sc)
                    self.assertTrue(body["interrupted_current"], "Must interrupt active same-scope turn")
                    self.assertTrue(new_done.wait(timeout=4.0), f"executed={executed_prompts}")
                    self.assertIn((sess_old, True), close_calls)
                    self.assertEqual(["old_tg_turn", "active_web_tg_urgent"], executed_prompts)
                finally:
                    bridge.job_q.put((GROUP_CHAT_ID, TOPIC_A, skey, "__RELOAD__"))
                    tw.join(timeout=3.0)
                    self.assertFalse(tw.is_alive())

        # --- Part C: _studio_ipc_room_turn idle race (NO self-suicide) + active room turn preemption ---
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_b1c.flag")
            room_scope = "room:demo_room"

            worker_claimed = threading.Event()
            release_room = threading.Event()
            close_calls = []

            def fake_acquire_room_idle(sk, *a, **kw):
                s = _FakeAgySession(
                    [
                        {"event": "init", "conversation_id": "conv-room-idle"},
                        {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-room-idle", "response": "room-idle-ok"}},
                    ],
                    cid="conv-room-idle",
                )
                with bridge.session_lock:
                    bridge._session_pool[sk] = s
                return s, False

            orig_pfp = bridge.job_q.put_front_and_mark_dispatched_preempt

            def racing_room_pfp(item, scope_key, **kw):
                qid, marked = orig_pfp(item, scope_key, **kw)
                self.assertTrue(worker_claimed.wait(timeout=3.0), "worker must claim room qid in Step W1 first")
                release_room.set()
                return qid, marked

            def gated_room_snapshot(**kw):
                worker_claimed.set()
                release_room.wait(timeout=3.0)
                return {}

            with (
                mock.patch.object(bridge.job_q, "put_front_and_mark_dispatched_preempt", side_effect=racing_room_pfp),
                mock.patch.object(bridge, "snapshot_workspace_files", side_effect=gated_room_snapshot),
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire_room_idle),
                mock.patch.object(bridge, "close_session_async", side_effect=lambda s, force=False: close_calls.append((s, force))),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                try:
                    sc, body = bridge._studio_ipc_room_turn({
                        "user_id": ADMIN_UID,
                        "actor_username": "admin",
                        "room_id": "demo_room",
                        "prompt": "idle_room_urgent",
                        "priority": "urgent",
                        "interrupt_current": True,
                    })
                    self.assertEqual(200, sc, body)
                    self.assertEqual("done", body["status"])
                    self.assertEqual("room-idle-ok", body["reply"])
                    self.assertFalse(body["interrupted_current"], "Idle room interrupt_current must NOT self-preempt")
                    self.assertEqual([], close_calls)
                finally:
                    bridge.job_q.put((0, None, room_scope, "__RELOAD__"))
                    tw.join(timeout=3.0)
                    self.assertFalse(tw.is_alive())

        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_b1c2.flag")
            room_scope = "room:demo_room"

            old_room_started = threading.Event()
            sess_room_old = _FakeAgySession(
                [
                    {"event": "init", "conversation_id": "conv-room-active"},
                    {"event": "step_update", "step_update": {"step_type": "tool", "state": "ACTIVE", "step_index": 1, "tool_name": "run_command", "tool_info": {}}},
                ],
                cid="conv-room-active",
            )
            close_calls = []
            old_result_holder = {}

            def fake_acquire_room_active(sk, *a, **kw):
                if not old_room_started.is_set():
                    with bridge.session_lock:
                        bridge._session_pool[sk] = sess_room_old
                    old_room_started.set()
                    return sess_room_old, False
                s_new = _FakeAgySession(
                    [
                        {"event": "init", "conversation_id": "conv-room-active"},
                        {"event": "result", "result": {"status": "SUCCESS", "conversation_id": "conv-room-active", "response": "room-urgent-ok"}},
                    ],
                    cid="conv-room-active",
                )
                with bridge.session_lock:
                    bridge._session_pool[sk] = s_new
                return s_new, False

            def fake_close_room(sess, force=False):
                close_calls.append((sess, force))
                sess.close(force=force)

            with (
                mock.patch.object(bridge, "_acquire_session", side_effect=fake_acquire_room_active),
                mock.patch.object(bridge, "close_session_async", side_effect=fake_close_room),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                try:
                    def run_old_room():
                        old_result_holder["res"] = bridge._studio_ipc_room_turn({
                            "user_id": ADMIN_UID,
                            "actor_username": "admin",
                            "room_id": "demo_room",
                            "prompt": "old_room_turn",
                        })

                    t_old = threading.Thread(target=run_old_room, daemon=True)
                    t_old.start()
                    self.assertTrue(old_room_started.wait(timeout=3.0))

                    sc_new, body_new = bridge._studio_ipc_room_turn({
                        "user_id": ADMIN_UID,
                        "actor_username": "admin",
                        "room_id": "demo_room",
                        "prompt": "urgent_room_turn",
                        "priority": "urgent",
                        "interrupt_current": True,
                    })
                    t_old.join(timeout=4.0)
                    self.assertFalse(t_old.is_alive())
                    self.assertEqual(200, sc_new, body_new)
                    self.assertEqual("room-urgent-ok", body_new["reply"])
                    self.assertTrue(body_new["interrupted_current"], "Active same-room turn must be interrupted")
                    self.assertIn((sess_room_old, True), close_calls)
                    self.assertEqual(500, old_result_holder["res"][0])
                finally:
                    bridge.job_q.put((0, None, room_scope, "__RELOAD__"))
                    tw.join(timeout=3.0)
                    self.assertFalse(tw.is_alive())

        # --- Part D: _studio_ipc_enqueue_turn guard never cancels newly enqueued web turn ---
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            cid = "conv_b1_web_0001"
            old_tid = "turn-old-0001"
            bridge._studio_ipc_buffer.create_turn(
                old_tid,
                owner_user_id=ADMIN_UID,
                actor_username="admin",
                bot_handle="test_anti_hang_bot",
                scope_key=f"web:{ADMIN_UID}:{cid}",
                cid=cid,
                source="web",
                prompt_preview="old",
            )
            with bridge.session_lock:
                bridge.turn_running = True
                bridge.turn_running_cid = cid
                bridge.turn_running_web_id = old_tid
                bridge.turn_running_scope = f"web:{ADMIN_UID}:{cid}"
                bridge.turn_running_qid = "old-qid-0001"
                bridge.cancel_requested = False

            orig_pf = bridge.job_q.put_front

            def simulate_worker_switched_to_new_turn(item, **kw):
                new_qid = orig_pf(item, **kw)
                new_web_req = item[3][1]
                # Simulate old turn finishing and worker claiming new_qid before _studio_ipc_enqueue_turn takes session_lock
                with bridge.session_lock:
                    bridge.turn_running = True
                    bridge.turn_running_qid = new_qid
                    bridge.turn_running_web_id = new_web_req["turn_id"]
                    bridge.turn_running_cid = cid
                return new_qid

            with mock.patch.object(bridge.job_q, "put_front", side_effect=simulate_worker_switched_to_new_turn):
                sc_e, body_e = bridge._studio_ipc_enqueue_turn({
                    "user_id": ADMIN_UID,
                    "actor_username": "admin",
                    "prompt": "new_web_turn",
                    "cid": cid,
                    "priority": "urgent",
                    "interrupt_current": True,
                })
            self.assertEqual(202, sc_e, body_e)
            self.assertFalse(bridge.cancel_requested, "Must NOT set cancel_requested on newly claimed web turn")
            self.assertIsNone(body_e.get("interrupted_turn_id"))

    def test_c3_c6_run_agy_send_user_prompt_broken_pipe_under_preempt_and_cancel(self):
        """Blocker #2 regression: send_user_prompt() BrokenPipeError under preempt/cancel exits cleanly without raising."""
        for trigger_kind in ("preempt", "cancel"):
            for is_web in (False, True):
                for reused_warm in (False, True):
                    with self.subTest(trigger=trigger_kind, is_web=is_web, reused_warm=reused_warm):
                        with tempfile.TemporaryDirectory() as tmp:
                            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
                            skey = f"web:{ADMIN_UID}:conv-b2" if is_web else str(ADMIN_UID)
                            sent_msgs = []
                            web_events = []

                            sess = _FakeAgySession([], cid="conv-b2")

                            def broken_send_prompt(prompt, raw_slash=False):
                                with bridge.session_lock:
                                    if trigger_kind == "preempt":
                                        bridge.turn_preempted_gen = bridge.turn_gen
                                    else:
                                        bridge.cancel_requested = True
                                raise BrokenPipeError("stdin closed by force-kill")

                            sess.send_user_prompt = broken_send_prompt
                            acq_mock = mock.Mock(return_value=(sess, reused_warm))

                            with (
                                mock.patch.object(bridge, "_acquire_session", acq_mock),
                                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append(str(a[1])) or 711),
                                mock.patch.object(bridge, "send_rich", return_value=(712, "ok")),
                                mock.patch.object(bridge, "push_step_images", return_value=None),
                                mock.patch.object(bridge, "tg", return_value=None),
                                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                                mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                            ):
                                # Must NOT raise BrokenPipeError
                                bridge.run_agy(
                                    0 if is_web else ADMIN_UID,
                                    "hello_b2",
                                    scope_key=skey,
                                    user_role="admin",
                                    user_id=ADMIN_UID,
                                    event_sink=(lambda et, ep: web_events.append((et, ep))) if is_web else None,
                                    web_turn_id="turn-b2-1" if is_web else None,
                                )

                            self.assertEqual(1, acq_mock.call_count, "Must break cleanly without retrying after preempt/cancel")
                            self.assertFalse(any("bridge error" in m for m in sent_msgs), f"Must not emit bridge error: {sent_msgs}")
                            sc = bridge.get_scope_state(skey)
                            expected_status = "PREEMPTED" if trigger_kind == "preempt" else "CANCELLED"
                            self.assertEqual(expected_status, (sc.get("last_turn") or {}).get("status"))
                            if is_web:
                                ev_types = [et for et, _ in web_events]
                                self.assertIn("aborted", ev_types)
                                self.assertNotIn("error", ev_types)
                                aborted_payload = [ep for et, ep in web_events if et == "aborted"][-1]
                                expected_reason = "preempted" if trigger_kind == "preempt" else "cancelled"
                                self.assertEqual(expected_reason, aborted_payload.get("reason"))

    def test_c6_bus_job_cancel_after_worker_preclaim_skips_popen_and_finishes_cancelled(self):
        """Blocker #3 regression: worker Step W1 pre-claim -> /cancel during _execute_bus_job prep -> 0 Popen & cancelled."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_BUS_FAST_CHAT": "0", "AGY_TG_MAX_CONCURRENT_SCOPES": "1"})
            bridge.RELOAD_TRIGGER = os.path.join(tmp, "no_reload_b3.flag")
            job_id = "job-b3-cancel01"
            bridge.bot_bus._ensure_dirs()
            bridge.bot_bus._atomic_write_json(
                bridge.bot_bus._job_path(job_id),
                {
                    "job_id": job_id,
                    "group_id": "grp-b3",
                    "from_bot": "coordinator_bot",
                    "target_bot": "test_anti_hang_bot",
                    "label": "B3 cancel prep test",
                    "prompt": "do work",
                    "workdir": bridge.WORKDIR,
                    "notify_group": False,
                    "status": "queued",
                    "cancel_requested": False,
                    "cancel_reason": "",
                    "group_delivered": False,
                    "created_at": time.time(),
                    "started_at": 0.0,
                    "finished_at": 0.0,
                    "worker_pid": 0,
                    "worker_cid": "",
                    "progress": "",
                    "result_text": "",
                    "error": "",
                    "artifacts": [],
                    "usage": {},
                },
            )

            prep_entered = threading.Event()
            cancel_applied = threading.Event()
            popen_mock = mock.Mock()

            def gated_snapshot(**kw):
                prep_entered.set()
                cancel_applied.wait(timeout=5.0)
                return {}

            with (
                mock.patch.object(bridge, "snapshot_workspace_files", side_effect=gated_snapshot),
                mock.patch.object(bridge.subprocess, "Popen", popen_mock),
                mock.patch.object(bridge, "send", return_value=721),
                mock.patch.object(bridge, "tg", return_value=None),
                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                try:
                    bridge.job_q.put((ADMIN_UID, None, f"bus:{job_id}", ("__BUS_JOB__", job_id)))
                    self.assertTrue(prep_entered.wait(timeout=3.0), "_execute_bus_job should reach prep phase")
                    # Confirm worker() Step W1 pre-claimed the bus job
                    self.assertTrue(bridge.turn_running)
                    self.assertEqual(f"bus:{job_id}", bridge.turn_running_scope)

                    # Admin fires /cancel targeting the bus job scope during preparation (before Popen).
                    # Wave C WC4 strictly prohibits cross-scope cancellation from DM without `clear_all=True`.
                    bridge.cancel_current_task(ADMIN_UID, scope_key=f"bus:{job_id}")
                    self.assertTrue(bridge.cancel_requested)
                    cancel_applied.set()

                    # Terminate worker cleanly after bus job finishes
                    bridge.job_q.put((ADMIN_UID, None, str(ADMIN_UID), "__RELOAD__"))
                    tw.join(timeout=4.0)
                    self.assertFalse(tw.is_alive())
                finally:
                    cancel_applied.set()

            self.assertEqual(0, popen_mock.call_count, "Cancelled pre-claimed bus job must NEVER call subprocess.Popen")
            final_job = bridge.bot_bus.get_job(job_id)
            self.assertIsNotNone(final_job)
            self.assertEqual("cancelled", final_job["status"], f"Bus job must finish as cancelled, got: {final_job}")
            self.assertEqual("cancelled_local", final_job["error"])
            self.assertFalse(bridge.turn_running)
            self.assertFalse(bridge.cancel_requested)
            self.assertIsNone(bridge._active_bus_job_id)


class TestDiskLivenessAndHeadOfLineWatchdog(unittest.TestCase):
    """Offline tests for agy 1.5.20 background-task stream-json HOL blocking fix (QA Contract C1–C8)."""

    @staticmethod
    def _make_conv_tree(brain_root: Path, cid: str) -> tuple[Path, Path]:
        logs_dir = brain_root / cid / ".system_generated" / "logs"
        tasks_dir = brain_root / cid / ".system_generated" / "tasks"
        logs_dir.mkdir(parents=True, exist_ok=True)
        tasks_dir.mkdir(parents=True, exist_ok=True)
        tpath = logs_dir / "transcript.jsonl"
        return tpath, tasks_dir

    @staticmethod
    def _append_jsonl(path: Path, obj: dict) -> None:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(obj, ensure_ascii=False) + "\n")

    def test_c1_path_isolation_anti_symlink_cross_session_and_historical_rejection(self):
        """C1: Reject invalid cid/sub_cid, symlinks at every level, cross-session writes, and <turn_start_line / non-RUNNING tasks."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            outside = Path(tmp) / "outside_secret.log"
            outside.write_text("initial\n", encoding="utf-8")
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "60",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                # (a) Invalid cid & traversal paths strictly rejected
                for bad_cid in ("../other-conv-01", "/etc/passwd", "short", "conv/../../etc", "conv\x00evil001"):
                    mon = bridge._TurnDiskLivenessMonitor(bad_cid, 0, now=1000.0)
                    self.assertIsNone(mon.cid, f"Invalid cid {bad_cid!r} must be rejected")
                    self.assertFalse(mon.should_probe(1010.0))
                    self.assertEqual((False, ""), mon.probe(1010.0))

                # Invalid task log names strictly rejected by regex/normalizer
                valid_cid = "conv-c1-valid001"
                for bad_task in ("../task-1.log", "/tmp/task-1.log", "other-conv-0001/task-1.log", "evil.log", "task-a/b.log"):
                    self.assertEqual("", bridge._normalize_task_log_candidate(bad_task, valid_cid))
                self.assertEqual("task-4172.log", bridge._normalize_task_log_candidate(f"{valid_cid}/task-4172", valid_cid))

                # (b) Symlinks at EVERY level must be rejected via lstat + realpath
                # b1: <BRAIN_ROOT>/<conv> is a symlink to another session
                other_cid = "conv-other-00001"
                other_tp, _ = self._make_conv_tree(brain, other_cid)
                other_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sym_conv_cid = "conv-sym-root001"
                os.symlink(brain / other_cid, brain / sym_conv_cid)
                mon_b1 = bridge._TurnDiskLivenessMonitor(sym_conv_cid, 0, now=1000.0)
                other_tp.write_text('{"type":"USER_INPUT"}\n{"type":"PLANNER_RESPONSE"}\n', encoding="utf-8")
                self.assertEqual((False, ""), mon_b1.probe(1006.0))

                # b2: .system_generated is a symlink
                sym_sys_cid = "conv-sym-sys0001"
                (brain / sym_sys_cid).mkdir()
                os.symlink(brain / other_cid / ".system_generated", brain / sym_sys_cid / ".system_generated")
                mon_b2 = bridge._TurnDiskLivenessMonitor(sym_sys_cid, 0, now=1000.0)
                self._append_jsonl(other_tp, {"type": "PLANNER_RESPONSE", "content": "grow"})
                self.assertEqual((False, ""), mon_b2.probe(1006.0))

                # b3: transcript.jsonl is a symlink to external file
                sym_tp_cid = "conv-sym-tp00001"
                tp_dir = brain / sym_tp_cid / ".system_generated" / "logs"
                tp_dir.mkdir(parents=True)
                os.symlink(outside, tp_dir / "transcript.jsonl")
                mon_b3 = bridge._TurnDiskLivenessMonitor(sym_tp_cid, 0, now=1000.0)
                with open(outside, "a", encoding="utf-8") as fh:
                    fh.write("external growth\n")
                self.assertEqual((False, ""), mon_b3.probe(1006.0))

                # b4: tasks/task-1.log is a symlink & sub_cid is a symlink
                sym_task_cid = "conv-sym-task001"
                t_tp, t_tasks = self._make_conv_tree(brain, sym_task_cid)
                sym_sub_cid = "sub-sym-target01"
                os.symlink(brain / other_cid, brain / sym_sub_cid)
                os.symlink(outside, t_tasks / "task-1.log")
                self._append_jsonl(t_tp, {
                    "step_index": 0,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "\"sleep 10\""}},
                        {"name": "invoke_subagent", "args": {"Role": "\"helper\""}},
                        {"name": "invoke_subagent", "args": {"Role": "\"helper2\""}},
                    ],
                })
                self._append_jsonl(t_tp, {
                    "step_index": 1,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "content": f"Tool is running as a background task with task id: {sym_task_cid}/task-1",
                })
                self._append_jsonl(t_tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Created the following subagent:\n{{"conversationId": "{sym_sub_cid}"}}',
                })
                self._append_jsonl(t_tp, {
                    "step_index": 3,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": 'Created the following subagent:\n{"conversationId": "../outside-sub001"}',
                })
                mon_b4 = bridge._TurnDiskLivenessMonitor(sym_task_cid, 0, now=1000.0)
                self.assertNotIn("../outside-sub001", mon_b4.active_subagents)
                with open(outside, "a", encoding="utf-8") as fh:
                    fh.write("more external bytes\n")
                self._append_jsonl(other_tp, {"type": "PLANNER_RESPONSE", "content": "other grows"})
                self.assertEqual((False, ""), mon_b4.probe(1006.0))

                # (c) + (d) End-to-end run_agy: unrelated session growth + <turn_start_line historical
                # RUNNING task & historical subagent + current-turn non-RUNNING (DONE/finished) task
                # must NEVER refresh last_activity_at -> must time out right at 10s!
                main_cid = "conv-c1-e2e00001"
                old_sub_cid = "sub-c1-old000001"
                main_tp, main_tasks = self._make_conv_tree(brain, main_cid)
                old_sub_tp, _ = self._make_conv_tree(brain, old_sub_cid)
                old_sub_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                (main_tasks / "task-old.log").write_text("old-data\n", encoding="utf-8")
                (main_tasks / "task-done.log").write_text("done-data\n", encoding="utf-8")
                (main_tasks / "task-fin.log").write_text("fin-data\n", encoding="utf-8")

                # Historical lines (< turn_start_line = 2)
                self._append_jsonl(main_tp, {
                    "step_index": 1,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "content": f"Tool is running as a background task with task id: {main_cid}/task-old",
                })
                self._append_jsonl(main_tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Created the following subagent:\n{{"conversationId": "{old_sub_cid}"}}',
                })

                bridge.update_scope_state(str(ADMIN_UID), conversation_id=main_cid)

                clock = [2000.0]
                poll_idx = [0]

                def fake_next_event(timeout=0.25):
                    poll_idx[0] += 1
                    clock[0] += 2.0
                    # Continuously grow unrelated session, historical task, historical subagent, and DONE/finished tasks
                    self._append_jsonl(other_tp, {"n": poll_idx[0]})
                    with open(main_tasks / "task-old.log", "a", encoding="utf-8") as fh:
                        fh.write("historical task growth\n")
                    self._append_jsonl(old_sub_tp, {"n": poll_idx[0]})
                    with open(main_tasks / "task-done.log", "a", encoding="utf-8") as fh:
                        fh.write("done task growth\n")
                    with open(main_tasks / "task-fin.log", "a", encoding="utf-8") as fh:
                        fh.write("finished task growth\n")
                    if poll_idx[0] == 1:
                        # Return a step_update where current-turn transcript records a DONE task & a finished task
                        self._append_jsonl(main_tp, {
                            "step_index": 10,
                            "type": "GENERIC",
                            "status": "DONE",
                            "content": f"task id: {main_cid}/task-done",
                        })
                        self._append_jsonl(main_tp, {
                            "step_index": 11,
                            "type": "GENERIC",
                            "status": "RUNNING",
                            "content": f"task id: {main_cid}/task-fin",
                        })
                        self._append_jsonl(main_tp, {
                            "step_index": 12,
                            "type": "SYSTEM_MESSAGE",
                            "status": "DONE",
                            "content": f"sender={main_cid}/task-fin finished",
                        })
                        return {
                            "event": "step_update",
                            "step_update": {
                                "step_type": "tool",
                                "state": "DONE",
                                "step_index": 10,
                                "tool_name": "run_command",
                                "duration_seconds": 0.1,
                            },
                        }
                    return None

                fake_sess = _FakeAgySession([], cid=main_cid, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                fake_sess.next_event = fake_next_event
                sent_msgs = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append((a, kw)) or 901),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "c1 test", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], fake_sess.close_calls)
                # Poll 1 happened at t=2002 (stdout event), then 5 silent polls (+10s -> t=2012) triggered timeout
                self.assertEqual(2012.0, clock[0])
                self.assertTrue(any("静默超时" in str(a[1]) for a, _kw in sent_msgs))

    def test_c2_strict_byte_growth_anti_mtime_preexisting_file_and_dead_session(self):
        """C2: utime/touch, 0-byte writes, truncation, preexisting 5KB task-old.log, and dead sess never refresh liveness."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "60",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-c2-growth01"
                tp, tasks_dir = self._make_conv_tree(brain, cid)
                # (b) Pre-existing 5KB task-old.log before turn starts + preexisting transcript line
                pre_log = tasks_dir / "task-old.log"
                pre_log.write_bytes(b"X" * 5120)
                self._append_jsonl(tp, {
                    "step_index": 5,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "content": f"task id: {cid}/task-old",
                })
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid)

                # (a) utime/touch, 0-byte write, truncation (st_size <= baseline) must NEVER refresh
                clock = [3000.0]
                polls = [0]

                def fake_next_event_a(timeout=0.25):
                    polls[0] += 1
                    clock[0] += 2.5
                    if polls[0] == 1:
                        # touch / mtime bump only
                        os.utime(tp, (clock[0] + 999, clock[0] + 999))
                        os.utime(pre_log, (clock[0] + 999, clock[0] + 999))
                    elif polls[0] == 2:
                        # 0-byte write
                        with open(tp, "ab") as fh:
                            fh.write(b"")
                    elif polls[0] == 3:
                        # Truncate below baseline
                        with open(tp, "r+b") as fh:
                            fh.truncate(10)
                    return None

                sess_a = _FakeAgySession([], cid=cid, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_a.next_event = fake_next_event_a
                sent_a = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_a, False)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_a.append((a, kw)) or 902),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "c2 anti mtime", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], sess_a.close_calls)
                self.assertEqual(3010.0, clock[0], "utime/0-byte/truncate/preexisting 5KB must NEVER extend past 10s")
                self.assertTrue(any("静默超时" in str(a[1]) for a, _kw in sent_a))

                # (c) sess.is_alive() == False with residual disk growth must NEVER refresh
                cid_dead = "conv-c2-dead0001"
                tp_dead, _ = self._make_conv_tree(brain, cid_dead)
                tp_dead.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid_dead)
                clock_c = [4000.0]

                sess_dead = _FakeAgySession([], cid=cid_dead, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_dead.eof_reached = True  # is_alive() -> False

                def fake_next_event_dead(timeout=0.25):
                    clock_c[0] += 2.5
                    self._append_jsonl(tp_dead, {"type": "PLANNER_RESPONSE", "content": f"orphan-{clock_c[0]}"})
                    return None

                sess_dead.next_event = fake_next_event_dead
                sent_c = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock_c[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_dead, False)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_c.append((a, kw)) or 903),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "c2 dead sess", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], sess_dead.close_calls)
                self.assertEqual(4010.0, clock_c[0], "Dead session must NEVER refresh via residual disk growth")

    def test_c3_hard_ceiling_env_parsing_and_runaway_log_flood_termination(self):
        """C3: AGY_TURN_ACTIVE_BG_MAX_TIMEOUT parsing (default/invalid/0) and immediate kill at hard ceiling."""
        with tempfile.TemporaryDirectory() as tmp:
            # (a) Default, invalid/negative/nan/inf fallback to 1800.0, and 0 disables disk liveness
            b_def = _load_isolated_bridge(tmp, extra_env={"AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": ""})
            self.assertEqual(1800.0, b_def.TURN_ACTIVE_BG_MAX_TIMEOUT)
            for bad_val in ("invalid", "-10", "nan", "inf", "-inf"):
                b_bad = _load_isolated_bridge(tmp, extra_env={"AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": bad_val})
                self.assertEqual(1800.0, b_bad.TURN_ACTIVE_BG_MAX_TIMEOUT, f"bad_val={bad_val!r}")

            brain = Path(tmp) / "brain"
            brain.mkdir()

            # Zero disables disk liveness completely
            b_zero = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "0",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            self.assertEqual(0.0, b_zero.TURN_ACTIVE_BG_MAX_TIMEOUT)
            with mock.patch.object(b_zero, "BRAIN_ROOT", str(brain)):
                cid_z = "conv-c3-zero0001"
                tp_z, _ = self._make_conv_tree(brain, cid_z)
                tp_z.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                b_zero.update_scope_state(str(ADMIN_UID), conversation_id=cid_z)
                clock_z = [5000.0]
                sess_z = _FakeAgySession([], cid=cid_z, capabilities=b_zero.agent_driver.AGY_CAPABILITIES)

                def next_z(timeout=0.25):
                    clock_z[0] += 2.5
                    self._append_jsonl(tp_z, {"type": "PLANNER_RESPONSE", "content": "flood"})
                    return None

                sess_z.next_event = next_z
                with (
                    mock.patch.object(b_zero.time, "time", side_effect=lambda: clock_z[0]),
                    mock.patch.object(b_zero, "_acquire_session", return_value=(sess_z, False)),
                    mock.patch.object(b_zero, "send", return_value=910),
                    mock.patch.object(b_zero, "push_step_images", return_value=None),
                    mock.patch.object(b_zero, "tg", return_value=None),
                    mock.patch.object(b_zero, "tg_send_in_route", return_value=None),
                ):
                    b_zero.run_agy(ADMIN_UID, "c3 zero disabled", user_role="admin", user_id=ADMIN_UID)
                self.assertEqual(5010.0, clock_z[0], "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT=0 must disable disk extension")

            # (b) Runaway log flood: silence=10, max=25, interval=5 -> MUST kill IMMEDIATELY at t=25 (NOT 25+10=35!)
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "25",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                    "AGY_TG_FALLBACK_MODELS": "fallback-m1,fallback-m2",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid_f = "conv-c3-flood001"
                tp_f, _ = self._make_conv_tree(brain, cid_f)
                tp_f.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid_f)
                clock_f = [6000.0]
                sess_f = _FakeAgySession([], cid=cid_f, capabilities=bridge.agent_driver.AGY_CAPABILITIES)

                def next_flood(timeout=0.25):
                    clock_f[0] += 1.0
                    # Append every second (so refresh occurs at t=6005, 6010, 6015, 6020, and ceiling hits at t=6025!)
                    self._append_jsonl(tp_f, {"type": "PLANNER_RESPONSE", "t": clock_f[0]})
                    return None

                sess_f.next_event = next_flood
                acq_calls = []
                sent_f = []
                web_events = []
                fake_lease = mock.Mock()
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock_f[0]),
                    mock.patch.object(
                        bridge,
                        "_acquire_session",
                        side_effect=lambda *a, **kw: (acq_calls.append(1) or (sess_f, False)),
                    ),
                    mock.patch.object(bridge.studio_ipc.ConversationLease, "try_acquire", return_value=fake_lease),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_f.append((a, kw)) or 911),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(
                        ADMIN_UID,
                        "runaway log flood",
                        user_role="admin",
                        user_id=ADMIN_UID,
                        event_sink=lambda t, p: web_events.append((t, p)),
                    )

                self.assertEqual(6025.0, clock_f[0], "Must terminate immediately at MAX=25s, never delayed to MAX+SILENCE")
                self.assertEqual(1, len(acq_calls), "Hard ceiling timeout must NEVER failover")
                self.assertEqual([True], sess_f.close_calls)
                fake_lease.release.assert_called_once()
                self.assertFalse(bridge.turn_running)
                sc = bridge.get_scope_state(str(ADMIN_UID))
                self.assertEqual("TIMEOUT", (sc.get("last_turn") or {}).get("status"))
                self.assertTrue(
                    any(t == "error" and p.get("reason") == "turn_active_bg_max_timeout" for t, p in web_events),
                    f"Expected turn_active_bg_max_timeout web error, got {web_events}",
                )

                # (c) Refresh right at MAX - 1s (t=24s) then silence: MUST STILL kill at t=25s (NOT t=24+10=34s)!
                cid_edge = "conv-c3-edge0001"
                tp_e, _ = self._make_conv_tree(brain, cid_edge)
                tp_e.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid_edge)
                clock_e = [6500.0]
                sess_e = _FakeAgySession([], cid=cid_edge, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                bridge.TURN_DISK_LIVENESS_INTERVAL = 4.0

                def next_edge(timeout=0.25):
                    clock_e[0] += 1.0
                    elapsed = clock_e[0] - 6500.0
                    # Grow through t=24s (refresh at 4, 8, 12, 16, 20, 24), then stop at t=25s
                    if elapsed <= 24.0:
                        self._append_jsonl(tp_e, {"type": "PLANNER_RESPONSE", "t": elapsed})
                    return None

                sess_e.next_event = next_edge
                web_e = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock_e[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_e, False)),
                    mock.patch.object(bridge, "send", return_value=912),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(
                        ADMIN_UID,
                        "c3 max-1 refresh edge",
                        user_role="admin",
                        user_id=ADMIN_UID,
                        event_sink=lambda t, p: web_e.append((t, p)),
                    )
                self.assertEqual(6525.0, clock_e[0], "Refresh at MAX-1s must STILL terminate at exact MAX=25s")
                self.assertTrue(any(t == "error" and p.get("reason") == "turn_active_bg_max_timeout" for t, p in web_e))

    def test_c4_hol_blocking_positive_liveness_single_source_true_hang_and_rate_limit(self):
        """C4: HOL stdout silence > TURN_SILENCE_TIMEOUT survives via disk growth (no duplicate push), real hang kills on time, probe rate-limited."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "60",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                # (a) Positive HOL blocking: task-4172.log + transcript.jsonl (with PLANNER_RESPONSE) + subagent grow
                # during 25s of stdout silence (>10s silence timeout), then stdout recovers at t=25s -> SUCCESS, single delivery!
                cid = "conv-c4-hol00001"
                sub_cid = "sub-c4-hol000001"
                tp, tasks_dir = self._make_conv_tree(brain, cid)
                sub_tp, _ = self._make_conv_tree(brain, sub_cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                task_log = tasks_dir / "task-4172.log"
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid)

                clock = [7000.0]
                sent_tg = []
                sent_rich = []
                final_events = collections.deque([
                    {"event": "init", "conversation_id": cid},
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "ACTIVE",
                            "step_index": 4172,
                            "tool_name": "run_command",
                            "tool_info": {},
                        },
                    },
                ])
                unblocked = [False]
                premature_sends_during_silence = []

                def next_hol(timeout=0.25):
                    if final_events:
                        return final_events.popleft()
                    clock[0] += 1.0
                    elapsed = clock[0] - 7000.0
                    if elapsed == 4.0:
                        # Background task starts & writes RUNNING entry + subagent spawn (real PLANNER_RESPONSE attribution)
                        self._append_jsonl(tp, {
                            "step_index": 4171,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [
                                {"name": "run_command", "args": {"CommandLine": "\"long_job\""}},
                                {"name": "invoke_subagent", "args": {"Role": "\"worker\""}},
                            ],
                        })
                        self._append_jsonl(tp, {
                            "step_index": 4172,
                            "type": "GENERIC",
                            "status": "RUNNING",
                            "content": f"Tool is running as a background task with task id: {cid}/task-4172",
                        })
                        self._append_jsonl(tp, {
                            "step_index": 4173,
                            "type": "GENERIC",
                            "status": "DONE",
                            "content": f'Created the following subagent:\n{{"conversationId": "{sub_cid}"}}',
                        })
                        task_log.write_text("line 1\n", encoding="utf-8")
                    elif elapsed == 10.0:
                        with open(task_log, "a", encoding="utf-8") as fh:
                            fh.write("line 2 progress\n")
                    elif elapsed == 15.0:
                        # New PLANNER_RESPONSE written to transcript.jsonl while stdout still blocked
                        self._append_jsonl(tp, {
                            "step_index": 4174,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "content": "INTERNAL_TRANSCRIPT_ONLY_NEVER_PUSH_EARLY",
                        })
                        if sent_tg or sent_rich:
                            premature_sends_during_silence.append((len(sent_tg), len(sent_rich)))
                    elif elapsed == 20.0:
                        # Turn-spawned subagent makes progress (must extend silence past t=25 to t=28!)
                        self._append_jsonl(sub_tp, {"type": "PLANNER_RESPONSE", "content": "subagent progress"})
                    elif elapsed == 28.0 and not unblocked[0]:
                        unblocked[0] = True
                        # Before unblocking, ZERO Telegram messages should have been pushed from transcript
                        if sent_tg or sent_rich:
                            premature_sends_during_silence.append((len(sent_tg), len(sent_rich)))
                        final_events.extend([
                            {
                                "event": "step_update",
                                "step_update": {
                                    "step_type": "agent_response",
                                    "state": "ACTIVE",
                                    "step_index": 4175,
                                    "text_delta": "Final HOL answer delivered once.",
                                },
                            },
                            {
                                "event": "step_update",
                                "step_update": {
                                    "step_type": "agent_response",
                                    "state": "DONE",
                                    "step_index": 4175,
                                },
                            },
                            {
                                "event": "result",
                                "result": {
                                    "status": "SUCCESS",
                                    "conversation_id": cid,
                                    "response": "Final HOL answer delivered once.",
                                },
                            },
                        ])
                        return final_events.popleft()
                    return None

                sess_hol = _FakeAgySession([], cid=cid, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_hol.next_event = next_hol
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_hol, False)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_tg.append((a, kw)) or 920),
                    mock.patch.object(bridge, "send_rich", side_effect=lambda *a, **kw: sent_rich.append((a, kw)) or (921, "ok")),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                    mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "c4 hol recovery", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([], sess_hol.close_calls, "HOL-blocked turn with disk growth must NOT be killed")
                self.assertEqual([], premature_sends_during_silence, "Must NEVER prematurely push transcript text")
                self.assertEqual("SUCCESS", (bridge.get_scope_state(str(ADMIN_UID)).get("last_turn") or {}).get("status"))
                all_delivered = [str(a[1]) for a, _kw in sent_tg] + [str(a[1]) for a, _kw in sent_rich]
                self.assertEqual(1, sum("Final HOL answer delivered once." in txt for txt in all_delivered))
                self.assertFalse(any("INTERNAL_TRANSCRIPT_ONLY_NEVER_PUSH_EARLY" in txt for txt in all_delivered))

                # (b) Grows once at t=5 then freezes -> accurate turn_silence_timeout at t=15 (5 + 10)
                cid_hang = "conv-c4-hang0001"
                tp_h, _ = self._make_conv_tree(brain, cid_hang)
                tp_h.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid_hang)
                clock_h = [8000.0]
                sess_h = _FakeAgySession([], cid=cid_hang, capabilities=bridge.agent_driver.AGY_CAPABILITIES)

                def next_hang(timeout=0.25):
                    clock_h[0] += 1.0
                    if clock_h[0] == 8004.0:
                        self._append_jsonl(tp_h, {"type": "PLANNER_RESPONSE", "content": "one-time growth"})
                    return None

                sess_h.next_event = next_hang
                sent_h = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock_h[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_h, False)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_h.append((a, kw)) or 922),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "c4 true hang", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], sess_h.close_calls)
                self.assertEqual(8015.0, clock_h[0], "Growth at t=5 + 10s freeze must timeout at t=15s")
                self.assertTrue(any("静默超时" in str(a[1]) for a, _kw in sent_h))

                # (c) 250ms poll loop over 10s (40 polls) -> disk probe strictly rate-limited (<= 2 calls)
                cid_rl = "conv-c4-rate0001"
                tp_rl, _ = self._make_conv_tree(brain, cid_rl)
                tp_rl.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid_rl)
                clock_rl = [9000.0]
                poll_count = [0]
                probe_calls = []
                orig_probe = bridge._TurnDiskLivenessMonitor.probe

                def spy_probe(self_mon, now):
                    probe_calls.append(now)
                    return orig_probe(self_mon, now)

                sess_rl = _FakeAgySession([], cid=cid_rl, capabilities=bridge.agent_driver.AGY_CAPABILITIES)

                def next_rl(timeout=0.25):
                    poll_count[0] += 1
                    clock_rl[0] += 0.25
                    return None

                sess_rl.next_event = next_rl
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock_rl[0]),
                    mock.patch.object(bridge._TurnDiskLivenessMonitor, "probe", spy_probe),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_rl, False)),
                    mock.patch.object(bridge, "send", return_value=923),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "c4 rate limit", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual(40, poll_count[0])
                self.assertEqual([9005.0, 9010.0], probe_calls, "40 polls over 10s must probe strictly every 5s")

    def test_c5_waiting_bg_silence_coordination_and_preemption_preserved(self):
        """C5: BG_WAIT_TIMEOUT > TURN_SILENCE_TIMEOUT not preempted at 420s; BG_WAIT_TIMEOUT=0 falls back; global turn_waiting_bg* untouched during disk refresh."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()

            # (a) BG_WAIT_TIMEOUT=600 > TURN_SILENCE_TIMEOUT=420 -> 420s must NOT kill, 600s triggers bg_wait_timeout
            b_a = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "600",
                    "AGY_TURN_SILENCE_TIMEOUT": "420",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "1800",
                },
            )
            with mock.patch.object(b_a, "BRAIN_ROOT", str(brain)):
                cid_a = "conv-c5-coord001"
                clock_a = [10000.0]
                evs_a = collections.deque([
                    {"event": "init", "conversation_id": cid_a},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "waiting bg"}},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                ])
                sess_a = _FakeAgySession([], cid=cid_a, capabilities=b_a.agent_driver.AGY_CAPABILITIES)
                entered_bg = [False]

                def next_a(timeout=0.25):
                    if evs_a:
                        return evs_a.popleft()
                    if not entered_bg[0]:
                        # peek_immediate_result calls next_event once right after DONE; return None without advancing clock
                        entered_bg[0] = True
                        return None
                    clock_a[0] += 60.0
                    return None

                sess_a.next_event = next_a
                web_a = []
                with (
                    mock.patch.object(b_a.time, "time", side_effect=lambda: clock_a[0]),
                    mock.patch.object(b_a, "_acquire_session", return_value=(sess_a, False)),
                    mock.patch.object(b_a, "send", return_value=930),
                    mock.patch.object(b_a, "send_rich", return_value=(931, "ok")),
                    mock.patch.object(b_a, "push_step_images", return_value=None),
                    mock.patch.object(b_a, "tg", return_value=None),
                    mock.patch.object(b_a, "tg_send_in_route", return_value=None),
                ):
                    b_a.run_agy(
                        ADMIN_UID,
                        "c5a bg > silence",
                        user_role="admin",
                        user_id=ADMIN_UID,
                        event_sink=lambda t, p: web_a.append((t, p)),
                        web_turn_id="web-c5a",
                    )

                self.assertEqual(10600.0, clock_a[0], "Must survive 420s silence and trigger bg_wait_timeout at 600s")
                self.assertTrue(any(t == "error" and p.get("reason") == "bg_wait_timeout" for t, p in web_a))

            # (b) BG_WAIT_TIMEOUT=0 in waiting_bg -> falls back to TURN_SILENCE_TIMEOUT (420s)
            b_b = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "420",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "1800",
                },
            )
            with mock.patch.object(b_b, "BRAIN_ROOT", str(brain)):
                cid_b = "conv-c5-zero0001"
                clock_b = [20000.0]
                evs_b = collections.deque([
                    {"event": "init", "conversation_id": cid_b},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "waiting bg zero"}},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                ])
                sess_b = _FakeAgySession([], cid=cid_b, capabilities=b_b.agent_driver.AGY_CAPABILITIES)
                entered_b = [False]

                def next_b(timeout=0.25):
                    if evs_b:
                        return evs_b.popleft()
                    if not entered_b[0]:
                        entered_b[0] = True
                        return None
                    clock_b[0] += 60.0
                    return None

                sess_b.next_event = next_b
                web_b = []
                with (
                    mock.patch.object(b_b.time, "time", side_effect=lambda: clock_b[0]),
                    mock.patch.object(b_b, "_acquire_session", return_value=(sess_b, False)),
                    mock.patch.object(b_b, "send", return_value=932),
                    mock.patch.object(b_b, "send_rich", return_value=(933, "ok")),
                    mock.patch.object(b_b, "push_step_images", return_value=None),
                    mock.patch.object(b_b, "tg", return_value=None),
                    mock.patch.object(b_b, "tg_send_in_route", return_value=None),
                ):
                    b_b.run_agy(
                        ADMIN_UID,
                        "c5b bg=0 fallback",
                        user_role="admin",
                        user_id=ADMIN_UID,
                        event_sink=lambda t, p: web_b.append((t, p)),
                        web_turn_id="web-c5b",
                    )

                self.assertEqual(20420.0, clock_b[0], "BG_WAIT_TIMEOUT=0 must fall back to TURN_SILENCE_TIMEOUT=420s")
                self.assertTrue(any(t == "error" and p.get("reason") == "turn_silence_timeout" for t, p in web_b))

            # (c) Disk growth refreshes local waiting_bg_since (preventing 300s kill),
            # while global turn_waiting_bg & turn_waiting_bg_since remain untouched and admin preemption succeeds!
            b_c = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "300",
                    "AGY_TURN_SILENCE_TIMEOUT": "420",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "1800",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                    "AGY_PREEMPT_BG_GRACE_SEC": "5",
                    "AGY_BUS_FAST_CHAT": "0",
                },
            )
            with mock.patch.object(b_c, "BRAIN_ROOT", str(brain)):
                cid_c = "conv-c5-preempt1"
                tp_c, _ = self._make_conv_tree(brain, cid_c)
                tp_c.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                b_c.update_scope_state(str(ADMIN_UID), conversation_id=cid_c)

                clock_c = [30000.0]
                evs_c = collections.deque([
                    {"event": "init", "conversation_id": cid_c},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "milestone"}},
                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                ])
                sess_c = _FakeAgySession([], cid=cid_c, capabilities=b_c.agent_driver.AGY_CAPABILITIES)
                entered_c = [False]
                observed_global_since = []
                preempt_triggered = [False]

                def next_c(timeout=0.25):
                    if evs_c:
                        return evs_c.popleft()
                    if not entered_c[0]:
                        entered_c[0] = True
                        return None
                    clock_c[0] += 100.0
                    elapsed = clock_c[0] - 30000.0
                    # Record global turn_waiting_bg_since after each step
                    observed_global_since.append((elapsed, b_c.turn_waiting_bg, b_c.turn_waiting_bg_since))
                    if elapsed <= 400.0:
                        # Grow transcript every 100s -> survives well past 300s BG_WAIT_TIMEOUT!
                        self._append_jsonl(tp_c, {"type": "PLANNER_RESPONSE", "elapsed": elapsed})
                    if elapsed == 400.0 and not preempt_triggered[0]:
                        preempt_triggered[0] = True
                        # Trigger same-scope admin preemption while disk-refreshed waiting_bg is past 300s!
                        b_c.enqueue(ADMIN_UID, "M2 admin preempts refreshed waiting_bg", user_role="admin", user_id=ADMIN_UID)
                    return None

                sess_c.next_event = next_c

                def fake_acq_c(sk, *a, **kw):
                    with b_c.session_lock:
                        b_c._session_pool[sk] = sess_c
                    return sess_c, False

                close_async_calls = []
                with (
                    mock.patch.object(b_c.time, "time", side_effect=lambda: clock_c[0]),
                    mock.patch.object(b_c, "_acquire_session", side_effect=fake_acq_c),
                    mock.patch.object(b_c, "close_session_async", side_effect=lambda s, force=False: (close_async_calls.append(force) or s.close(force=force))),
                    mock.patch.object(b_c, "send", return_value=934),
                    mock.patch.object(b_c, "send_rich", return_value=(935, "ok")),
                    mock.patch.object(b_c, "push_step_images", return_value=None),
                    mock.patch.object(b_c, "tg", return_value=None),
                    mock.patch.object(b_c, "tg_send_in_route", return_value=None),
                ):
                    b_c.run_agy(ADMIN_UID, "c5c waiting_bg + disk refresh", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual(30400.0, clock_c[0], "Must survive past 300s via disk growth until preempted at 400s")
                self.assertEqual([True], close_async_calls)
                self.assertEqual("PREEMPTED", (b_c.get_scope_state(str(ADMIN_UID)).get("last_turn") or {}).get("status"))
                # Verify global turn_waiting_bg stayed True and turn_waiting_bg_since stayed pinned at 30000.0!
                for el, flag, since_val in observed_global_since:
                    self.assertTrue(flag, f"Global turn_waiting_bg must remain True at elapsed={el}")
                    self.assertEqual(30000.0, since_val, f"Global turn_waiting_bg_since must NOT drift at elapsed={el}")

    def test_c6_non_agy_driver_fail_closed_zero_brain_root_access(self):
        """C6: Non-agy driver (supports_transcript_liveness=False) makes ZERO accesses to BRAIN_ROOT and times out normally."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "60",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            # Verify capability defaults & external driver matrices
            self.assertFalse(bridge.agent_driver.DriverCapabilities(engine_name="custom").supports_transcript_liveness)
            self.assertTrue(bridge.agent_driver.AGY_CAPABILITIES.supports_transcript_liveness)
            import external_drivers  # noqa: E402
            self.assertFalse(external_drivers.HERMES_LOCAL_CAPABILITIES.supports_transcript_liveness)
            self.assertFalse(external_drivers.HERMES_REMOTE_CAPABILITIES.supports_transcript_liveness)
            self.assertFalse(external_drivers.HTTP_EXTERNAL_CAPABILITIES.supports_transcript_liveness)

            cid = "conv-c6-ext00001"
            tp, tasks_dir = self._make_conv_tree(brain, cid)
            tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
            task_log = tasks_dir / "task-1.log"
            task_log.write_text("seed\n", encoding="utf-8")

            ext_caps = bridge.agent_driver.DriverCapabilities(
                engine_name="external_cli",
                supports_compact=False,
                supports_transcript_liveness=False,
            )

            class _DummyExtDriver(bridge.agent_driver.AgentDriver):
                name = "external_cli"
                capabilities = ext_caps

                def spawn_session(self, *a, **kw):
                    raise AssertionError("not spawned directly")

            bridge.agent_driver.register_driver("external_cli", _DummyExtDriver(), overwrite=True)
            try:
                with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "external_cli"}, clear=False):
                    with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                        bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid)
                        clock = [40000.0]
                        sess_ext = _FakeAgySession([], cid=cid, capabilities=ext_caps, driver_name="external_cli")

                        brain_str = str(brain)
                        brain_accesses = []
                        orig_lstat = os.lstat
                        orig_stat = os.stat
                        orig_exists = os.path.exists

                        def spy_lstat(p, *a, **kw):
                            if str(p).startswith(brain_str):
                                brain_accesses.append(("lstat", str(p)))
                            return orig_lstat(p, *a, **kw)

                        def spy_stat(p, *a, **kw):
                            if str(p).startswith(brain_str):
                                brain_accesses.append(("stat", str(p)))
                            return orig_stat(p, *a, **kw)

                        def spy_exists(p):
                            if str(p).startswith(brain_str):
                                brain_accesses.append(("exists", str(p)))
                            return orig_exists(p)

                        def next_ext(timeout=0.25):
                            clock[0] += 2.5
                            # Write directly via fd outside spy so file genuinely grows under BRAIN_ROOT/<cid>
                            with open(tp, "a", encoding="utf-8") as fh:
                                fh.write(json.dumps({"t": clock[0]}) + "\n")
                            with open(task_log, "a", encoding="utf-8") as fh:
                                fh.write("growing\n")
                            return None

                        sess_ext.next_event = next_ext
                        monitor_ctor_spy = mock.Mock(wraps=bridge._TurnDiskLivenessMonitor)
                        with (
                            mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                            mock.patch.object(bridge, "_TurnDiskLivenessMonitor", monitor_ctor_spy),
                            mock.patch.object(bridge, "_acquire_session", return_value=(sess_ext, False)),
                            mock.patch.object(bridge, "send", return_value=940),
                            mock.patch.object(bridge, "push_step_images", return_value=None),
                            mock.patch.object(bridge, "tg", return_value=None),
                            mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                            mock.patch.object(os, "lstat", side_effect=spy_lstat),
                            mock.patch.object(os, "stat", side_effect=spy_stat),
                            mock.patch.object(os.path, "exists", side_effect=spy_exists),
                        ):
                            bridge.run_agy(
                                ADMIN_UID,
                                "c6 external driver",
                                user_role="admin",
                                user_id=ADMIN_UID,
                                event_sink=lambda _t, _p: None,
                                web_turn_id="web-c6-1",
                            )

                        self.assertEqual(0, monitor_ctor_spy.call_count, "Non-agy driver must never construct disk monitor")
                        self.assertEqual([], brain_accesses, f"Non-agy driver Web turn must make ZERO BRAIN_ROOT accesses, got {brain_accesses}")
                        self.assertEqual(40010.0, clock[0], "Non-agy driver must timeout right at 10s despite disk growth")
                        self.assertEqual([True], sess_ext.close_calls)

                        # (b) Normal Telegram turn (is_web_turn=False, NO mock on push_step_images,
                        # real LiveDraftStreamer, init, tool ACTIVE/DONE, checkpoint DONE, live_watch scan, timeout)
                        brain_accesses_tg = []
                        orig_isfile = os.path.isfile
                        orig_isdir = os.path.isdir
                        orig_walk = os.walk

                        def spy_lstat_tg(p, *a, **kw):
                            if str(p).startswith(brain_str):
                                brain_accesses_tg.append(("lstat", str(p)))
                            return orig_lstat(p, *a, **kw)

                        def spy_stat_tg(p, *a, **kw):
                            if str(p).startswith(brain_str):
                                brain_accesses_tg.append(("stat", str(p)))
                            return orig_stat(p, *a, **kw)

                        def spy_exists_tg(p):
                            if str(p).startswith(brain_str):
                                brain_accesses_tg.append(("exists", str(p)))
                            return orig_exists(p)

                        def spy_isfile_tg(p):
                            if str(p).startswith(brain_str):
                                brain_accesses_tg.append(("isfile", str(p)))
                            return orig_isfile(p)

                        def spy_isdir_tg(p):
                            if str(p).startswith(brain_str):
                                brain_accesses_tg.append(("isdir", str(p)))
                            return orig_isdir(p)

                        def spy_walk_tg(top, *a, **kw):
                            if str(top).startswith(brain_str):
                                brain_accesses_tg.append(("walk", str(top)))
                            return orig_walk(top, *a, **kw)

                        clock_tg = [41000.0]
                        tg_evs = collections.deque([
                            {"event": "init", "conversation_id": cid},
                            {
                                "event": "step_update",
                                "step_update": {
                                    "step_type": "tool",
                                    "state": "ACTIVE",
                                    "step_index": 1,
                                    "tool_name": "run_command",
                                    "tool_info": {"cmd": "echo hi"},
                                },
                            },
                            {
                                "event": "step_update",
                                "step_update": {
                                    "step_type": "tool",
                                    "state": "DONE",
                                    "step_index": 1,
                                    "tool_name": "run_command",
                                    "duration_seconds": 0.1,
                                },
                            },
                            {
                                "event": "step_update",
                                "step_update": {
                                    "step_type": "checkpoint",
                                    "state": "DONE",
                                    "step_index": 2,
                                    "duration_seconds": 0.1,
                                },
                            },
                        ])
                        sess_tg = _FakeAgySession([], cid=None, capabilities=ext_caps, driver_name="external_cli")

                        def next_ext_tg(timeout=0.25):
                            if tg_evs:
                                return tg_evs.popleft()
                            clock_tg[0] += 2.5
                            with open(tp, "a", encoding="utf-8") as fh:
                                fh.write(json.dumps({"t": clock_tg[0]}) + "\n")
                            return None

                        sess_tg.next_event = next_ext_tg
                        bridge.update_scope_state(str(ADMIN_UID), conversation_id=None)
                        monitor_ctor_spy.reset_mock()
                        sent_tg = []
                        with (
                            mock.patch.object(bridge.time, "time", side_effect=lambda: clock_tg[0]),
                            mock.patch.object(bridge, "_TurnDiskLivenessMonitor", monitor_ctor_spy),
                            mock.patch.object(bridge, "_acquire_session", return_value=(sess_tg, False)),
                            mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_tg.append((a, kw)) or 941),
                            mock.patch.object(bridge, "tg", return_value=None),
                            mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                            mock.patch.object(os, "lstat", side_effect=spy_lstat_tg),
                            mock.patch.object(os, "stat", side_effect=spy_stat_tg),
                            mock.patch.object(os.path, "exists", side_effect=spy_exists_tg),
                            mock.patch.object(os.path, "isfile", side_effect=spy_isfile_tg),
                            mock.patch.object(os.path, "isdir", side_effect=spy_isdir_tg),
                            mock.patch.object(os, "walk", side_effect=spy_walk_tg),
                        ):
                            bridge.run_agy(
                                ADMIN_UID,
                                "c6 external driver tg timeout",
                                user_role="admin",
                                user_id=ADMIN_UID,
                            )

                        self.assertEqual(0, monitor_ctor_spy.call_count)
                        self.assertEqual(
                            [],
                            brain_accesses_tg,
                            f"Non-agy driver normal TG turn must make ZERO BRAIN_ROOT accesses, got {brain_accesses_tg}",
                        )
                        self.assertEqual(41010.0, clock_tg[0])
                        self.assertEqual([True], sess_tg.close_calls)
                        self.assertTrue(any("静默超时" in str(a[1]) for a, _kw in sent_tg))

                        # (c) Normal Telegram SUCCESS turn (covers get_turn_details, push_step_images,
                        # _compute_workspace_diff_and_footer, post-turn auto-compact gates)
                        brain_accesses_ok = []

                        def spy_exists_ok(p):
                            if str(p).startswith(brain_str):
                                brain_accesses_ok.append(("exists", str(p)))
                            return orig_exists(p)

                        def spy_isfile_ok(p):
                            if str(p).startswith(brain_str):
                                brain_accesses_ok.append(("isfile", str(p)))
                            return orig_isfile(p)

                        def spy_isdir_ok(p):
                            if str(p).startswith(brain_str):
                                brain_accesses_ok.append(("isdir", str(p)))
                            return orig_isdir(p)

                        sess_ok = _FakeAgySession(
                            [
                                {"event": "init", "conversation_id": cid},
                                {
                                    "event": "step_update",
                                    "step_update": {
                                        "step_type": "agent_response",
                                        "state": "ACTIVE",
                                        "step_index": 1,
                                        "text_delta": "External answer OK",
                                    },
                                },
                                {
                                    "event": "step_update",
                                    "step_update": {
                                        "step_type": "agent_response",
                                        "state": "DONE",
                                        "step_index": 1,
                                    },
                                },
                                {
                                    "event": "result",
                                    "result": {
                                        "status": "SUCCESS",
                                        "conversation_id": cid,
                                        "response": "External answer OK",
                                    },
                                },
                            ],
                            cid=cid,
                            capabilities=ext_caps,
                            driver_name="external_cli",
                        )
                        bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid)
                        with (
                            mock.patch.object(bridge, "_acquire_session", return_value=(sess_ok, False)),
                            mock.patch.object(bridge, "send", return_value=942),
                            mock.patch.object(bridge, "send_rich", return_value=(943, "ok")),
                            mock.patch.object(bridge, "tg", return_value=None),
                            mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                            mock.patch.object(os.path, "exists", side_effect=spy_exists_ok),
                            mock.patch.object(os.path, "isfile", side_effect=spy_isfile_ok),
                            mock.patch.object(os.path, "isdir", side_effect=spy_isdir_ok),
                        ):
                            bridge.run_agy(
                                ADMIN_UID,
                                "c6 external driver tg success",
                                user_role="admin",
                                user_id=ADMIN_UID,
                            )
                        self.assertEqual(
                            [],
                            brain_accesses_ok,
                            f"Non-agy driver normal TG SUCCESS turn must make ZERO BRAIN_ROOT accesses, got {brain_accesses_ok}",
                        )
            finally:
                bridge.agent_driver.unregister_driver("external_cli")

    def test_c7_timeout_notifications_desensitized_rbac_no_failover_across_all_three_reasons(self):
        """C7: All 3 timeout reasons enforce 0 failover, lease release, state cleanup, RBAC/group no-retry, and zero secret/path leakage."""
        scenarios = [
            # (reason, bg_timeout, silence_timeout, max_timeout, expected_label_substr)
            ("turn_active_bg_max_timeout", "0", "10", "15", "后台任务持续运行超时"),
            ("bg_wait_timeout", "10", "60", "1800", "后台等待超时"),
            ("turn_silence_timeout", "0", "10", "60", "静默超时"),
        ]
        actors = [
            # (label, chat_id, user_role, user_id, expect_retry_btn)
            ("admin_dm", ADMIN_UID, "admin", ADMIN_UID, True),
            ("admin_group", GROUP_CHAT_ID, "admin", ADMIN_UID, False),
            ("readonly_group", GROUP_CHAT_ID, "readonly", READONLY_UID, False),
            ("readonly_dm", READONLY_UID, "readonly", READONLY_UID, False),
        ]
        for reason, bg_t, sil_t, max_t, label_sub in scenarios:
            for actor_label, chat_id, role, uid, expect_btn in actors:
                with self.subTest(reason=reason, actor=actor_label):
                    with tempfile.TemporaryDirectory() as tmp:
                        brain = Path(tmp) / "brain"
                        brain.mkdir()
                        bridge = _load_isolated_bridge(
                            tmp,
                            extra_env={
                                "AGY_BG_WAIT_TIMEOUT": bg_t,
                                "AGY_TURN_SILENCE_TIMEOUT": sil_t,
                                "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": max_t,
                                "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                                "AGY_TG_FALLBACK_MODELS": "fallback-m1,fallback-m2",
                            },
                        )
                        with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                            cid = "conv-c7-sec00001"
                            tp, tasks_dir = self._make_conv_tree(brain, cid)
                            tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                            secret_cmd = f"curl -H 'Authorization: Bearer {SYNTH_TOKEN}' https://secret.example.invalid"
                            secret_stderr = f"ERR {brain}/{cid}/task-9.log email={SYNTH_EMAIL} cmd={secret_cmd}"
                            clock = [50000.0]

                            init_evs = collections.deque()
                            if reason == "bg_wait_timeout":
                                init_evs.extend([
                                    {"event": "init", "conversation_id": cid},
                                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "ACTIVE", "step_index": 1, "text_delta": "step 1"}},
                                    {"event": "step_update", "step_update": {"step_type": "agent_response", "state": "DONE", "step_index": 1}},
                                ])
                            else:
                                init_evs.append({"event": "init", "conversation_id": cid})

                            peek_done = [False]

                            def next_ev(timeout=0.25):
                                if init_evs:
                                    return init_evs.popleft()
                                if reason == "bg_wait_timeout" and not peek_done[0]:
                                    peek_done[0] = True
                                    return None
                                clock[0] += 5.0
                                if reason == "turn_active_bg_max_timeout":
                                    self._append_jsonl(tp, {"type": "PLANNER_RESPONSE", "content": secret_cmd})
                                return None

                            sess = _FakeAgySession(
                                [],
                                cid=cid,
                                stderr_text=secret_stderr,
                                capabilities=bridge.agent_driver.AGY_CAPABILITIES,
                            )
                            sess.next_event = next_ev
                            acq_calls = []
                            sent_msgs = []
                            fake_lease = mock.Mock()
                            with (
                                mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                                mock.patch.object(bridge, "_acquire_session", side_effect=lambda *a, **kw: (acq_calls.append(1) or (sess, False))),
                                mock.patch.object(bridge.studio_ipc.ConversationLease, "try_acquire", return_value=fake_lease),
                                mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_msgs.append((a, kw)) or 950),
                                mock.patch.object(bridge, "send_rich", return_value=(951, "ok")),
                                mock.patch.object(bridge, "push_step_images", return_value=None),
                                mock.patch.object(bridge, "tg", return_value=None),
                                mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                            ):
                                bridge.run_agy(
                                    chat_id,
                                    "c7 test prompt",
                                    user_role=role,
                                    user_id=uid,
                                    event_sink=None,
                                )

                            self.assertEqual(1, len(acq_calls), "0 failover on any watchdog timeout")
                            self.assertEqual([True], sess.close_calls)
                            fake_lease.release.assert_called_once()
                            self.assertFalse(bridge.turn_running)
                            self.assertFalse(bridge.turn_waiting_bg)
                            self.assertIsNone(bridge.turn_waiting_bg_since)

                            timeout_msgs = [(a, kw) for a, kw in sent_msgs if label_sub in str(a[1])]
                            self.assertEqual(1, len(timeout_msgs), f"Expected 1 timeout msg with {label_sub!r}, got {sent_msgs}")
                            msg_text = str(timeout_msgs[0][0][1])
                            msg_rm = timeout_msgs[0][1].get("reply_markup")
                            if expect_btn:
                                self.assertIsInstance(msg_rm, dict)
                                self.assertIn("action:retry", json.dumps(msg_rm))
                                self.assertIn("或点击下方按钮重试上一轮", msg_text)
                            else:
                                self.assertIsNone(msg_rm, f"{actor_label} must NOT receive retry button")
                                self.assertNotIn("或点击下方按钮重试上一轮", msg_text)

                            # Strict desensitization check: zero leakage of BRAIN_ROOT, task log path, cmd, stderr, email, token
                            for forbidden in (str(brain), "task-9.log", "transcript.jsonl", secret_cmd, SYNTH_EMAIL, SYNTH_TOKEN, "ERR "):
                                self.assertNotIn(forbidden, msg_text)

    def test_r2_b1_generic_non_subagent_tool_cannot_inject_subagent_cid(self):
        """Blocker #1 [P0/C1]: read_file/run_command/search_web/unattributed GENERIC outputs with 'subagent' + conversationId cannot hijack unrelated live sessions; invoke_subagent attribution succeeds."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-r2b1-main01"
                other_live_cid = "conv-r2b1-other1"
                real_sub_cid = "sub-r2b1-real001"
                real_sub_cid_by_id = "sub-r2b1-byid001"
                tp, _ = self._make_conv_tree(brain, cid)
                other_tp, _ = self._make_conv_tree(brain, other_live_cid)
                sub_tp, _ = self._make_conv_tree(brain, real_sub_cid)
                sub_id_tp, _ = self._make_conv_tree(brain, real_sub_cid_by_id)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                other_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_id_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)
                # Spoof attempts via read_file, run_command, search_web, and unattributed GENERIC
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "read_file", "args": {"Path": "\"/tmp/notes.md\""}},
                        {"name": "run_command", "args": {"CommandLine": "\"cat log\""}},
                        {"name": "search_web", "args": {"query": "\"subagent\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'subagent note: {{"conversationId": "{other_live_cid}"}}',
                })
                self._append_jsonl(tp, {
                    "step_index": 3,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Created subagent {{"conversation_id": "{other_live_cid}"}}',
                })
                self._append_jsonl(tp, {
                    "step_index": 4,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'web result mentioning subagent {{"conversationId": "{other_live_cid}"}}',
                })
                # Unattributed GENERIC (FIFO already drained) with top-level conversationId spoof
                self._append_jsonl(tp, {
                    "step_index": 5,
                    "type": "GENERIC",
                    "status": "DONE",
                    "conversationId": other_live_cid,
                    "content": f'subagent {{"conversationId": "{other_live_cid}"}}',
                })

                # First probe discovers transcript growth itself; sync baseline, then grow ONLY other_live_cid
                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertEqual([], mon.active_subagents, "Non-invoke_subagent GENERIC must NEVER register subagent CID")
                self._append_jsonl(other_tp, {"type": "PLANNER_RESPONSE", "content": "unrelated session active"})
                self.assertEqual((False, ""), mon.probe(1012.0), "Unrelated session growth must NEVER refresh liveness")

                # Legitimate invoke_subagent (FIFO + tool_call_id) DOES register & track subagent growth
                self._append_jsonl(tp, {
                    "step_index": 6,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "invoke_subagent", "args": {"Role": "\"Worker A\""}},
                        {"id": "tc-sub-99", "name": "invoke_subagent", "args": {"Role": "\"Worker B\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 7,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Created subagent: {{"conversationId": "{real_sub_cid}"}}',
                })
                self._append_jsonl(tp, {
                    "step_index": 8,
                    "type": "GENERIC",
                    "status": "DONE",
                    "tool_call_id": "tc-sub-99",
                    "content": f'Created subagent: {{"conversationId": "{real_sub_cid_by_id}"}}',
                })
                self.assertEqual((True, "transcript"), mon.probe(1018.0))
                self.assertEqual([real_sub_cid, real_sub_cid_by_id], mon.active_subagents)
                self._append_jsonl(sub_tp, {"type": "PLANNER_RESPONSE", "content": "real subagent step"})
                self.assertEqual((True, "subagent"), mon.probe(1024.0))
                self._append_jsonl(sub_id_tp, {"type": "PLANNER_RESPONSE", "content": "real subagent id step"})
                self.assertEqual((True, "subagent"), mon.probe(1030.0))

    def test_r2_b2a_real_agy_bg_run_command_done_handoff_registers_and_keeps_alive(self):
        """Blocker #2a [P0/C4]: Real agy background run_command (`GENERIC status=DONE` + anchored handoff header) registers & extends HOL turn; spoofed stdout and plain DONE task-id remain rejected."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "60",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-r2b2a-bg001"
                tp, tasks_dir = self._make_conv_tree(brain, cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                task42 = tasks_dir / "task-42.log"
                task42.write_text("init\n", encoding="utf-8")
                task_spoof = tasks_dir / "task-spoof.log"
                task_spoof.write_text("init\n", encoding="utf-8")
                task_plain = tasks_dir / "task-plain.log"
                task_plain.write_text("init\n", encoding="utf-8")

                # Unit verification of anchored handoff vs spoofed stdout vs plain DONE
                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "\"sleep 30\"", "WaitMsBeforeAsync": "500"}},
                        {"name": "run_command", "args": {"CommandLine": "\"echo fake\"", "WaitMsBeforeAsync": "5000"}},
                        {"name": "run_command", "args": {"CommandLine": "\"echo plain\"", "WaitMsBeforeAsync": "5000"}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": (
                        "Created At: 2026-11-30T07:00:00Z\n"
                        f"Tool is running as a background task with task id: {cid}/task-42\n"
                        f"Task logs are available at: {brain}/{cid}/.system_generated/tasks/task-42.log\n"
                    ),
                })
                # Synchronous run_command whose stdout tries to spoof the handoff phrase
                self._append_jsonl(tp, {
                    "step_index": 3,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": (
                        "Created At: 2026-11-30T07:00:01Z\n"
                        "Completed At: 2026-11-30T07:00:02Z\n"
                        "Command exited with code 0.\n\n"
                        "Command output:\n"
                        f"Tool is running as a background task with task id: {cid}/task-spoof\n"
                    ),
                })
                # Plain GENERIC DONE with `task id:` (C1 must NOT register)
                self._append_jsonl(tp, {
                    "step_index": 4,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"task id: {cid}/task-plain",
                })

                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertEqual(["task-42.log"], list(mon.active_tasks.keys()))

                # Spoofed/plain logs growing must NOT count as liveness
                with open(task_spoof, "a", encoding="utf-8") as fh:
                    fh.write("spoof growth\n")
                with open(task_plain, "a", encoding="utf-8") as fh:
                    fh.write("plain growth\n")
                self.assertEqual((False, ""), mon.probe(1012.0))

                # End-to-end run_agy: ONLY task-42.log grows across 22s of stdout silence (>10s) -> SUCCESS!
                cid_e2e = "conv-r2b2a-e2e01"
                tp_e2e, tasks_e2e = self._make_conv_tree(brain, cid_e2e)
                tp_e2e.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bg_log = tasks_e2e / "task-42.log"
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid_e2e)
                clock = [12000.0]
                evs = collections.deque([{"event": "init", "conversation_id": cid_e2e}])
                done_sent = [False]

                def next_bg_done(timeout=0.25):
                    if evs:
                        return evs.popleft()
                    clock[0] += 1.0
                    el = clock[0] - 12000.0
                    if el == 2.0:
                        self._append_jsonl(tp_e2e, {
                            "step_index": 1,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"name": "run_command", "args": {"CommandLine": "\"long_build\""}}],
                        })
                        self._append_jsonl(tp_e2e, {
                            "step_index": 2,
                            "type": "GENERIC",
                            "status": "DONE",
                            "content": (
                                "Created At: 2026-11-30T07:10:00Z\n"
                                f"Tool is running as a background task with task id: {cid_e2e}/task-42\n"
                            ),
                        })
                        bg_log.write_text("step 0\n", encoding="utf-8")
                    elif el in (8.0, 14.0, 20.0):
                        # Only task-42.log grows; transcript.jsonl stays completely unchanged!
                        with open(bg_log, "a", encoding="utf-8") as fh:
                            fh.write(f"progress at {el}\n")
                    elif el == 24.0 and not done_sent[0]:
                        done_sent[0] = True
                        evs.append({
                            "event": "result",
                            "result": {"status": "SUCCESS", "conversation_id": cid_e2e, "response": "Build ok"},
                        })
                        return evs.popleft()
                    return None

                sess = _FakeAgySession([], cid=cid_e2e, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess.next_event = next_bg_done
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess, False)),
                    mock.patch.object(bridge, "send", return_value=960),
                    mock.patch.object(bridge, "send_rich", return_value=(961, "ok")),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                    mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "bg done handoff e2e", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([], sess.close_calls)
                self.assertEqual("SUCCESS", (bridge.get_scope_state(str(ADMIN_UID)).get("last_turn") or {}).get("status"))

    def test_r2_b2b_unrelated_generic_done_never_retires_active_task_but_same_step_and_kill_do(self):
        """Blocker #2b [P0/C4]: manage_task(status)/read_file/run_command mentioning active task never retire it; same-step sync DONE and manage_task(kill) do."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-r2b2b-ret01"
                tp, tasks_dir = self._make_conv_tree(brain, cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                t9 = tasks_dir / "task-9.log"
                t10 = tasks_dir / "task-10.log"
                t9.write_text("seed9\n", encoding="utf-8")
                t10.write_text("seed10\n", encoding="utf-8")

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)
                # Launch task-9 via real agy DONE handoff (step 2) and task-10 via RUNNING (step 3)
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "\"job9\""}},
                        {"name": "run_command", "args": {"CommandLine": "\"job10\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Created At: 2026-11-30T07:00:00Z\nTool is running as a background task with task id: {cid}/task-9\n",
                })
                self._append_jsonl(tp, {
                    "step_index": 3,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "content": f"Tool is running as a background task with task id: {cid}/task-10\n",
                })
                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertEqual({"task-9.log", "task-10.log"}, set(mon.active_tasks.keys()))

                # Unrelated GENERIC DONE steps referencing task-9 and task-10 must NOT retire them!
                self._append_jsonl(tp, {
                    "step_index": 4,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "manage_task", "args": {"Action": "\"status\"", "TaskId": f"\"{cid}/task-9\""}},
                        {"name": "read_file", "args": {"Path": "\"/tmp/task-9.log\""}},
                        {"name": "run_command", "args": {"CommandLine": "\"ls tasks\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 5,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Task id: {cid}/task-9 is RUNNING (log: task-9.log)",
                })
                self._append_jsonl(tp, {
                    "step_index": 6,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Mentioning task id: {cid}/task-9 and task-9.log and task-10.log",
                })
                self._append_jsonl(tp, {
                    "step_index": 7,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Created At: ...\nCompleted At: ...\nCommand exited with code 0.\n\nCommand output:\ntask-9.log\ntask-10.log\n",
                })
                self.assertEqual((True, "transcript"), mon.probe(1012.0))
                self.assertEqual({"task-9.log", "task-10.log"}, set(mon.active_tasks.keys()))
                with open(t9, "a", encoding="utf-8") as fh:
                    fh.write("task9 still progressing\n")
                self.assertEqual((True, "task_log"), mon.probe(1018.0))

                # Retirement rule 1: same step_index=3 transitions to DONE without bg handoff -> retires ONLY task-10
                self._append_jsonl(tp, {
                    "step_index": 3,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Created At: ...\nCompleted At: ...\nCommand exited with code 0.\n",
                })
                self.assertEqual((True, "transcript"), mon.probe(1024.0))
                self.assertEqual({"task-9.log"}, set(mon.active_tasks.keys()))
                self.assertIn("task-10.log", mon.finished_tasks)

                # Failed manage_task(kill) must NOT retire task-9
                self._append_jsonl(tp, {
                    "step_index": 8,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "manage_task", "args": {"Action": "\"kill\"", "TaskId": f"\"{cid}/task-9\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 9,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "Error: permission denied killing task",
                })
                self.assertEqual((True, "transcript"), mon.probe(1030.0))
                self.assertIn("task-9.log", mon.active_tasks)

                # Retirement rule 2: successful manage_task(kill) retires task-9
                self._append_jsonl(tp, {
                    "step_index": 10,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "manage_task", "args": {"Action": "\"kill\"", "TaskId": f"\"{cid}/task-9\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 11,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Killed task {cid}/task-9",
                })
                self.assertEqual((True, "transcript"), mon.probe(1036.0))
                self.assertEqual({}, mon.active_tasks)
                self.assertIn("task-9.log", mon.finished_tasks)
                with open(t9, "a", encoding="utf-8") as fh:
                    fh.write("stale bytes after kill\n")
                self.assertEqual((False, ""), mon.probe(1042.0))

    def test_r2_b2c_system_message_still_running_does_not_retire_terminal_does(self):
        """Blocker #2c [P0/C4]: SYSTEM_MESSAGE with 'is still running' keeps task active; terminal semantics (exited/finished/completed/killed/failed) retire it."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-r2b2c-sys01"
                tp, tasks_dir = self._make_conv_tree(brain, cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                t55 = tasks_dir / "task-55.log"
                t55.write_text("seed\n", encoding="utf-8")

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [{"name": "run_command", "args": {"CommandLine": "\"sleep 99\""}}],
                })
                self._append_jsonl(tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Created At: 2026-11-30T07:00:00Z\nTool is running as a background task with task id: {cid}/task-55\n",
                })
                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertIn("task-55.log", mon.active_tasks)

                # NotificationTimeoutSeconds reminder: `is still running` MUST NOT retire (even if tail snippet mentions 'failed')
                self._append_jsonl(tp, {
                    "step_index": 3,
                    "type": "SYSTEM_MESSAGE",
                    "status": "DONE",
                    "content": f"Background task sender={cid}/task-55 is still running after 60s (last line: retry failed once).",
                })
                self.assertEqual((True, "transcript"), mon.probe(1012.0))
                self.assertIn("task-55.log", mon.active_tasks)
                with open(t55, "a", encoding="utf-8") as fh:
                    fh.write("still running progress\n")
                self.assertEqual((True, "task_log"), mon.probe(1018.0))

                # Terminal SYSTEM_MESSAGE (`exited`) DOES retire task-55
                self._append_jsonl(tp, {
                    "step_index": 4,
                    "type": "SYSTEM_MESSAGE",
                    "status": "DONE",
                    "content": f"Background task sender={cid}/task-55 exited with code 0.",
                })
                self.assertEqual((True, "transcript"), mon.probe(1024.0))
                self.assertNotIn("task-55.log", mon.active_tasks)
                self.assertIn("task-55.log", mon.finished_tasks)
                with open(t55, "a", encoding="utf-8") as fh:
                    fh.write("post-exit leftover\n")
                self.assertEqual((False, ""), mon.probe(1030.0))

    def test_r2_b3_warm_session_reuse_and_init_discovery_sync_turn_start_line_and_anti_symlink(self):
        """Blocker #3 [P0/C1&C2]: Warm session reuse (conv=None -> sess.cid) and init-time CID discovery sync turn_start_line so historical RUNNING tasks never extend; get_transcript_line_count rejects symlinks."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            outside = Path(tmp) / "outside_lines.txt"
            outside.write_text("line1\nline2\nline3\n", encoding="utf-8")
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "0",
                    "AGY_TURN_SILENCE_TIMEOUT": "10",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "60",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                # (a) get_transcript_line_count anti-symlink & invalid cid verification
                sym_cid = "conv-r2b3-sym001"
                sym_logs = brain / sym_cid / ".system_generated" / "logs"
                sym_logs.mkdir(parents=True)
                os.symlink(outside, sym_logs / "transcript.jsonl")
                self.assertEqual(0, bridge.get_transcript_line_count(sym_cid))
                self.assertEqual(0, bridge.get_transcript_line_count("../escape-cid01"))

                # (b) Warm session reuse: scope has conv=None, warm sess already has sess.cid with historical RUNNING task-hist.log
                warm_cid = "conv-r2b3-warm01"
                warm_tp, warm_tasks = self._make_conv_tree(brain, warm_cid)
                hist_log = warm_tasks / "task-hist.log"
                hist_log.write_text("historical seed\n", encoding="utf-8")
                self._append_jsonl(warm_tp, {"type": "USER_INPUT", "content": "old turn"})
                self._append_jsonl(warm_tp, {
                    "step_index": 1,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "content": f"Tool is running as a background task with task id: {warm_cid}/task-hist",
                })
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=None)

                clock = [21000.0]

                def next_warm(timeout=0.25):
                    clock[0] += 2.0
                    # Continuously grow historical task-hist.log -> must NOT refresh current turn!
                    with open(hist_log, "a", encoding="utf-8") as fh:
                        fh.write(f"hist growth {clock[0]}\n")
                    return None

                sess_warm = _FakeAgySession([], cid=warm_cid, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_warm.next_event = next_warm
                sent_w = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_warm, True)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_w.append((a, kw)) or 970),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "warm reuse test", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], sess_warm.close_calls)
                self.assertEqual(21010.0, clock[0], "Warm reuse must sync turn_start_line and timeout right at 10s")
                self.assertTrue(any("静默超时" in str(a[1]) for a, _kw in sent_w))

                # (c) First CID discovered at `init` (conv=None, sess.cid=None before prompt)
                init_cid = "conv-r2b3-init01"
                init_tp, init_tasks = self._make_conv_tree(brain, init_cid)
                hist_log2 = init_tasks / "task-hist2.log"
                hist_log2.write_text("hist2\n", encoding="utf-8")
                self._append_jsonl(init_tp, {"type": "USER_INPUT", "content": "old turn 2"})
                self._append_jsonl(init_tp, {
                    "step_index": 1,
                    "type": "GENERIC",
                    "status": "RUNNING",
                    "content": f"Tool is running as a background task with task id: {init_cid}/task-hist2",
                })
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=None)

                clock2 = [22000.0]
                evs2 = collections.deque([{"event": "init", "conversation_id": init_cid}])

                def next_init_disc(timeout=0.25):
                    if evs2:
                        return evs2.popleft()
                    clock2[0] += 2.0
                    with open(hist_log2, "a", encoding="utf-8") as fh:
                        fh.write(f"hist2 growth {clock2[0]}\n")
                    return None

                sess_init = _FakeAgySession([], cid=None, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_init.next_event = next_init_disc
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock2[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_init, False)),
                    mock.patch.object(bridge, "send", return_value=971),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "init cid discovery test", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], sess_init.close_calls)
                self.assertEqual(22010.0, clock2[0], "init-time CID discovery must exclude pre-existing historical lines")

    def test_r2_b5_incremental_cursor_burst_over_256kib_discovers_task_and_enforces_io_cap(self):
        """Blocker #5 [P1/C1&C4]: >256KiB burst in one probe window discovers earlier task-77, skips >300KiB oversized line safely to discover trailing task-78, and strictly enforces <=256KiB read I/O per probe."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-r2b5-burst1"
                tp, tasks_dir = self._make_conv_tree(brain, cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                t77 = tasks_dir / "task-77.log"
                t77.write_text("seed77\n", encoding="utf-8")
                t78 = tasks_dir / "task-78.log"
                t78.write_text("seed78\n", encoding="utf-8")

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)

                # In a single probe window: write task-77 + a >300KiB GENERIC DONE line + trailing task-78!
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "run_command", "args": {"CommandLine": "\"bg77\""}},
                        {"name": "read_file", "args": {"Path": "\"/tmp/huge.txt\""}},
                        {"name": "run_command", "args": {"CommandLine": "\"bg78\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Created At: 2026-11-30T07:00:00Z\nTool is running as a background task with task id: {cid}/task-77\n",
                })
                self._append_jsonl(tp, {
                    "step_index": 3,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "H" * 320_000,
                })
                self._append_jsonl(tp, {
                    "step_index": 4,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f"Created At: 2026-11-30T07:00:02Z\nTool is running as a background task with task id: {cid}/task-78\n",
                })

                orig_os_read = os.read
                bytes_read_this_probe = [0]

                def spy_os_read(fd, n):
                    data = orig_os_read(fd, n)
                    bytes_read_this_probe[0] += len(data)
                    return data

                with mock.patch.object(os, "read", side_effect=spy_os_read):
                    # Probe 1: MUST immediately discover task-77 AND stay strictly <= 256KiB!
                    bytes_read_this_probe[0] = 0
                    self.assertEqual((True, "transcript"), mon.probe(1006.0))
                    self.assertLessEqual(bytes_read_this_probe[0], 262144, "Single probe read I/O must be <= 256KiB")
                    self.assertIn("task-77.log", mon.active_tasks)

                    # Now task-77.log grows while transcript does not -> MUST extend via task_log!
                    # Meanwhile probe 2 drains 256KiB of the 320KiB oversized line (still <= 256KiB I/O).
                    with open(t77, "a", encoding="utf-8") as fh:
                        fh.write("task77 live progress\n")
                    bytes_read_this_probe[0] = 0
                    self.assertEqual((True, "task_log"), mon.probe(1012.0))
                    self.assertLessEqual(bytes_read_this_probe[0], 262144, "Probe 2 read I/O must be <= 256KiB")

                    # Probe 3 finishes skipping oversized line and parses trailing task-78 (without false transcript growth!)
                    bytes_read_this_probe[0] = 0
                    self.assertEqual((False, ""), mon.probe(1018.0))
                    self.assertLessEqual(bytes_read_this_probe[0], 262144, "Probe 3 read I/O must be <= 256KiB")
                    self.assertIn("task-78.log", mon.active_tasks, "Trailing normal line after >300KiB line must be discovered")

                    # Growing task-78.log now extends liveness too!
                    with open(t78, "a", encoding="utf-8") as fh:
                        fh.write("task78 live progress\n")
                    bytes_read_this_probe[0] = 0
                    self.assertEqual((True, "task_log"), mon.probe(1024.0))
                    self.assertLessEqual(bytes_read_this_probe[0], 262144)

    def test_c1_send_message_subagent_tracking_and_spoof_rejection(self):
        """C1: send_message tracks legitimate target subagent CIDs (content header + tool_args fallback) while rejecting errors, self, invalid CIDs, non-send_message tools, and random UUIDs."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "-".join(("aaaa0001", "b1b1", "4c1c", "8d1d", "eeeeffff01a1"))
                sub_a = "-".join(("bbbb0001", "b2b2", "4c2c", "8d2d", "eeeeffff02b2"))
                sub_b = "-".join(("bbbb0002", "b3b3", "4c3c", "8d3d", "eeeeffff03c3"))
                sub_fb = "-".join(("bbbb0003", "b4b4", "4c4c", "8d4d", "eeeeffff04d4"))
                spoof_cid = "-".join(("cccc0001", "b5b5", "4c5c", "8d5d", "eeeeffff05e5"))
                err_cid = "-".join(("dddd0001", "b6b6", "4c6c", "8d6d", "eeeeffff06f6"))
                tp, _ = self._make_conv_tree(brain, cid)
                sub_a_tp, _ = self._make_conv_tree(brain, sub_a)
                sub_b_tp, _ = self._make_conv_tree(brain, sub_b)
                sub_fb_tp, _ = self._make_conv_tree(brain, sub_fb)
                spoof_tp, _ = self._make_conv_tree(brain, spoof_cid)
                err_tp, _ = self._make_conv_tree(brain, err_cid)
                for p in (tp, sub_a_tp, sub_b_tp, sub_fb_tp, spoof_tp, err_tp):
                    p.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)

                # Mixed tool_calls matching real coordinator transcript (update_steps + send_message x2)
                # Plus out-of-order recipient test (tool_args says sub_a, confirmed content says sub_b)
                # Plus fallback tool_args-only test, error test, self/invalid tests, and spoofed tools
                self._append_jsonl(tp, {
                    "step_index": 100,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "update_steps", "args": {"steps": "[]"}},
                        {"name": "send_message", "args": {"Message": "\"go A\"", "Recipient": f"\"{sub_a}\""}},
                        {"name": "send_message", "args": {"Message": "\"go B\"", "Recipient": f"\"{sub_a}\""}},
                        {"name": "send_message", "args": {"Message": "\"fallback\"", "Recipient": f"\"{sub_fb}\""}},
                        {"name": "send_message", "args": {"Message": "\"err1\"", "Recipient": f"\"{err_cid}\""}},
                        {"name": "send_message", "args": {"Message": "\"err2\"", "Recipient": f"\"{err_cid}\""}},
                        {"name": "send_message", "args": {"Message": "\"self\"", "Recipient": f"\"{cid}\""}},
                        {"name": "send_message", "args": {"Message": "\"bad\"", "Recipient": "\"../escape\""}},
                        {"name": "read_file", "args": {"Path": "\"/tmp/note.txt\""}},
                        {"name": "run_command", "args": {"CommandLine": "\"cat note\""}},
                    ],
                })
                self._append_jsonl(tp, {"step_index": 101, "type": "GENERIC", "status": "DONE", "content": "OK"})
                self._append_jsonl(tp, {
                    "step_index": 102,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": (
                        "Created At: 2026-12-26T13:11:51Z\n"
                        "Completed At: 2026-12-26T13:12:10Z\n"
                        f'Message sent to "{sub_a}".\n'
                        f'Quoted body mentioning "{spoof_cid}".'
                    ),
                })
                # Out-of-order confirmed header: content says sub_b even though tool_args says sub_a
                self._append_jsonl(tp, {
                    "step_index": 103,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": (
                        "Created At: 2026-12-26T13:12:10Z\n"
                        "Completed At: 2026-12-26T13:12:10Z\n"
                        f'Message sent to "{sub_b}".'
                    ),
                })
                # Minimal fixture fallback via tool_args["Recipient"] (no error prefix)
                self._append_jsonl(tp, {"step_index": 104, "type": "GENERIC", "status": "DONE", "content": ""})
                # Failed send_message calls (status=ERROR and Error: content prefix)
                self._append_jsonl(tp, {
                    "step_index": 105,
                    "type": "GENERIC",
                    "status": "ERROR",
                    "content": f'Message sent to "{err_cid}".',
                })
                self._append_jsonl(tp, {
                    "step_index": 106,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Created At: 2026-12-26T13:12:11Z\nError: recipient not found\nMessage sent to "{err_cid}".',
                })
                # Self & invalid CID
                self._append_jsonl(tp, {
                    "step_index": 107,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Message sent to "{cid}".',
                })
                self._append_jsonl(tp, {
                    "step_index": 108,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": 'Message sent to "../escape".',
                })
                # Non-send_message tools containing anchored-looking text or random UUIDs
                self._append_jsonl(tp, {
                    "step_index": 109,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Message sent to "{spoof_cid}".',
                })
                self._append_jsonl(tp, {
                    "step_index": 110,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Command output:\nMessage sent to "{spoof_cid}".\nUUID {spoof_cid}',
                })
                # Unattributed GENERIC after FIFO drained
                self._append_jsonl(tp, {
                    "step_index": 111,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Message sent to "{spoof_cid}".',
                })

                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertEqual([sub_a, sub_b, sub_fb], mon.active_subagents)
                self.assertNotIn(spoof_cid, mon.active_subagents)
                self.assertNotIn(err_cid, mon.active_subagents)
                self.assertNotIn(cid, mon.active_subagents)

                # Growing spoofed/error sessions must NOT refresh liveness
                self._append_jsonl(spoof_tp, {"type": "PLANNER_RESPONSE", "content": "spoof"})
                self._append_jsonl(err_tp, {"type": "PLANNER_RESPONSE", "content": "err"})
                self.assertEqual((False, ""), mon.probe(1012.0))

                # Real send_message subagents DO refresh liveness
                self._append_jsonl(sub_b_tp, {"type": "PLANNER_RESPONSE", "content": "resumed"})
                self.assertEqual((True, "subagent"), mon.probe(1018.0))
                self._append_jsonl(sub_fb_tp, {"type": "PLANNER_RESPONSE", "content": "fallback resumed"})
                self.assertEqual((True, "subagent"), mon.probe(1024.0))

                # Cap enforcement (_DISK_LIVENESS_MAX_SUBAGENTS)
                extra_calls = []
                for idx in range(10):
                    ecid = f"sub-cap-{idx:04d}-abcd"
                    extra_calls.append({"name": "send_message", "args": {"Recipient": f"\"{ecid}\""}})
                self._append_jsonl(tp, {
                    "step_index": 200,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": extra_calls,
                })
                for idx in range(10):
                    ecid = f"sub-cap-{idx:04d}-abcd"
                    self._append_jsonl(tp, {
                        "step_index": 201 + idx,
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": f'Message sent to "{ecid}".',
                    })
                self.assertEqual((True, "transcript"), mon.probe(1030.0))
                self.assertEqual(bridge._DISK_LIVENESS_MAX_SUBAGENTS, len(mon.active_subagents))
                self.assertEqual("sub-cap-0009-abcd", mon.active_subagents[-1])

    def test_c2_subagent_task_logs_baseline_growth_newest_first_and_anti_symlink(self):
        """C2: Subagent tasks/task-*.log baselines static old logs, detects genuine new growth as subagent_task_log, prioritizes newest mtime over >16 old logs, and blocks symlinks/bad names."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            outside = Path(tmp) / "outside_task.log"
            outside.write_text("outside seed\n", encoding="utf-8")
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-c2-coord0001"
                sub_cid = "sub-c2-worker0001"
                sym_sub_cid = "sub-c2-symlnk0001"
                sym_tasks_cid = "sub-c2-symdir0001"
                tp, _ = self._make_conv_tree(brain, cid)
                sub_tp, sub_tasks = self._make_conv_tree(brain, sub_cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")

                # Populate 20 static historical task logs (> _DISK_LIVENESS_MAX_TASK_LOGS=16)
                base_ns = 1_700_000_000_000_000_000
                for idx in range(20):
                    p = sub_tasks / f"task-{idx + 1}.log"
                    p.write_text(f"old static {idx}\n", encoding="utf-8")
                    os.utime(p, ns=(base_ns + idx * 1_000_000_000, base_ns + idx * 1_000_000_000))

                # Symlinked task log & non-matching filename inside subagent tasks/
                os.symlink(outside, sub_tasks / "task-sym.log")
                bad_name = sub_tasks / "not-a-task.log"
                bad_name.write_text("seed\n", encoding="utf-8")

                # Symlinked tasks/ directory and symlinked subagent directory
                real_outside_dir = Path(tmp) / "outside_tasks_dir"
                real_outside_dir.mkdir()
                out_dir_log = real_outside_dir / "task-999.log"
                out_dir_log.write_text("dir seed\n", encoding="utf-8")
                sym_tasks_root = brain / sym_tasks_cid / ".system_generated"
                sym_tasks_root.mkdir(parents=True)
                os.symlink(real_outside_dir, sym_tasks_root / "tasks")

                real_outside_sub = Path(tmp) / "outside_sub_dir"
                (real_outside_sub / ".system_generated" / "tasks").mkdir(parents=True)
                out_sub_log = real_outside_sub / ".system_generated" / "tasks" / "task-888.log"
                out_sub_log.write_text("sub seed\n", encoding="utf-8")
                os.symlink(real_outside_sub, brain / sym_sub_cid)

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "send_message", "args": {"Recipient": f"\"{sub_cid}\""}},
                        {"name": "send_message", "args": {"Recipient": f"\"{sym_sub_cid}\""}},
                        {"name": "send_message", "args": {"Recipient": f"\"{sym_tasks_cid}\""}},
                    ],
                })
                for idx, target in enumerate((sub_cid, sym_sub_cid, sym_tasks_cid), start=2):
                    self._append_jsonl(tp, {
                        "step_index": idx,
                        "type": "GENERIC",
                        "status": "DONE",
                        "content": f'Message sent to "{target}".',
                    })

                # Discovery probe records baselines for existing static task logs without fake growth
                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertEqual((False, ""), mon.probe(1012.0))

                # Growing symlinked files/dirs and non-matching files must NEVER refresh liveness
                with open(outside, "a", encoding="utf-8") as fh:
                    fh.write("symlink target grew\n")
                with open(bad_name, "a", encoding="utf-8") as fh:
                    fh.write("non-matching grew\n")
                with open(out_dir_log, "a", encoding="utf-8") as fh:
                    fh.write("symlink tasks dir grew\n")
                with open(out_sub_log, "a", encoding="utf-8") as fh:
                    fh.write("symlink sub dir grew\n")
                self.assertEqual((False, ""), mon.probe(1018.0))

                # Newly created task-226.log (newer mtime than 20 old logs):
                # first sight records baseline (NO false growth), second sight with more bytes returns subagent_task_log!
                t226 = sub_tasks / "task-226.log"
                t226.write_text("started\n", encoding="utf-8")
                newest_ns = base_ns + 100 * 1_000_000_000
                os.utime(t226, ns=(newest_ns, newest_ns))
                self.assertEqual((False, ""), mon.probe(1024.0))

                with open(t226, "a", encoding="utf-8") as fh:
                    fh.write("progress chunk 1\n")
                self.assertEqual((True, "subagent_task_log"), mon.probe(1030.0))

                # Once task-226.log stops growing, probes return False
                self.assertEqual((False, ""), mon.probe(1036.0))

    def test_c1_c2_c3_e2e_send_message_subagent_task_log_prevents_bg_wait_miskill_and_respects_hard_cap(self):
        """C1+C2+C3: End-to-end run_agy survives bg_wait_timeout when ONLY send_message subagent task-*.log grows, preserves global waiting_bg preemption flag, and enforces TURN_ACTIVE_BG_MAX_TIMEOUT hard cap."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_BG_WAIT_TIMEOUT": "10",
                    "AGY_TURN_SILENCE_TIMEOUT": "15",
                    "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT": "35",
                    "AGY_TURN_DISK_LIVENESS_INTERVAL": "5",
                },
            )
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                # Scenario A: survives past BG_WAIT_TIMEOUT=10s to t=24s and finishes SUCCESS
                cid = "-".join(("aaaa0011", "a1a1", "4e1e", "8f1f", "eeeeffff11a1"))
                sub_cid = "-".join(("bbbb0012", "a2a2", "4e2e", "8f2f", "eeeeffff12b2"))
                tp, _ = self._make_conv_tree(brain, cid)
                sub_tp, sub_tasks = self._make_conv_tree(brain, sub_cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                old_log = sub_tasks / "task-219.log"
                old_log.write_text("old finished\n", encoding="utf-8")
                bg_log = sub_tasks / "task-226.log"
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid)

                clock = [30000.0]
                evs = collections.deque([
                    {"event": "init", "conversation_id": cid},
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "ACTIVE",
                            "step_index": 1,
                            "text_delta": "已唤醒子 Agent 执行，完成后汇总。",
                        },
                    },
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "agent_response",
                            "state": "DONE",
                            "step_index": 1,
                        },
                    },
                ])
                seen_waiting_bg_during_ext = []
                done_sent = [False]

                def next_e2e_ok(timeout=0.25):
                    if evs:
                        return evs.popleft()
                    clock[0] += 1.0
                    el = clock[0] - 30000.0
                    if el == 2.0:
                        self._append_jsonl(tp, {
                            "step_index": 2,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"name": "send_message", "args": {"Recipient": f"\"{sub_cid}\""}}],
                        })
                        self._append_jsonl(tp, {
                            "step_index": 3,
                            "type": "GENERIC",
                            "status": "DONE",
                            "content": f'Created At: 2026-12-26T13:12:10Z\nCompleted At: 2026-12-26T13:12:10Z\nMessage sent to "{sub_cid}".',
                        })
                        bg_log.write_text("task-226 start\n", encoding="utf-8")
                    elif el in (8.0, 14.0, 20.0):
                        # Only subagent task-226.log grows; parent & subagent transcripts stay frozen!
                        with open(bg_log, "a", encoding="utf-8") as fh:
                            fh.write(f"render progress {el}\n")
                        seen_waiting_bg_during_ext.append(
                            (bridge.turn_waiting_bg, bridge.turn_waiting_bg_since)
                        )
                    elif el == 24.0 and not done_sent[0]:
                        done_sent[0] = True
                        evs.append({
                            "event": "result",
                            "result": {"status": "SUCCESS", "conversation_id": cid, "response": "Coordinator done"},
                        })
                        return evs.popleft()
                    return None

                sess_ok = _FakeAgySession([], cid=cid, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_ok.next_event = next_e2e_ok
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_ok, False)),
                    mock.patch.object(bridge, "send", return_value=980),
                    mock.patch.object(bridge, "send_rich", return_value=(981, "ok")),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                    mock.patch.object(bridge, "_maybe_post_turn_auto_compact", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "coordinator wait test", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([], sess_ok.close_calls, "send_message subagent task-*.log growth must prevent bg_wait_timeout mis-kill")
                self.assertEqual("SUCCESS", (bridge.get_scope_state(str(ADMIN_UID)).get("last_turn") or {}).get("status"))
                self.assertTrue(seen_waiting_bg_during_ext)
                # Global turn_waiting_bg_since stays anchored to the initial bg_ts (never pushed forward by disk liveness)
                self.assertTrue(all(flag for flag, _ts in seen_waiting_bg_during_ext))
                first_bg_ts = seen_waiting_bg_during_ext[0][1]
                self.assertIsNotNone(first_bg_ts)
                self.assertEqual(
                    [first_bg_ts] * len(seen_waiting_bg_during_ext),
                    [ts for _flag, ts in seen_waiting_bg_during_ext],
                )

                # Scenario B: hard ceiling TURN_ACTIVE_BG_MAX_TIMEOUT=35s still terminates even with continuous subtask growth
                cid2 = "-".join(("aaaa0021", "a3a3", "4e3e", "8f3f", "eeeeffff21a1"))
                sub_cid2 = "-".join(("bbbb0022", "a4a4", "4e4e", "8f4f", "eeeeffff22b2"))
                tp2, _ = self._make_conv_tree(brain, cid2)
                sub_tp2, sub_tasks2 = self._make_conv_tree(brain, sub_cid2)
                tp2.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_tp2.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                bg_log2 = sub_tasks2 / "task-300.log"
                bridge.update_scope_state(str(ADMIN_UID), conversation_id=cid2)

                clock2 = [40000.0]
                evs2 = collections.deque([{"event": "init", "conversation_id": cid2}])

                def next_e2e_cap(timeout=0.25):
                    if evs2:
                        return evs2.popleft()
                    clock2[0] += 1.0
                    el = clock2[0] - 40000.0
                    if el == 2.0:
                        self._append_jsonl(tp2, {
                            "step_index": 1,
                            "type": "PLANNER_RESPONSE",
                            "status": "DONE",
                            "tool_calls": [{"name": "send_message", "args": {"Recipient": f"\"{sub_cid2}\""}}],
                        })
                        self._append_jsonl(tp2, {
                            "step_index": 2,
                            "type": "GENERIC",
                            "status": "DONE",
                            "content": f'Message sent to "{sub_cid2}".',
                        })
                        bg_log2.write_text("seed\n", encoding="utf-8")
                    else:
                        with open(bg_log2, "a", encoding="utf-8") as fh:
                            fh.write(f"endless progress {el}\n")
                    return None

                sess_cap = _FakeAgySession([], cid=cid2, capabilities=bridge.agent_driver.AGY_CAPABILITIES)
                sess_cap.next_event = next_e2e_cap
                sent_cap = []
                with (
                    mock.patch.object(bridge.time, "time", side_effect=lambda: clock2[0]),
                    mock.patch.object(bridge, "_acquire_session", return_value=(sess_cap, False)),
                    mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_cap.append((a, kw)) or 982),
                    mock.patch.object(bridge, "push_step_images", return_value=None),
                    mock.patch.object(bridge, "tg", return_value=None),
                    mock.patch.object(bridge, "tg_send_in_route", return_value=None),
                ):
                    bridge.run_agy(ADMIN_UID, "hard cap test", user_role="admin", user_id=ADMIN_UID)

                self.assertEqual([True], sess_cap.close_calls)
                self.assertEqual(40035.0, clock2[0], "Hard ceiling must terminate right at TURN_ACTIVE_BG_MAX_TIMEOUT=35s")
                self.assertTrue(any("后台任务持续运行超时" in str(a[1]) for a, _kw in sent_cap))

    def test_c4_timeout_keys_in_hot_reload_env_whitelist_and_anti_symlink(self):
        """C4: Non-sensitive timeout env keys are whitelisted for safe execv hot reload and ignore symlinks/secrets."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            expected_keys = {
                "AGY_BG_WAIT_TIMEOUT",
                "AGY_TURN_SILENCE_TIMEOUT",
                "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT",
                "AGY_TURN_DISK_LIVENESS_INTERVAL",
                "AGY_TG_PRINT_TIMEOUT",
            }
            self.assertTrue(expected_keys.issubset(bridge._HOT_RELOAD_ENV_WHITELIST))

            env_file = Path(tmp) / "test.env"
            env_file.write_text(
                "AGY_BG_WAIT_TIMEOUT=900\n"
                "AGY_TURN_ACTIVE_BG_MAX_TIMEOUT=3600\n"
                "AGY_TURN_SILENCE_TIMEOUT=600\n"
                "AGY_TG_PRINT_TIMEOUT=60m\n"
                "AGY_TURN_DISK_LIVENESS_INTERVAL=5\n"
                "AGY_TG_BOT_TOKEN=SHOULD_NOT_RELOAD\n",
                encoding="utf-8",
            )
            reloaded = bridge._build_hot_reload_env(
                base_env={"AGY_TG_BOT_TOKEN": "KEEP_EXISTING"},
                env_path=str(env_file),
            )
            self.assertEqual("900", reloaded["AGY_BG_WAIT_TIMEOUT"])
            self.assertEqual("3600", reloaded["AGY_TURN_ACTIVE_BG_MAX_TIMEOUT"])
            self.assertEqual("600", reloaded["AGY_TURN_SILENCE_TIMEOUT"])
            self.assertEqual("60m", reloaded["AGY_TG_PRINT_TIMEOUT"])
            self.assertEqual("5", reloaded["AGY_TURN_DISK_LIVENESS_INTERVAL"])
            self.assertEqual("KEEP_EXISTING", reloaded["AGY_TG_BOT_TOKEN"])

            # Symlink env file must be refused
            sym_env = Path(tmp) / "sym.env"
            os.symlink(env_file, sym_env)
            self.assertEqual({}, bridge._read_whitelisted_env_updates(env_path=str(sym_env)))

    def test_c1_p1_01_send_message_out_of_order_no_call_id_and_error_subagent_cid_rejection(self):
        """P1-01 (C1): No-call-id parallel out-of-order send_message matches recipient header before FIFO fallback, and ERROR/error-field/error-header reject explicit subagent_cid."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "-".join(("aaaa1001", "a1a1", "4b1b", "8c1c", "dddd000010a1"))
                sub_a = "-".join(("bbbb1002", "a2a2", "4b2b", "8c2c", "dddd000010b2"))
                sub_b = "-".join(("bbbb1003", "a3a3", "4b3b", "8c3c", "dddd000010c3"))
                sub_c = "-".join(("bbbb1004", "a4a4", "4b4b", "8c4c", "dddd000010d4"))
                sub_d = "-".join(("bbbb1005", "a5a5", "4b5b", "8c5c", "dddd000010e5"))
                err_status_cid = "-".join(("eeee1006", "a6a6", "4b6b", "8c6c", "dddd000010f6"))
                err_field_cid = "-".join(("eeee1007", "a7a7", "4b7b", "8c7c", "dddd000011a7"))
                err_hdr_cid = "-".join(("eeee1008", "a8a8", "4b8b", "8c8c", "dddd000011b8"))

                tp, _ = self._make_conv_tree(brain, cid)
                sub_a_tp, _ = self._make_conv_tree(brain, sub_a)
                sub_b_tp, _ = self._make_conv_tree(brain, sub_b)
                sub_c_tp, _ = self._make_conv_tree(brain, sub_c)
                sub_d_tp, _ = self._make_conv_tree(brain, sub_d)
                es_tp, _ = self._make_conv_tree(brain, err_status_cid)
                ef_tp, _ = self._make_conv_tree(brain, err_field_cid)
                eh_tp, _ = self._make_conv_tree(brain, err_hdr_cid)
                for p in (tp, sub_a_tp, sub_b_tp, sub_c_tp, sub_d_tp, es_tp, ef_tp, eh_tp):
                    p.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)

                # Batch 1: Two send_message calls with NO tool_call_id, different recipients A & B,
                # completing in reverse order (B returns confirmation header first; A returns short "OK" -> fallback to Recipient arg).
                self._append_jsonl(tp, {
                    "step_index": 10,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "send_message", "args": {"Message": "\"go A\"", "Recipient": f"\"{sub_a}\""}},
                        {"name": "send_message", "args": {"Message": "\"go B\"", "Recipient": f"\"{sub_b}\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 11,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": (
                        "Created At: 2026-12-26T14:00:00Z\n"
                        "Completed At: 2026-12-26T14:00:02Z\n"
                        f'Message sent to "{sub_b}".'
                    ),
                })
                self._append_jsonl(tp, {
                    "step_index": 12,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "OK",
                })

                # Batch 2: Mixed lowercase `recipient` arg fallback + explicit `tool_name` out-of-order completion
                self._append_jsonl(tp, {
                    "step_index": 20,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "send_message", "args": {"message": "\"go C\"", "recipient": f"\"{sub_c}\""}},
                        {"name": "send_message", "args": {"message": "\"go D\"", "recipient": f"\"{sub_d}\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 21,
                    "type": "GENERIC",
                    "status": "DONE",
                    "tool_name": "send_message",
                    "content": f'Message sent to "{sub_d}".',
                })
                self._append_jsonl(tp, {
                    "step_index": 22,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": "OK",
                })

                # Batch 3: Unified error rejection even when explicit `subagent_cid` is attached
                self._append_jsonl(tp, {
                    "step_index": 30,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [
                        {"name": "send_message", "args": {"Recipient": f"\"{err_status_cid}\""}},
                        {"name": "send_message", "args": {"Recipient": f"\"{err_field_cid}\""}},
                        {"name": "send_message", "args": {"Recipient": f"\"{err_hdr_cid}\""}},
                    ],
                })
                self._append_jsonl(tp, {
                    "step_index": 31,
                    "type": "GENERIC",
                    "status": "ERROR",
                    "subagent_cid": err_status_cid,
                    "content": f'Message sent to "{err_status_cid}".',
                })
                self._append_jsonl(tp, {
                    "step_index": 32,
                    "type": "GENERIC",
                    "status": "DONE",
                    "error": "transport failure",
                    "subagent_cid": err_field_cid,
                    "content": f'Message sent to "{err_field_cid}".',
                })
                self._append_jsonl(tp, {
                    "step_index": 33,
                    "type": "GENERIC",
                    "status": "DONE",
                    "subagent_cid": err_hdr_cid,
                    "content": f'Created At: 2026-12-26T14:00:05Z\nError: recipient offline\nMessage sent to "{err_hdr_cid}".',
                })

                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertEqual([sub_b, sub_a, sub_d, sub_c], mon.active_subagents)
                for bad in (err_status_cid, err_field_cid, err_hdr_cid):
                    self.assertNotIn(bad, mon.active_subagents)

                # Growing rejected error sessions must NOT refresh liveness
                for bp in (es_tp, ef_tp, eh_tp):
                    self._append_jsonl(bp, {"type": "PLANNER_RESPONSE", "content": "should ignore"})
                self.assertEqual((False, ""), mon.probe(1012.0))

                # Both A (fallback after B's out-of-order completion) and B refresh liveness
                self._append_jsonl(sub_a_tp, {"type": "PLANNER_RESPONSE", "content": "A alive"})
                self.assertEqual((True, "subagent"), mon.probe(1018.0))
                self._append_jsonl(sub_b_tp, {"type": "PLANNER_RESPONSE", "content": "B alive"})
                self.assertEqual((True, "subagent"), mon.probe(1024.0))
                self._append_jsonl(sub_c_tp, {"type": "PLANNER_RESPONSE", "content": "C alive"})
                self.assertEqual((True, "subagent"), mon.probe(1030.0))

    def test_c2_p1_02_large_dir_over_512_task_logs_and_non_log_noise(self):
        """P1-02 (C2): >512 task-*.log entries mixed with non-log noise still prioritizes task-530.log for baseline and growth detection."""
        with tempfile.TemporaryDirectory() as tmp:
            brain = Path(tmp) / "brain"
            brain.mkdir()
            bridge = _load_isolated_bridge(tmp)
            with mock.patch.object(bridge, "BRAIN_ROOT", str(brain)):
                cid = "conv-p102-coord01"
                sub_cid = "sub-p102-work01"
                tp, _ = self._make_conv_tree(brain, cid)
                sub_tp, sub_tasks = self._make_conv_tree(brain, sub_cid)
                tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")
                sub_tp.write_text('{"type":"USER_INPUT"}\n', encoding="utf-8")

                # 600 non-log distractor files sorting alphabetically ahead of task-*.log
                for i in range(600):
                    (sub_tasks / f"aaa-noise-{i:04d}.txt").write_text("x", encoding="utf-8")

                # Non-numeric task-*.log entry (must rank below numeric task-<digits>.log)
                (sub_tasks / "task-zzz.log").write_text("non-numeric\n", encoding="utf-8")

                # 530 numeric task logs (> _DISK_LIVENESS_MAX_SUBAGENT_TASK_SCAN=512);
                # task-530.log gets the oldest mtime initially so discovery strictly tests numeric-ID pre-sort!
                base_ns = 1_700_000_000_000_000_000
                for idx in range(1, 531):
                    p = sub_tasks / f"task-{idx}.log"
                    p.write_text(f"log {idx}\n", encoding="utf-8")
                    if idx == 530:
                        os.utime(p, ns=(base_ns, base_ns))
                    else:
                        ts = base_ns + idx * 1_000_000
                        os.utime(p, ns=(ts, ts))

                # Make task-530.log newest after verifying direct helper coverage
                t530 = sub_tasks / "task-530.log"
                newest_ns = base_ns + 999 * 1_000_000_000
                os.utime(t530, ns=(newest_ns, newest_ns))

                mon = bridge._TurnDiskLivenessMonitor(cid, 1, now=1000.0)
                self._append_jsonl(tp, {
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "tool_calls": [{"name": "send_message", "args": {"Recipient": f"\"{sub_cid}\""}}],
                })
                self._append_jsonl(tp, {
                    "step_index": 2,
                    "type": "GENERIC",
                    "status": "DONE",
                    "content": f'Message sent to "{sub_cid}".',
                })

                # Discovery baselines task-530.log (no false growth on idle follow-up probe)
                self.assertEqual((True, "transcript"), mon.probe(1006.0))
                self.assertIn(f"subtask:{sub_cid}:task-530.log", mon.baseline_sizes)
                self.assertEqual((False, ""), mon.probe(1012.0))

                # Growth in task-530.log MUST trigger (True, "subagent_task_log")
                with open(t530, "a", encoding="utf-8") as fh:
                    fh.write("active render progress\n")
                self.assertEqual((True, "subagent_task_log"), mon.probe(1018.0))
                self.assertEqual((False, ""), mon.probe(1024.0))

                # Verify helper bounds lstat calls to _DISK_LIVENESS_MAX_SUBAGENT_TASK_SCAN (512)
                orig_lstat = os.lstat
                dir_fd_lstats = [0]

                def spy_lstat(path, *args, **kwargs):
                    if kwargs.get("dir_fd") is not None:
                        dir_fd_lstats[0] += 1
                    return orig_lstat(path, *args, **kwargs)

                with mock.patch.object(os, "lstat", side_effect=spy_lstat):
                    listed = bridge._safe_list_task_logs_under_brain_dir(str(brain), sub_cid, max_items=16)
                self.assertEqual(bridge._DISK_LIVENESS_MAX_SUBAGENT_TASK_SCAN, dir_fd_lstats[0])
                self.assertEqual("task-530.log", listed[0][0])

    def test_c4_f1_print_timeout_validation_and_warning_fallback(self):
        """F1 (C4): AGY_TG_PRINT_TIMEOUT accepts positive ^\\d+[smh]$ durations and falls back to '30m' with warning otherwise."""
        import io

        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)

            for good in ("30m", "60m", "1800s", "2h", "1s"):
                buf = io.StringIO()
                with mock.patch.object(sys, "stderr", buf):
                    self.assertEqual(good, bridge._parse_print_timeout_env(good))
                self.assertEqual("", buf.getvalue())

            # Unset env -> silent default
            buf_unset = io.StringIO()
            with mock.patch.dict(os.environ, {}, clear=False), mock.patch.object(sys, "stderr", buf_unset):
                os.environ.pop("AGY_TG_PRINT_TIMEOUT", None)
                self.assertEqual("30m", bridge._parse_print_timeout_env())
            self.assertEqual("", buf_unset.getvalue())

            for bad in ("", "   ", "0s", "0m", "0h", "-10m", "30", "30d", "30M", "1.5h", "30m;id", "invalid"):
                buf = io.StringIO()
                with mock.patch.object(sys, "stderr", buf):
                    self.assertEqual("30m", bridge._parse_print_timeout_env(bad), f"Expected fallback for {bad!r}")
                self.assertIn("WARN", buf.getvalue(), f"Expected warning for {bad!r}")
                self.assertIn("AGY_TG_PRINT_TIMEOUT", buf.getvalue())

            # End-to-end module reload with valid & invalid env values
            b_ok = _load_isolated_bridge(tmp, extra_env={"AGY_TG_PRINT_TIMEOUT": "60m"})
            self.assertEqual("60m", b_ok.PRINT_TIMEOUT)
            buf_reload = io.StringIO()
            with mock.patch.object(sys, "stderr", buf_reload):
                b_bad = _load_isolated_bridge(tmp, extra_env={"AGY_TG_PRINT_TIMEOUT": "-5m"})
            self.assertEqual("30m", b_bad.PRINT_TIMEOUT)
            self.assertIn("WARN", buf_reload.getvalue())


class TestReloadDrainingDeadlockAndIsolationDR1ToDR5(unittest.TestCase):
    """Prod-Release regression tests covering DR1–DR5 (reload-draining deadlock, shutdown isolation,
    self-check reset, heartbeat draining observability, and verify_gate host isolation)."""

    def test_dr1_reload_draining_converges_after_sentinel_deleted_worker_main_loop_and_ipc(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_TG_MAX_CONCURRENT_SCOPES": "3"})
            reload_path = Path(bridge.RELOAD_TRIGGER)
            self.assertTrue(str(reload_path).startswith(tmp))

            # Part A: 2 concurrent workers + RELOAD_TRIGGER -> W1 finishes and enters reload-draining ->
            # external actor deletes RELOAD_TRIGGER -> W2 finishes -> perform_hot_reload fires ONCE!
            reload_path.write_text("reload\n", encoding="utf-8")
            reload_calls: list[int] = []
            w1_started = threading.Event()
            w2_started = threading.Event()
            w1_release = threading.Event()
            w2_release = threading.Event()
            w1_done = threading.Event()
            w2_done = threading.Event()

            s1 = str(GROUP_CHAT_ID)
            s2 = str(OTHER_GROUP_CHAT_ID)

            def fake_run(_chat_id, _prompt, **kw):
                sk = kw.get("scope_key")
                if sk == s1:
                    w1_started.set()
                    w1_release.wait(timeout=3.0)
                    w1_done.set()
                elif sk == s2:
                    w2_started.set()
                    w2_release.wait(timeout=3.0)
                    w2_done.set()

            bridge.job_q.put((GROUP_CHAT_ID, None, s1, "task-1"))
            bridge.job_q.put((OTHER_GROUP_CHAT_ID, None, s2, "task-2"))

            with (
                mock.patch.object(bridge, "run_agy", side_effect=fake_run),
                mock.patch.object(
                    bridge, "perform_hot_reload", side_effect=lambda **kw: (reload_calls.append(1) or True)
                ),
            ):
                t1 = threading.Thread(target=bridge.worker, daemon=True)
                t2 = threading.Thread(target=bridge.worker, daemon=True)
                t1.start()
                t2.start()
                self.assertTrue(w1_started.wait(timeout=2.0))
                self.assertTrue(w2_started.wait(timeout=2.0))

                # Worker 1 exits while Worker 2 is still running -> enters reload-draining, 0 reloads yet
                w1_release.set()
                self.assertTrue(w1_done.wait(timeout=2.0))
                deadline = time.monotonic() + 2.0
                while not bridge._reload_draining and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue(bridge._draining)
                self.assertTrue(bridge._reload_draining)
                self.assertTrue(bridge.job_q.is_draining())
                self.assertEqual([], reload_calls)

                # External process prematurely deletes RELOAD_TRIGGER before Worker 2 exits
                reload_path.unlink()
                self.assertFalse(reload_path.exists())

                # Worker 2 finishes -> MUST deterministically trigger perform_hot_reload() exactly once
                w2_release.set()
                self.assertTrue(w2_done.wait(timeout=2.0))
                deadline = time.monotonic() + 2.0
                while len(reload_calls) == 0 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(1, len(reload_calls))
                # Enqueue a __RELOAD__ sentinel if needed so daemon workers don't linger
                bridge.shutting_down = True

            # Part B: Main-loop convergence when _reload_draining=True even without RELOAD_TRIGGER on disk
            bridge = _load_isolated_bridge(tmp)
            self.assertFalse(Path(bridge.RELOAD_TRIGGER).exists())
            with bridge.session_lock:
                bridge._draining = True
                bridge._reload_draining = True
                slot = bridge._claim_turn_slot_locked(scope_key=s1, chat_id=GROUP_CHAT_ID)

            main_reload_calls: list[int] = []
            with mock.patch.object(
                bridge, "perform_hot_reload", side_effect=lambda **kw: (main_reload_calls.append(1) or True)
            ):
                self.assertFalse(bridge._check_main_loop_reload_drain())
                self.assertEqual([], main_reload_calls)
                self.assertTrue(bridge.job_q.is_draining())

                with bridge.session_lock:
                    bridge._release_turn_slot_locked(slot.gen)
                self.assertTrue(bridge._check_main_loop_reload_drain())
                self.assertEqual([1], main_reload_calls)

            # Part C: _schedule_ipc_hot_reload sets _draining + _reload_draining + job_q.set_draining(True)
            bridge = _load_isolated_bridge(tmp)
            t_ipc = bridge._schedule_ipc_hot_reload(delay_sec=0.05)
            t_ipc.join(timeout=2.0)
            self.assertFalse(t_ipc.is_alive())
            self.assertTrue(bridge._draining)
            self.assertTrue(bridge._reload_draining)
            self.assertTrue(bridge.job_q.is_draining())
            self.assertTrue(Path(bridge.RELOAD_TRIGGER).exists())
            qid, queued_item = bridge.job_q.get_entry()
            self.assertEqual("__RELOAD__", queued_item[3])
            bridge.job_q.task_done(qid)

            # When shutting_down=True, _schedule_ipc_hot_reload must NOT arm _reload_draining or touch sentinel
            if Path(bridge.RELOAD_TRIGGER).exists():
                Path(bridge.RELOAD_TRIGGER).unlink()
            bridge = _load_isolated_bridge(tmp)
            bridge.sig_handler(signal.SIGTERM, None)
            t_ipc_sd = bridge._schedule_ipc_hot_reload(delay_sec=0.05)
            t_ipc_sd.join(timeout=2.0)
            self.assertFalse(bridge._reload_draining)
            self.assertTrue(bridge._draining)
            self.assertFalse(Path(bridge.RELOAD_TRIGGER).exists())
            self.assertEqual(0, bridge.job_q.qsize())

    def test_dr2_shutdown_draining_strictly_isolated_from_reload_never_execv(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Case A: Pure SIGTERM shutdown
            bridge = _load_isolated_bridge(tmp)
            bridge.sig_handler(signal.SIGTERM, None)
            self.assertTrue(bridge.shutting_down)
            self.assertTrue(bridge._draining)
            self.assertFalse(bridge._reload_draining)
            self.assertTrue(bridge.job_q.is_draining())

            with mock.patch.object(bridge.os, "execv") as execv_mock:
                self.assertFalse(bridge.perform_hot_reload(wait_drain=False))
                self.assertFalse(bridge._request_hot_reload(notify_chat_id=ADMIN_UID))
                self.assertFalse(bridge._check_main_loop_reload_drain())
                execv_mock.assert_not_called()
            self.assertTrue(bridge._draining)
            self.assertFalse(bridge._reload_draining)
            self.assertTrue(bridge.job_q.is_draining())

            # Case B: Pre-existing _reload_draining=True & RELOAD_TRIGGER on disk when SIGTERM arrives
            bridge = _load_isolated_bridge(tmp)
            Path(bridge.RELOAD_TRIGGER).write_text("reload\n", encoding="utf-8")
            with bridge.session_lock:
                bridge._draining = True
                bridge._reload_draining = True
            bridge.job_q.set_draining(True)

            # SIGTERM overrides reload-draining into shutdown-draining
            bridge.sig_handler(signal.SIGTERM, None)
            self.assertTrue(bridge.shutting_down)
            self.assertTrue(bridge._draining)
            self.assertFalse(bridge._reload_draining)
            self.assertTrue(bridge.job_q.is_draining())

            # Worker finishing a normal job + consuming __RELOAD__ MUST NOT call perform_hot_reload/os.execv
            s1 = str(GROUP_CHAT_ID)
            w_done = threading.Event()
            bridge.job_q.set_draining(False)
            bridge.job_q.put((GROUP_CHAT_ID, None, s1, "in-flight"))
            bridge.job_q.put((GROUP_CHAT_ID, None, s1, "__RELOAD__"))
            bridge.job_q.set_draining(True)

            with (
                mock.patch.object(bridge, "run_agy", side_effect=lambda *a, **kw: w_done.set()),
                mock.patch.object(bridge, "perform_hot_reload", wraps=bridge.perform_hot_reload) as perf_spy,
                mock.patch.object(bridge.os, "execv") as execv_mock,
            ):
                self.assertFalse(bridge._check_main_loop_reload_drain())
                self.assertFalse(bridge.perform_hot_reload(wait_drain=False))
                perf_spy.reset_mock()
                # Process the __RELOAD__ sentinel through a worker thread (it should continue without execv)
                t = threading.Thread(target=bridge.worker, daemon=True)
                t.start()
                time.sleep(0.15)
                execv_mock.assert_not_called()
                perf_spy.assert_not_called()
                self.assertTrue(bridge._draining)
                self.assertFalse(bridge._reload_draining)
                self.assertTrue(bridge.job_q.is_draining())

    def test_dr3_pre_reload_self_check_failure_full_reset_and_reentry_preserves_draining(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            bridge.BOT_META.update({"bot_id": 1001, "handle": "dr3_worker_bot", "resolved": True})
            reload_path = Path(bridge.RELOAD_TRIGGER)
            reload_path.write_text("reload\n", encoding="utf-8")

            with bridge.session_lock:
                bridge._draining = True
                bridge._reload_draining = True
                bridge._reload_pending_notify = (ADMIN_UID, 77)
            bridge.job_q.set_draining(True)
            # Publish initial draining=True heartbeat
            bridge._publish_bot_heartbeat()
            roster_before = {b["handle"]: b for b in bridge.bot_bus.list_roster()}
            self.assertTrue(roster_before["dr3_worker_bot"]["draining"])

            # Part A: _pre_reload_self_check failure resets ALL draining flags, removes sentinel,
            # refreshes heartbeat draining=False, and allows _bot_bus_loop to resume consuming inbox.
            hb_calls: list[int] = []
            orig_hb = bridge._publish_bot_heartbeat

            def spy_hb():
                hb_calls.append(1)
                return orig_hb()

            with (
                mock.patch.object(bridge, "_pre_reload_self_check", return_value=(False, "syntax boom")),
                mock.patch.object(bridge, "_publish_bot_heartbeat", side_effect=spy_hb),
                mock.patch.object(bridge, "send") as send_mock,
            ):
                res = bridge.perform_hot_reload(notify_chat_id=ADMIN_UID, wait_drain=False)

            self.assertFalse(res)
            self.assertFalse(bridge._reload_in_progress)
            self.assertFalse(bridge._draining)
            self.assertFalse(bridge._reload_draining)
            self.assertEqual((None, None), bridge._reload_pending_notify)
            self.assertFalse(bridge.job_q.is_draining())
            self.assertFalse(reload_path.exists())
            self.assertGreaterEqual(len(hb_calls), 1)
            send_mock.assert_called_once()

            roster_after = {b["handle"]: b for b in bridge.bot_bus.list_roster()}
            self.assertFalse(roster_after["dr3_worker_bot"]["draining"])

            # Verify _bot_bus_loop resumes popping inbox packets immediately after self-check failure reset
            popped_handles: list[str] = []

            def fake_pop(handle):
                popped_handles.append(handle)
                bridge.shutting_down = True
                return []

            bridge.shutting_down = False
            with (
                mock.patch.object(bridge, "_init_bot_identity"),
                mock.patch.object(bridge, "_publish_bot_heartbeat"),
                mock.patch.object(bridge, "register_bot_commands"),
                mock.patch.object(bridge.bot_bus, "reap_zombie_jobs", return_value=[]),
                mock.patch.object(bridge.bot_bus, "pop_inbox_packets", side_effect=fake_pop),
                mock.patch.object(bridge.time, "sleep"),
            ):
                bridge._bot_bus_loop()
            self.assertEqual(["dr3_worker_bot"], popped_handles)

            # Part B: Concurrent re-entry early return MUST NOT clear _draining / _reload_draining / job_q._draining
            bridge.shutting_down = False
            with bridge.session_lock:
                bridge._reload_in_progress = True
                bridge._draining = True
                bridge._reload_draining = True
            bridge.job_q.set_draining(True)
            self.assertFalse(bridge.perform_hot_reload(wait_drain=False))
            self.assertTrue(bridge._reload_in_progress)
            self.assertTrue(bridge._draining)
            self.assertTrue(bridge._reload_draining)
            self.assertTrue(bridge.job_q.is_draining())

    def test_dr4_publish_bot_heartbeat_reports_draining_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            bridge.BOT_META.update({"bot_id": 1002, "handle": "dr4_hb_bot", "resolved": True})

            with bridge.session_lock:
                bridge._draining = False
            bridge._publish_bot_heartbeat()
            roster_1 = {b["handle"]: b for b in bridge.bot_bus.list_roster()}
            self.assertFalse(roster_1["dr4_hb_bot"]["draining"])

            with bridge.session_lock:
                bridge._draining = True
            bridge._publish_bot_heartbeat()
            roster_2 = {b["handle"]: b for b in bridge.bot_bus.list_roster()}
            self.assertTrue(roster_2["dr4_hb_bot"]["draining"])

    def test_dr5_verify_gate_step_unittest_isolates_reload_trigger_and_bot_bus(self):
        scripts_dir = str(REPO_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import verify_gate  # noqa: E402

        with tempfile.TemporaryDirectory(prefix="dr5_iso_gate_") as td:
            root = Path(td) / "repo"
            (root / "tests").mkdir(parents=True)
            ext_sentinel = Path(td) / "external_live_reload.trigger"
            ext_sentinel.write_text("LIVE_DO_NOT_DELETE\n", encoding="utf-8")
            ext_bus = Path(td) / "external_live_bus"
            ext_bus.mkdir(parents=True)
            ext_env_file = Path(td) / "external_live.env"
            ext_env_file.write_text(f"AGY_TG_RELOAD_FILE={ext_sentinel}\n", encoding="utf-8")

            # Mini test asserts it received isolated per-subprocess temp paths and NEVER touches external paths
            (root / "tests" / "test_bridge_core.py").write_text(
                "import os, pathlib, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_isolated_env(self):\n"
                "        ef = os.environ.get('AGY_TG_ENV_FILE', '')\n"
                "        rf = os.environ.get('AGY_TG_RELOAD_FILE', '')\n"
                "        bd = os.environ.get('AGY_BOT_BUS_DIR', '')\n"
                f"        self.assertNotEqual(ef, {str(ext_env_file)!r})\n"
                "        self.assertFalse(os.path.exists(ef))\n"
                f"        self.assertNotEqual(rf, {str(ext_sentinel)!r})\n"
                "        self.assertNotEqual(rf, '/tmp/agy_bridge_reload')\n"
                f"        self.assertNotEqual(bd, {str(ext_bus)!r})\n"
                "        self.assertNotIn('.gemini/antigravity-cli/cache/bot_bus', bd)\n"
                "        self.assertTrue(os.path.isdir(bd))\n"
                "        pathlib.Path(rf).write_text('x', encoding='utf-8')\n"
                "        pathlib.Path(rf).unlink()\n"
                "        (pathlib.Path(bd) / 'probe.json').write_text('{}', encoding='utf-8')\n",
                encoding="utf-8",
            )

            with mock.patch.dict(
                os.environ,
                {
                    "AGY_TG_ENV_FILE": str(ext_env_file),
                    "AGY_TG_RELOAD_FILE": str(ext_sentinel),
                    "AGY_BOT_BUS_DIR": str(ext_bus),
                },
                clear=False,
            ):
                step = verify_gate.step_unittest(
                    root,
                    "bridge",
                    system_py=sys.executable,
                    camoufox_py=None,
                    workers=1,
                )

            self.assertEqual("pass", step.status, step.summary)
            self.assertTrue(ext_sentinel.exists(), "External live reload sentinel MUST remain untouched")
            self.assertEqual("LIVE_DO_NOT_DELETE\n", ext_sentinel.read_text(encoding="utf-8"))
            self.assertEqual([], list(ext_bus.iterdir()), "External live bot_bus dir MUST remain untouched")

    def test_p2_1_perform_hot_reload_aborts_before_execv_if_shutdown_arrives_during_sleep(self):
        """P2-1: If shutting_down flips True during the 0.3s sleep before os.execv, abort cleanly
        with 0 execv calls and preserve _draining=True / job_q.is_draining()=True.
        """
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)

            def _sleep_flip_shutdown(_sec):
                bridge.shutting_down = True

            with (
                mock.patch.object(bridge, "_pre_reload_self_check", return_value=(True, "ok")),
                mock.patch.object(bridge, "_snapshot_lkg"),
                mock.patch.object(bridge, "_write_reload_breadcrumb"),
                mock.patch.object(bridge, "close_all_sessions_sync"),
                mock.patch.object(bridge, "_cleanup_google_login_flows"),
                mock.patch.object(bridge, "_lb_stop_external_watch"),
                mock.patch.object(bridge, "_stop_studio_ipc"),
                mock.patch.object(bridge, "_stop_gateway_adapter"),
                mock.patch.object(bridge.time, "sleep", side_effect=_sleep_flip_shutdown),
                mock.patch.object(bridge.os, "execv") as execv_mock,
            ):
                ok = bridge.perform_hot_reload(wait_drain=False)

            self.assertFalse(ok)
            execv_mock.assert_not_called()
            self.assertTrue(bridge._draining)
            self.assertFalse(bridge._reload_draining)
            self.assertFalse(bridge._reload_in_progress)
            self.assertTrue(bridge.job_q.is_draining())


if __name__ == "__main__":
    unittest.main()

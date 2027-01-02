"""Wave C unit & counterexample tests (WC1–WC8): bounded cross-scope parallelism,
strict same-scope/cid serialization, scoped cancellation, cross-group privacy,
fast-reply `--mode plan` recovery, per-scope outbox isolation, and full-slot reload drain.
"""

from __future__ import annotations

import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


G1 = -10100
G2 = -10200
G3 = -10300
G4 = -10400
S1 = str(G1)
S2 = str(G2)
S3 = str(G3)
S4 = str(G4)
ADMIN_UID = 10001
RO_UID = 10002


def _load_isolated_bridge(tmp_dir: str):
    env_patch = {
        "AGY_TG_BOT_TOKEN": "0:" + "test",
        "AGY_TG_ALLOWED_CHATS": f"{S1},{S2},{S3},{S4},{ADMIN_UID}",
        "AGY_TG_ADMIN_USERS": str(ADMIN_UID),
        "AGY_TG_WORKDIR": tmp_dir,
        "AGY_TG_STATE_FILE": os.path.join(tmp_dir, "state.json"),
        "AGY_TG_QUEUE_FILE": os.path.join(tmp_dir, "queue.json"),
        "AGY_TG_ENV_FILE": os.path.join(tmp_dir, "nonexistent.env"),
        "AGY_TG_RELOAD_FILE": os.path.join(tmp_dir, "reload.trigger"),
        "AGY_TG_MAX_CONCURRENT_SCOPES": "3",
        "AGY_BOT_BUS_DIR": os.path.join(tmp_dir, "bus"),
        "AGY_CLAUDE_MEM_PROXY_DISABLE": "1",
    }
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import bridge  # type: ignore

        mod = importlib.reload(bridge)
        mod.BOT_OUTBOX_DIR = os.path.join(tmp_dir, "outbox")
        os.makedirs(mod.BOT_OUTBOX_DIR, exist_ok=True)
        mod.IMG_CLAIMS_FILE = os.path.join(tmp_dir, "img_claims.json")
        mod.BRAIN_ROOT = os.path.join(tmp_dir, "brain")
        os.makedirs(mod.BRAIN_ROOT, exist_ok=True)
        mod.WORKDIR = tmp_dir
        mod.UPLOADDIR = os.path.join(tmp_dir, "uploads")
        os.makedirs(mod.UPLOADDIR, exist_ok=True)
        return mod


class _FakeWarmSession:
    def __init__(self, cid="cid-x", last_used=None):
        self.cid = cid
        self.last_used = time.time() if last_used is None else last_used
        self.closed = False
        self.force_closed = False
        self.driver_name = "agy"

    def is_alive(self):
        return not self.closed

    def matches(self, conv, mode, model, effort, project, workdir, **kw):
        return False

    def close(self, force=False):
        self.closed = True
        self.force_closed = bool(force)


class TestWaveCConcurrentScopes(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="wave_c_test_")
        self.tmp_dir = self._tmp.name
        self.br = _load_isolated_bridge(self.tmp_dir)
        self._reset_bridge_state()

    def tearDown(self):
        self._reset_bridge_state()
        self._tmp.cleanup()

    def _reset_bridge_state(self):
        with self.br.session_lock:
            self.br._active_turns.clear()
            self.br._active_turns_by_gen.clear()
            self.br._active_cids.clear()
            self.br._active_cid_owners.clear()
            self.br._recent_turn_intervals.clear()
            self.br._session_pool.clear()
            self.br.session_dirty_scopes.clear()
            self.br._draining = False
            self.br._reload_draining = False
            self.br._reload_in_progress = False
            self.br._reload_pending_notify = (None, None)
            self.br._sync_legacy_turn_mirrors_locked()
        self.br.shutting_down = False
        self.br.job_q.set_draining(False)
        self.br.job_q.clear_all()
        with self.br.job_q._cond:
            self.br.job_q._dispatched.clear()
            self.br.job_q._dispatched_cancel_flags.clear()
            self.br.job_q._dispatched_priorities.clear()
            self.br.job_q._busy_cids.clear()

    # ------------------------------------------------------------------ WC1
    def test_wc1_max_concurrent_scopes_parsing_and_whitelist(self):
        self.assertIn("AGY_TG_MAX_CONCURRENT_SCOPES", self.br._HOT_RELOAD_ENV_WHITELIST)
        self.assertEqual(self.br._parse_max_concurrent_scopes(None), 3)
        self.assertEqual(self.br._parse_max_concurrent_scopes(""), 3)
        self.assertEqual(self.br._parse_max_concurrent_scopes("0"), 3)
        self.assertEqual(self.br._parse_max_concurrent_scopes("-5"), 3)
        self.assertEqual(self.br._parse_max_concurrent_scopes("abc"), 3)
        self.assertEqual(self.br._parse_max_concurrent_scopes(True), 3)
        self.assertEqual(self.br._parse_max_concurrent_scopes("1"), 1)
        self.assertEqual(self.br._parse_max_concurrent_scopes("5"), 5)
        self.assertEqual(self.br._parse_max_concurrent_scopes("8"), 8)
        self.assertEqual(self.br._parse_max_concurrent_scopes("99"), 8)
        self.assertGreaterEqual(self.br.MAX_WARM_SESSIONS, self.br.MAX_CONCURRENT_SCOPES)

    def test_wc1_cross_scope_parallel_execution_and_n1_degradation(self):
        # 1. With MAX_CONCURRENT_SCOPES=3, Scope B is NOT treated as busy when only Scope A is running.
        with self.br.session_lock:
            self.br._claim_turn_slot_locked(scope_key=S1, chat_id=G1)
        self.assertTrue(self.br._is_busy_for_scope(S1))
        self.assertFalse(self.br._is_busy_for_scope(S2))

        sent_msgs = []
        fast_calls = []
        with (
            mock.patch.object(self.br, "send", side_effect=lambda cid, txt, **kw: sent_msgs.append((cid, txt))),
            mock.patch.object(self.br, "_run_fast_group_reply", side_effect=lambda *a, **kw: fast_calls.append(a)),
        ):
            self.br.enqueue(G2, "parallel question?", scope_key=S2, is_mention=True, raw_text="进度?")
        self.assertEqual(fast_calls, [])
        self.assertEqual(sent_msgs, [])

        # 2. Prove N=3 workers genuinely run 3 distinct scopes simultaneously via a Barrier.
        self._reset_bridge_state()
        barrier = threading.Barrier(3, timeout=3.0)
        peak_lock = threading.Lock()
        active_now = [0]
        peak_active = [0]
        done_ev = threading.Event()
        completed = []

        def fake_run(chat_id, prompt, **kw):
            with peak_lock:
                active_now[0] += 1
                peak_active[0] = max(peak_active[0], active_now[0])
            barrier.wait()
            time.sleep(0.05)
            with peak_lock:
                active_now[0] -= 1
                completed.append(kw.get("scope_key"))
                if len(completed) == 3:
                    done_ev.set()

        self.br.job_q.put((G1, None, S1, "job-a"))
        self.br.job_q.put((G2, None, S2, "job-b"))
        self.br.job_q.put((G3, None, S3, "job-c"))

        with mock.patch.object(self.br, "run_agy", side_effect=fake_run):
            threads = [threading.Thread(target=self.br.worker, daemon=True) for _ in range(3)]
            for t in threads:
                t.start()
            self.assertTrue(done_ev.wait(timeout=5.0))
        self.assertEqual(peak_active[0], 3)

        # 3. With N=1, another scope IS treated as busy (exact single-thread degradation).
        self._reset_bridge_state()
        with mock.patch.object(self.br, "MAX_CONCURRENT_SCOPES", 1):
            with self.br.session_lock:
                self.br._claim_turn_slot_locked(scope_key=S1, chat_id=G1)
            self.assertTrue(self.br._is_busy_for_scope(S2))

    # ------------------------------------------------------------------ WC2
    def test_wc2_same_scope_serial_and_no_hol_blocking(self):
        q = self.br.job_q
        q.put((G1, None, S1, "A1"))
        q.put((G1, None, S1, "A2"))
        q.put((G2, None, S2, "B1"))

        qid_a1, item_a1 = q.get_entry(scope_serial=True)
        self.assertEqual(item_a1[3], "A1")

        # Next get_entry MUST skip blocked A2 and dispatch B1 immediately (zero HOL blocking).
        qid_b1, item_b1 = q.get_entry(scope_serial=True)
        self.assertEqual(item_b1[3], "B1")

        # Now A2 must wait until A1 calls task_done(qid_a1).
        got_a2 = []
        t_wait = threading.Thread(
            target=lambda: got_a2.append(q.get_entry(scope_serial=True)),
            daemon=True,
        )
        t_wait.start()
        time.sleep(0.08)
        self.assertEqual(got_a2, [])

        q.task_done(qid_a1)
        t_wait.join(timeout=2.0)
        self.assertEqual(len(got_a2), 1)
        self.assertEqual(got_a2[0][1][3], "A2")
        q.task_done(got_a2[0][0])
        q.task_done(qid_b1)

    def test_wc2_same_scope_compact_serializes_with_chat_turn(self):
        q = self.br.job_q
        q.put((G1, None, S1, ("__CHAT_TURN__", {"prompt": "hi", "user_role": "admin"})))
        q.put((G1, None, S1, ("__COMPACT__", "")))
        q.put((G2, None, S2, "other"))

        qid1, it1 = q.get_entry(scope_serial=True)
        self.assertEqual(it1[2], S1)
        qid2, it2 = q.get_entry(scope_serial=True)
        self.assertEqual(it2[2], S2)
        q.task_done(qid1)
        qid3, it3 = q.get_entry(scope_serial=True)
        self.assertEqual(it3[2], S1)
        self.assertEqual(it3[3][0], "__COMPACT__")
        q.task_done(qid2)
        q.task_done(qid3)

    # ------------------------------------------------------------------ WC3
    def test_wc3_active_cid_mutex_blocks_duplicate_cid_across_scopes(self):
        q = self.br.job_q
        cid_shared = "-".join(["1" * 8, "2" * 4, "3" * 4, "4" * 4, "5" * 12])
        cid_other = "-".join(["a" * 8, "b" * 4, "c" * 4, "d" * 4, "e" * 12])
        q.register_active_cid(cid_shared)
        q.put((G1, None, S1, ("__CHAT_TURN__", {"prompt": "p1", "cid": cid_shared, "user_role": "admin"})))
        q.put((G2, None, S2, ("__CHAT_TURN__", {"prompt": "p2", "cid": cid_other, "user_role": "admin"})))

        # Must skip p1 (busy cid) and dispatch p2 immediately.
        qid2, it2 = q.get_entry(scope_serial=True)
        self.assertEqual(it2[2], S2)
        q.task_done(qid2)

        # Releasing cid_shared wakes p1 immediately.
        got_p1 = []
        tw = threading.Thread(target=lambda: got_p1.append(q.get_entry(scope_serial=True)), daemon=True)
        tw.start()
        time.sleep(0.08)
        self.assertEqual(got_p1, [])
        q.unregister_active_cid(cid_shared)
        tw.join(timeout=2.0)
        self.assertEqual(len(got_p1), 1)
        self.assertEqual(got_p1[0][1][2], S1)
        q.task_done(got_p1[0][0])

        # run_agy() MUST fail-closed on TG path when ConversationLease.try_acquire returns None.
        sent_msgs = []
        spawned = []
        with (
            mock.patch.object(self.br.studio_ipc.ConversationLease, "try_acquire", return_value=None),
            mock.patch.object(self.br, "_acquire_session", side_effect=lambda *a, **kw: spawned.append(a)),
            mock.patch.object(self.br, "send", side_effect=lambda cid, txt, **kw: sent_msgs.append(txt)),
        ):
            self.br.run_agy(G1, "hello", scope_key=S1, override_cid=cid_shared)
        self.assertEqual(spawned, [])
        self.assertTrue(any("session_busy" in m or "占用" in m for m in sent_msgs))

    # ------------------------------------------------------------------ WC4
    def test_wc4_cancel_current_task_isolates_other_active_scopes(self):
        ro_sk = f"{S1}:ro:{RO_UID}"
        sess_a = _FakeWarmSession("cid-a")
        sess_b = _FakeWarmSession("cid-b")
        sess_ro = _FakeWarmSession("cid-ro")
        with self.br.session_lock:
            slot_a = self.br._claim_turn_slot_locked(scope_key=S1, chat_id=G1)
            slot_ro = self.br._claim_turn_slot_locked(scope_key=ro_sk, chat_id=G1)
            slot_b = self.br._claim_turn_slot_locked(scope_key=S2, chat_id=G2)
            self.br._session_pool[S1] = sess_a
            self.br._session_pool[ro_sk] = sess_ro
            self.br._session_pool[S2] = sess_b

        with (
            mock.patch.object(self.br, "send"),
            mock.patch.object(self.br, "close_session_async", side_effect=lambda s, force=False: s.close(force=force)),
        ):
            # queued_in_scope_before == 0 MUST NOT kill Scope B!
            self.br.cancel_current_task(G1, clear_all=False, scope_key=S1)

        self.assertTrue(slot_a.cancel_ev.is_set())
        self.assertTrue(slot_ro.cancel_ev.is_set())
        self.assertFalse(slot_b.cancel_ev.is_set())
        self.assertTrue(sess_a.closed)
        self.assertTrue(sess_ro.closed)
        self.assertFalse(sess_b.closed)
        self.assertIn(S2, self.br._session_pool)

    def test_wc4_preempt_and_agent_driver_exempt_all_active_slots(self):
        import agent_driver  # type: ignore

        now = time.time()
        sess_a = _FakeWarmSession("cid-a", last_used=now - 1000)
        sess_b = _FakeWarmSession("cid-b", last_used=now - 900)
        sess_idle = _FakeWarmSession("cid-idle", last_used=now - 800)
        with self.br.session_lock:
            slot_a = self.br._claim_turn_slot_locked(scope_key=S1, chat_id=G1)
            slot_b = self.br._claim_turn_slot_locked(scope_key=S2, chat_id=G2)
            self.br._session_pool[S1] = sess_a
            self.br._session_pool[S2] = sess_b
            self.br._session_pool[S3] = sess_idle

        # _preempt_active_turn_for_scope only preempts target scope
        pre_ok, other_busy, _to_kill, _gen = self.br._preempt_active_turn_for_scope(S1)
        self.assertTrue(pre_ok)
        self.assertTrue(other_busy)
        self.assertTrue(slot_a.preempted)
        self.assertFalse(slot_b.preempted)

        # agent_driver.invalidate_session must mark BOTH active slots dirty, closing only idle
        # (re-register sess_a after preempt popped it to test both active slots together)
        self.br._session_pool[S1] = _FakeWarmSession("cid-a2", last_used=now - 1000)
        sess_a2 = self.br._session_pool[S1]
        with mock.patch.object(self.br, "close_session_async", side_effect=lambda s, force=False: s.close(force=force)):
            agent_driver.invalidate_session("test", force=False, scope_key=None, host=self.br)
        self.assertIn(S1, self.br.session_dirty_scopes)
        self.assertIn(S2, self.br.session_dirty_scopes)
        self.assertFalse(sess_a2.closed)
        self.assertFalse(sess_b.closed)
        self.assertTrue(sess_idle.closed)

        # _acquire_session LRU eviction must exempt active slots and honor cap >= MAX_CONCURRENT_SCOPES
        self.br._session_pool[S3] = _FakeWarmSession("cid-idle2", last_used=now - 500)
        fake_driver = mock.MagicMock()
        fake_driver.name = "agy"
        fake_driver.spawn_session.return_value = _FakeWarmSession("cid-new", last_used=now)
        reg = agent_driver.DriverRegistry(register_builtin=False)
        reg.register_driver("agy", fake_driver)
        with (
            mock.patch.object(self.br, "MAX_WARM_SESSIONS", 1),
            mock.patch.object(self.br, "MAX_CONCURRENT_SCOPES", 3),
            mock.patch.object(self.br, "close_session_async", side_effect=lambda s, force=False: s.close(force=force)),
        ):
            agent_driver._acquire_session(
                S4, "cid-new", "auto", "m", "low", "p", self.tmp_dir,
                driver="agy", registry=reg, host=self.br,
            )
        self.assertIn(S1, self.br._session_pool)
        self.assertIn(S2, self.br._session_pool)
        self.assertIn(S4, self.br._session_pool)
        self.assertNotIn(S3, self.br._session_pool)

    def test_wc4_studio_ipc_multi_slot_abort_and_cancel_job(self):
        import studio_ipc_handlers as sih  # type: ignore

        sih.bind_host(self.br)
        self.br._studio_ipc_buffer.create_turn(
            "turn-w1", owner_user_id=ADMIN_UID, actor_username="u", bot_handle="b",
            scope_key=f"web:{ADMIN_UID}:c1", cid="cid-w1", source="web", prompt_preview="p",
        )
        with self.br.session_lock:
            slot_web = self.br._claim_turn_slot_locked(scope_key=f"web:{ADMIN_UID}:c1", web_id="turn-w1", cid="cid-w1")
            slot_tg = self.br._claim_turn_slot_locked(scope_key=S2, chat_id=G2, cid="cid-tg")
            slot_bus = self.br._claim_turn_slot_locked(scope_key="bus:job-9", bus_job_id="job-9")

        code, body = sih._studio_ipc_abort_turn("turn-w1", ADMIN_UID)
        self.assertEqual(code, 200)
        self.assertTrue(body["aborted"])
        self.assertTrue(slot_web.cancel_ev.is_set())
        self.assertFalse(slot_tg.cancel_ev.is_set())
        self.assertFalse(slot_bus.cancel_ev.is_set())

        fake_job = {"job_id": "job-9", "status": "running", "cancel_requested": False}
        with (
            mock.patch.object(self.br.bot_bus, "get_job", return_value=fake_job),
            mock.patch.object(self.br.bot_bus, "cancel_job", return_value={**fake_job, "cancel_requested": True}),
        ):
            jcode, jbody = sih._studio_ipc_cancel_job("job-9", ADMIN_UID)
        self.assertEqual(jcode, 200)
        self.assertTrue(jbody["cancelled"])
        self.assertTrue(slot_bus.cancel_ev.is_set())
        self.assertFalse(slot_tg.cancel_ev.is_set())

    # ------------------------------------------------------------------ WC5
    def test_wc5_cross_group_privacy_zero_leakage(self):
        with self.br.session_lock:
            self.br._claim_turn_slot_locked(scope_key=f"{S1}:77", chat_id=G1, thread_id=77)
            self.br._claim_turn_slot_locked(scope_key=S2, chat_id=G2)
            self.br._claim_turn_slot_locked(scope_key="bus:job-sec", chat_id=G1, bus_job_id="job-sec")

        with mock.patch.object(
            self.br.bot_bus, "get_job",
            return_value={"job_id": "job-sec", "origin_chat_id": G1, "label": "秘密任务标题"},
        ):
            busy, desc, _pending = self.br._describe_active_busy_task(for_scope=S3)
            self.assertTrue(busy)
            for forbidden in (S1, S2, "77", "job-sec", "秘密任务标题"):
                self.assertNotIn(forbidden, desc)

            sent_status = []
            with mock.patch.object(self.br, "send", side_effect=lambda cid, txt, **kw: sent_status.append(txt)):
                self.br.cmd_status(G3, scope_key=S3)
            joined = "\n".join(sent_status)
            for forbidden in (S1, S2, ":77", "job-sec", "秘密任务标题"):
                self.assertNotIn(forbidden, joined)

        self.assertNotIn(S1, self.br._sanitize_fast_busy_desc(f"会话 {S1}:77", for_scope=S3))

    # ------------------------------------------------------------------ WC6
    def test_wc6_fast_group_reply_mode_plan_and_json_recovery(self):
        seen_cmds = []
        sent_rich = []
        logs = []

        # Case A: nested result.response with leading log line + trailing noise
        noisy_out = 'debug line\n{"other": 1}\n{"result": {"response": "嵌套快答内容", "status": "SUCCESS", "conversation_id": "fcid-1"}}\n'
        with (
            mock.patch.object(self.br, "_run_subprocess_group", side_effect=lambda cmd, **kw: (seen_cmds.append(cmd) or (0, noisy_out, ""))),
            mock.patch.object(self.br, "send_rich", side_effect=lambda cid, txt, **kw: (sent_rich.append(txt) or (11, ""))),
            mock.patch.object(self.br, "log", side_effect=logs.append),
            mock.patch.object(self.br.bot_bus, "format_unseen_group_history", return_value=""),
            mock.patch.object(self.br.bot_profiles, "register_cid_owner"),
            mock.patch.object(self.br, "_record_session_origin_safe"),
        ):
            self.br._fast_chat_sem.acquire()
            self.br._run_fast_group_reply(G1, "进度如何？", busy_desc=f"会话 {S2}")
        self.assertTrue(seen_cmds)
        self.assertIn("--mode", seen_cmds[0])
        mode_idx = seen_cmds[0].index("--mode")
        self.assertEqual(seen_cmds[0][mode_idx + 1], "plan")
        self.assertEqual(sent_rich[-1], "嵌套快答内容")

        # Case B: empty response + WAITING -> transcript recovery tried; if still empty, logs diagnostics and omits "stderr rc=0"
        empty_json = json.dumps({"status": "WAITING", "response": "", "conversation_id": "fcid-2"})
        dummy_err = "key=" + "sk" + "-" + ("x" * 24)
        with (
            mock.patch.object(self.br, "_run_subprocess_group", return_value=(0, empty_json, dummy_err)),
            mock.patch.object(self.br, "_recover_turn_reply_from_transcript", return_value=""),
            mock.patch.object(self.br, "send_rich", side_effect=lambda cid, txt, **kw: (sent_rich.append(txt) or (12, ""))),
            mock.patch.object(self.br, "log", side_effect=logs.append),
            mock.patch.object(self.br.bot_bus, "format_unseen_group_history", return_value=""),
            mock.patch.object(self.br.bot_profiles, "register_cid_owner"),
            mock.patch.object(self.br, "_record_session_origin_safe"),
        ):
            self.br._fast_chat_sem.acquire()
            self.br._run_fast_group_reply(G1, "进度如何？", busy_desc="当前任务")
        self.assertNotIn("stderr rc=0", sent_rich[-1])
        self.assertTrue(any("fast_group_reply empty response:" in line and "status=WAITING" in line for line in logs))

    # ------------------------------------------------------------------ WC7
    def test_wc7_per_scope_outbox_and_shared_fallback_suppressed(self):
        ob_a = self.br._outbox_dir_for_scope(S1)
        ob_b = self.br._outbox_dir_for_scope(S2)
        self.assertNotEqual(ob_a, ob_b)

        img_a = os.path.join(ob_a, "chart_a.png")
        img_b = os.path.join(ob_b, "chart_b.png")
        shared_img = os.path.join(self.tmp_dir, "shared_tmp.png")
        for p in (img_a, img_b, shared_img):
            with open(p, "wb") as f:
                f.write(b"\x89PNG\r\n\x1a\n" + b"0" * 128)
        started = time.time() - 2.0

        # Active sibling turn inside SAME process suppresses Step 4 shared fallback.
        with self.br.session_lock:
            self.br._claim_turn_slot_locked(scope_key=S2, chat_id=G2)
        found_a = self.br.collect_step_images(
            "", "", started, {}, {}, turn_tool_texts=["screenshot"], workdir=self.tmp_dir,
            outbox_dir=ob_a, turn_gen=999,
        )
        found_paths = [p for p, _ in found_a]
        self.assertIn(os.path.realpath(img_a), found_paths)
        self.assertNotIn(os.path.realpath(img_b), found_paths)
        self.assertNotIn(os.path.realpath(shared_img), found_paths)

        # _claim_shared_image isolates same BOT_INSTANCE_ID by distinct turn owner.
        st = os.stat(shared_img)
        self.assertTrue(self.br._claim_shared_image(os.path.realpath(shared_img), st.st_mtime, owner="gen:1"))
        self.assertFalse(self.br._claim_shared_image(os.path.realpath(shared_img), st.st_mtime, owner="gen:2"))

    # ------------------------------------------------------------------ WC8
    def test_wc8_hot_reload_drains_all_active_slots_and_runs_once(self):
        # 1. sig_handler flips draining on job_q immediately
        self.br.sig_handler(15, None)
        self.assertTrue(self.br.shutting_down)
        self.assertTrue(self.br.job_q.is_draining())

        # 2. Two active workers + RELOAD_TRIGGER -> Worker 1 exiting must NOT reload while Worker 2 is active
        self._reset_bridge_state()
        Path(self.br.RELOAD_TRIGGER).write_text("reload\n", encoding="utf-8")
        reload_calls = []
        w1_release = threading.Event()
        w2_release = threading.Event()
        w1_started = threading.Event()
        w2_started = threading.Event()
        w1_done = threading.Event()
        w2_done = threading.Event()

        def fake_run(chat_id, prompt, **kw):
            sk = kw.get("scope_key")
            if sk == S1:
                w1_started.set()
                w1_release.wait(timeout=3.0)
                w1_done.set()
            elif sk == S2:
                w2_started.set()
                w2_release.wait(timeout=3.0)
                w2_done.set()

        self.br.job_q.put((G1, None, S1, "t1"))
        self.br.job_q.put((G2, None, S2, "t2"))

        with (
            mock.patch.object(self.br, "run_agy", side_effect=fake_run),
            mock.patch.object(self.br, "perform_hot_reload", side_effect=lambda **kw: (reload_calls.append(1) or True)),
        ):
            t1 = threading.Thread(target=self.br.worker, daemon=True)
            t2 = threading.Thread(target=self.br.worker, daemon=True)
            t1.start()
            t2.start()
            self.assertTrue(w1_started.wait(timeout=2.0))
            self.assertTrue(w2_started.wait(timeout=2.0))

            # Release Worker 1 only -> reload MUST NOT fire yet
            w1_release.set()
            self.assertTrue(w1_done.wait(timeout=2.0))
            time.sleep(0.15)
            self.assertEqual(len(reload_calls), 0)
            self.assertTrue(self.br.job_q.is_draining())

            # Release Worker 2 -> reload fires EXACTLY once
            w2_release.set()
            self.assertTrue(w2_done.wait(timeout=2.0))
            deadline = time.time() + 2.0
            while len(reload_calls) == 0 and time.time() < deadline:
                time.sleep(0.05)
            self.assertEqual(len(reload_calls), 1)

    # ------------------------------------------------------------------ Round 2 regressions
    def test_p0_reload_sentinel_task_done_does_not_evict_active_dispatched_task(self):
        q = self.br.job_q
        q.put((G1, None, S1, "A1"))
        qid_a1, item_a1 = q.get_entry(scope_serial=True)
        self.assertEqual(item_a1[3], "A1")
        self.assertEqual(q.active_dispatched_count(), 1)
        self.assertTrue(q.is_scope_busy(S1))

        # Queue same-scope A2 behind A1, then inject __RELOAD__ control sentinel.
        q.put((G1, None, S1, "A2"))
        q.put((G1, None, S1, "__RELOAD__"))
        reload_qid, reload_item = q.get_entry(scope_serial=True)
        self.assertEqual(reload_item[3], "__RELOAD__")

        # Completing sentinel (and stale qid) MUST NOT pop active A1 from _dispatched.
        q.task_done(reload_qid)
        self.assertEqual(q.active_dispatched_count(), 1)
        self.assertTrue(q.is_scope_busy(S1))

        q.task_done("nonexistent-stale-qid")
        self.assertEqual(q.active_dispatched_count(), 1)
        self.assertTrue(q.is_scope_busy(S1))

        # Same-scope A2 MUST stay blocked until A1 explicitly calls task_done(qid_a1).
        got_a2 = []
        t_wait = threading.Thread(
            target=lambda: got_a2.append(q.get_entry(scope_serial=True)),
            daemon=True,
        )
        t_wait.start()
        time.sleep(0.08)
        self.assertEqual(got_a2, [])

        q.task_done(qid_a1)
        t_wait.join(timeout=2.0)
        self.assertEqual(len(got_a2), 1)
        self.assertEqual(got_a2[0][1][3], "A2")
        self.assertEqual(q.active_dispatched_count(), 1)

        # Legacy no-arg task_done(None) still pops the head of _dispatched for backward compatibility.
        q.task_done()
        self.assertEqual(q.active_dispatched_count(), 0)
        self.assertFalse(q.is_scope_busy(S1))

    def test_p0_sibling_cancel_legacy_mirror_does_not_abort_slot_a_compaction(self):
        class _CompactFakeSession(_FakeWarmSession):
            def __init__(self, cid):
                super().__init__(cid=cid)
                self.capabilities = None
                self.prompts = []
                self._events = [{"event": "result", "result": {"status": "SUCCESS", "conversation_id": cid}}]

            def send_user_prompt(self, prompt, raw_slash=False):
                self.prompts.append((prompt, raw_slash))

            def next_event(self, timeout=0.25):
                return self._events.pop(0) if self._events else {"event": "__eof__"}

            def get_stderr_text(self):
                return ""

        cid_a = "cid-compact-a"
        cid_b = "cid-compact-b"
        sess_a = _CompactFakeSession(cid_a)
        sess_b = _FakeWarmSession(cid_b)
        with self.br.session_lock:
            slot_a = self.br._claim_turn_slot_locked(scope_key=S1, chat_id=G1, cid=cid_a)
            slot_b = self.br._claim_turn_slot_locked(scope_key=S2, chat_id=G2, cid=cid_b)
            self.br._session_pool[S1] = sess_a
            self.br._session_pool[S2] = sess_b

        with (
            mock.patch.object(self.br, "send"),
            mock.patch.object(self.br, "close_session_async", side_effect=lambda s, force=False: s.close(force=force)),
        ):
            # Cancel primary (most recently added) Slot B -> legacy mirror cancel_requested becomes True!
            self.br.cancel_current_task(G2, clear_all=False, scope_key=S2)

        self.assertTrue(slot_b.cancel_ev.is_set())
        self.assertFalse(slot_a.cancel_ev.is_set())
        self.assertTrue(self.br.cancel_requested)

        invalidated = []
        tg_messages = []
        fake_stats = {"raw_ctx_tokens": 180000, "ctx_tokens": 180000, "total_lines": 50, "just_compacted": False}
        fake_after = {"raw_ctx_tokens": 14000, "ctx_tokens": 14000, "total_lines": 52, "just_compacted": True}

        with (
            mock.patch.object(self.br, "_check_compact_support", return_value=(True, "agy")),
            mock.patch.object(self.br, "_acquire_session", return_value=(sess_a, True)),
            mock.patch.object(self.br, "_reply_gate_limit", return_value=None),
            mock.patch.object(self.br, "get_transcript_line_count", return_value=50),
            mock.patch.object(
                self.br,
                "invalidate_session",
                side_effect=lambda *a, **kw: invalidated.append((a, kw)),
            ),
            mock.patch.object(self.br, "should_auto_compact", return_value=(True, fake_stats)),
            mock.patch.object(self.br, "get_context_stats", return_value=fake_after),
            mock.patch.object(self.br, "LiveDraftStreamer", return_value=mock.MagicMock()),
            mock.patch.object(
                self.br,
                "tg_send_in_route",
                side_effect=lambda *a, **kw: tg_messages.append((a, kw)),
            ),
        ):
            ok, _dur, err = self.br._execute_compact_on_session(
                S1, cid_a, "auto", "m", "low", "p", self.tmp_dir, my_turn_gen=slot_a.gen,
            )
            self.assertTrue(ok, f"expected compact success, got err={err!r}")
            self.assertEqual(invalidated, [])

            # Reset synthetic event stream and verify post-turn auto-compact also honors my_turn_gen.
            sess_a._events = [{"event": "result", "result": {"status": "SUCCESS", "conversation_id": cid_a}}]
            self.br._maybe_post_turn_auto_compact(
                G1, cid_a, "auto", "m", "low",
                project="p", workdir=self.tmp_dir, scope_key=S1, my_turn_gen=slot_a.gen,
            )
            self.assertEqual(invalidated, [])
            self.assertEqual(len(tg_messages), 1)

    def test_p1_worker_reload_preserves_draining_when_reload_already_in_progress(self):
        # Case A: Another thread already holds _reload_in_progress=True.
        # Second worker handles __RELOAD__ -> perform_hot_reload() returns False ->
        # _draining and job_q._draining MUST stay True.
        with self.br.session_lock:
            self.br._reload_in_progress = True
            self.br._draining = True
        self.br.job_q.set_draining(True)
        self.br.job_q.put((G1, None, S1, "__RELOAD__"))

        reloaded_seen = threading.Event()
        calls = [0]
        orig_perform = self.br.perform_hot_reload

        def spy_perform(**kw):
            calls[0] += 1
            if calls[0] == 1:
                res = orig_perform(**kw)
                reloaded_seen.set()
                return res
            return True

        with (
            mock.patch.object(self.br, "perform_hot_reload", side_effect=spy_perform),
            mock.patch.object(self.br, "run_agy") as mock_run,
        ):
            t = threading.Thread(target=self.br.worker, daemon=True)
            t.start()
            self.assertTrue(reloaded_seen.wait(timeout=2.0))
            time.sleep(0.1)
            self.assertTrue(self.br._draining)
            self.assertTrue(self.br.job_q.is_draining())
            self.assertFalse(mock_run.called)
            # Enqueue a second __RELOAD__ so the daemon worker exits cleanly before tearDown.
            self.br.job_q.put((G1, None, S1, "__RELOAD__"))
            t.join(timeout=2.0)
            self.assertFalse(t.is_alive())

        # Case B: _pre_reload_self_check() fails -> perform_hot_reload() itself clears draining flags.
        self._reset_bridge_state()
        with (
            mock.patch.object(self.br, "_pre_reload_self_check", return_value=(False, "synthetic syntax error")),
            mock.patch.object(self.br, "send"),
        ):
            res = self.br.perform_hot_reload(notify_chat_id=G1, wait_drain=False)
        self.assertFalse(res)
        self.assertFalse(self.br._reload_in_progress)
        self.assertFalse(self.br._draining)
        self.assertFalse(self.br.job_q.is_draining())

    def test_round2_cleanup_helpers_preempt_list_outbox_and_fast_busy_desc(self):
        # _preempt_active_turn_for_scope collects both parent and :ro:<uid> warm sessions.
        ro_sk = f"{S1}:ro:{RO_UID}"
        sess_parent = _FakeWarmSession("cid-p")
        sess_ro = _FakeWarmSession("cid-ro")
        with self.br.session_lock:
            slot_p = self.br._claim_turn_slot_locked(scope_key=S1, chat_id=G1)
            slot_r = self.br._claim_turn_slot_locked(scope_key=ro_sk, chat_id=G1)
            self.br._session_pool[S1] = sess_parent
            self.br._session_pool[ro_sk] = sess_ro
        pre_ok, other_busy, to_kill_list, _gen = self.br._preempt_active_turn_for_scope(S1)
        self.assertTrue(pre_ok)
        self.assertFalse(other_busy)
        self.assertTrue(slot_p.preempted)
        self.assertTrue(slot_r.preempted)
        self.assertCountEqual(to_kill_list, [sess_parent, sess_ro])

        # _run_fast_group_reply exception fallback sanitizes foreign group chat_id.
        sent_fb = []
        with (
            mock.patch.object(self.br, "_resolve_effective_model", side_effect=RuntimeError("boom")),
            mock.patch.object(self.br, "send", side_effect=lambda cid, txt, **kw: (sent_fb.append(txt) or 99)),
        ):
            self.br._fast_chat_sem.acquire()
            self.br._run_fast_group_reply(G1, "hi", busy_desc=f"会话 {S2}:77")
        self.assertEqual(len(sent_fb), 1)
        self.assertNotIn(S2, sent_fb[0])
        self.assertNotIn("77", sent_fb[0])


if __name__ == "__main__":
    unittest.main()

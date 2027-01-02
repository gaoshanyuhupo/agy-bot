#!/usr/bin/env python3
"""Contract tests for P1 modularization of `bridge/bridge.py` into 4 flat sibling modules (C1, C4-C7)."""

from __future__ import annotations

import ast
import importlib
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (BRIDGE_DIR, SCRIPTS_DIR):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

NEW_FLAT_MODULES = (
    "job_queue.py",
    "agent_driver.py",
    "live_streamer.py",
    "studio_ipc_handlers.py",
    "tg_transport.py",
    "browser_panel.py",
    "channel_adapter.py",
    "channel_gateway.py",
    "channel_runners.py",
    "channel_manager.py",
)

EXPECTED_23_IPC_HANDLERS = (
    "_studio_ipc_resolve_role",
    "_studio_ipc_get_meta",
    "_studio_ipc_enqueue_turn",
    "_studio_ipc_abort_turn",
    "_studio_ipc_cancel_job",
    "_studio_ipc_run_schedule",
    "_studio_ipc_list_undo",
    "_studio_ipc_get_undo_diff",
    "_studio_ipc_apply_undo",
    "_studio_ipc_apply_redo",
    "_studio_ipc_cleanup_worktree",
    "_studio_ipc_get_bot_config",
    "_studio_ipc_update_bot_config",
    "_studio_ipc_reload_bot",
    "_studio_ipc_get_bot_profile",
    "_studio_ipc_update_bot_profile",
    "_studio_ipc_get_bot_skill",
    "_studio_ipc_put_bot_skill",
    "_studio_ipc_delete_bot_skill",
    "_studio_ipc_room_turn",
    "_studio_ipc_attention_notify",
    "_studio_ipc_tg_group_send",
    "_studio_ipc_recycle_accounts",
)


def _load_isolated_bridge(tmp: str):
    env_patch = {
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_QUEUE_FILE": os.path.join(tmp, "state.json.queue.json"),
        "AGY_TG_RELOAD_FILE": os.path.join(tmp, "reload.trigger"),
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "111,-1001234567890",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_BOT_TOKEN": "123456789:EXAMPLE_MODULARIZATION_TEST_TOKEN_01",
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_STUDIO_IPC_DISABLE": "1",
    }
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(bot_bus)
        importlib.reload(bridge)
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        return bridge


class TestFlatLayoutAndCircularImportGuard(unittest.TestCase):
    """C1: Strictly flat `bridge/*.py`, zero `import bridge`, standalone importability & single source of truth."""

    def test_flat_layout_no_init_py_and_no_subpackages(self):
        self.assertFalse((BRIDGE_DIR / "__init__.py").exists(), "bridge/__init__.py MUST NOT exist")
        subdirs = [
            p.name for p in BRIDGE_DIR.iterdir() if p.is_dir() and p.name != "__pycache__"
        ]
        self.assertEqual(subdirs, [], f"Unexpected subdirectories under bridge/: {subdirs}")
        for fname in NEW_FLAT_MODULES:
            self.assertTrue((BRIDGE_DIR / fname).is_file(), f"Missing flat module bridge/{fname}")

    def test_zero_bridge_imports_in_new_modules_ast(self):
        for fname in NEW_FLAT_MODULES:
            src = (BRIDGE_DIR / fname).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=f"bridge/{fname}")
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(
                            alias.name,
                            "bridge",
                            f"{fname}:L{node.lineno} forbidden `import bridge`",
                        )
                        self.assertFalse(
                            alias.name.startswith("bridge.bridge"),
                            f"{fname}:L{node.lineno} forbidden `{alias.name}`",
                        )
                elif isinstance(node, ast.ImportFrom):
                    if node.module == "bridge":
                        imported = [a.name for a in node.names]
                        self.assertNotIn(
                            "bridge",
                            imported,
                            f"{fname}:L{node.lineno} forbidden `from bridge import bridge`",
                        )

    def test_standalone_import_and_instantiation_in_fresh_subprocess(self):
        code = (
            "import sys, tempfile, os; "
            f"sys.path.insert(0, {str(BRIDGE_DIR)!r}); "
            "import job_queue, agent_driver, live_streamer, studio_ipc_handlers, "
            "tg_transport, browser_panel, channel_adapter, channel_gateway, channel_runners, channel_manager; "
            "assert 'bridge' not in sys.modules; "
            "td = tempfile.mkdtemp(); "
            "q = job_queue._JobQueue(persist_path=os.path.join(td, 'q.json')); "
            "q.put((1, None, '1', 'hello')); "
            "assert q.qsize() == 1; "
            "reg = agent_driver.DriverRegistry(); "
            "assert 'agy' in reg.list_drivers(); "
            "s = live_streamer.LiveDraftStreamer(12345, 0.0, enabled=False); "
            "assert s.use_draft_api is True; "
            "noop = live_streamer._NoOpStreamer(cid='c1'); "
            "assert noop.finalize_step('x') == (None, None); "
            "assert tg_transport._is_tg_control_read_method('getUpdates') is True; "
            "assert browser_panel._LB_PROFILE_NAME_RE.fullmatch('work-1') is not None; "
            "creg = channel_adapter.ChannelRegistry(); "
            "creg.register('tg', channel_adapter.TelegramChannelAdapter()); "
            "assert creg.list_channels() == ['tg']; "
            "assert channel_gateway.DEFAULT_HOST == '127.0.0.1'; "
            "assert channel_gateway.DEFAULT_PORT == 18801; "
            "print('STANDALONE_OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("STANDALONE_OK", proc.stdout)

    def test_self_check_and_single_source_of_truth_exports(self):
        with tempfile.TemporaryDirectory() as self_chk_tmp:
            self_chk_env = {
                **os.environ,
                "AGY_TG_ENV_FILE": os.path.join(self_chk_tmp, "nonexistent.env"),
                "AGY_TG_RELOAD_FILE": os.path.join(self_chk_tmp, "reload.trigger"),
                "AGY_BOT_BUS_DIR": os.path.join(self_chk_tmp, "bus"),
            }
            proc = subprocess.run(
                [sys.executable, str(BRIDGE_DIR / "bridge.py"), "--self-check"],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
                env=self_chk_env,
            )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        report = json.loads(proc.stdout.strip())
        self.assertEqual(report.get("status"), "ok")

        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            import agent_driver  # noqa: E402
            import browser_panel  # noqa: E402
            import channel_adapter  # noqa: E402
            import channel_gateway  # noqa: E402
            import channel_manager  # noqa: E402
            import channel_runners  # noqa: E402
            import job_queue  # noqa: E402
            import live_streamer  # noqa: E402
            import studio_ipc_handlers  # noqa: E402
            import tg_transport  # noqa: E402

            # Identity re-exports
            self.assertIs(bridge._JobQueue, job_queue._JobQueue)
            self.assertIs(bridge.PersistentJobQueue, job_queue.PersistentJobQueue)
            self.assertIs(bridge.restore_persisted_queue, job_queue.restore_persisted_queue)
            self.assertIs(bridge.AgySession, agent_driver.AgySession)
            self.assertIs(bridge._kill_process_tree, agent_driver._kill_process_tree)
            self.assertIs(bridge._read_proc_starttime, agent_driver._read_proc_starttime)
            self.assertIs(bridge._read_proc_stat_info, agent_driver._read_proc_stat_info)
            self.assertIs(bridge._acquire_session, agent_driver._acquire_session)
            self.assertIs(bridge.LiveDraftStreamer, live_streamer.LiveDraftStreamer)
            self.assertIs(bridge._NoOpStreamer, live_streamer._NoOpStreamer)
            self.assertIs(bridge.alloc_draft_pair, live_streamer.alloc_draft_pair)
            self.assertIs(bridge._start_studio_ipc, studio_ipc_handlers._start_studio_ipc)
            self.assertIs(bridge._stop_studio_ipc, studio_ipc_handlers._stop_studio_ipc)
            self.assertIs(bridge._undo_apply_lock, studio_ipc_handlers._undo_apply_lock)
            self.assertIs(bridge._studio_attention_receipts, studio_ipc_handlers._studio_attention_receipts)

            # tg_transport & browser_panel identity re-exports
            for sym in (
                "_build_http_session",
                "_reset_http_session",
                "_tg_flood_remaining",
                "_tg_record_flood_wait",
                "_tg_clear_flood_wait",
                "tg",
                "tg_send_in_route",
                "send",
                "send_rich",
                "send_file",
                "send_media_group",
                "_is_unjoined_group_cleanup_error",
                "register_bot_commands",
                "register_bot_commands_async",
                "tg_download",
            ):
                self.assertIs(getattr(bridge, sym), getattr(tg_transport, sym), f"tg_transport mismatch: {sym}")

            for sym in (
                "_live_browser_endpoint",
                "_live_browser_request",
                "_live_browser_bot_hint",
                "build_browser_panel",
                "cmd_browser",
                "_handle_browser_callback",
                "_lb_launch_external_chromium",
                "_lb_stop_external_watch",
            ):
                self.assertIs(getattr(bridge, sym), getattr(browser_panel, sym), f"browser_panel mismatch: {sym}")

            self.assertIs(bridge.channel_adapter, channel_adapter)
            self.assertIs(bridge.channel_gateway, channel_gateway)
            self.assertIs(bridge.channel_runners, channel_runners)
            self.assertIs(bridge.channel_manager, channel_manager)

            # All 23 Studio IPC handlers re-exported identically
            for hname in EXPECTED_23_IPC_HANDLERS:
                self.assertTrue(hasattr(bridge, hname), f"bridge missing {hname}")
                self.assertIs(
                    getattr(bridge, hname),
                    getattr(studio_ipc_handlers, hname),
                    f"Re-export mismatch for {hname}",
                )

            # Single source of truth for global mutable state (no duplicate pool/lock/queue/flood/watch state)
            self.assertFalse(hasattr(agent_driver, "_session_pool"))
            self.assertFalse(hasattr(agent_driver, "session_lock"))
            self.assertFalse(hasattr(job_queue, "job_q"))
            self.assertFalse(hasattr(studio_ipc_handlers, "_studio_ipc_server"))
            self.assertFalse(hasattr(tg_transport, "_TG_FLOOD_UNTIL"))
            self.assertFalse(hasattr(tg_transport, "_TG_FLOOD_LOCK"))
            self.assertFalse(hasattr(tg_transport, "http_session"))
            self.assertFalse(hasattr(tg_transport, "_cmd_reg_lock"))
            self.assertFalse(hasattr(browser_panel, "_lb_default_owner_bot"))
            self.assertFalse(hasattr(browser_panel, "_lb_ext_watch_proc"))
            self.assertFalse(hasattr(browser_panel, "_lb_ext_lock"))


class TestStandaloneQueuePreemptAndCancelWindow(unittest.TestCase):
    """C4: Standalone `_JobQueue` atomic persistence, dequeue->run_agy preempt/cancel window, and restore."""

    def test_dispatched_preempt_and_cancel_flags_and_disk_restore(self):
        import job_queue  # noqa: E402

        with tempfile.TemporaryDirectory() as tmp:
            qfile = os.path.join(tmp, "queue.json")
            q = job_queue._JobQueue(persist_path=qfile)
            q1 = q.put((100, None, "100", "first"))
            q.put((100, None, "100", "second"))

            got_qid, got_item = q.get_entry()
            self.assertEqual(got_qid, q1)
            self.assertEqual(got_item[3], "first")

            # Urgent preempt marks currently dispatched same-scope item in dequeue->run_agy window
            urgent_qid, marked = q.put_front_and_mark_dispatched_preempt((100, None, "100", "urgent"), "100")
            self.assertEqual(marked, 1)
            self.assertEqual(q.consume_dispatched_cancel(q1), "preempt")
            self.assertIsNone(q.consume_dispatched_cancel(q1))

            # Cancel scope removes pending items and flags dispatched item as "cancel"
            removed, marked_cancel = q.cancel_scope_and_mark_dispatched("100")
            self.assertEqual(removed, 2)  # urgent + second
            self.assertEqual(marked_cancel, 1)
            self.assertEqual(q.consume_dispatched_cancel(q1), "cancel")
            self.assertNotEqual(urgent_qid, q1)

            # Fresh queue restores remaining dispatched item from disk
            q2 = job_queue._JobQueue(persist_path=qfile)
            summary = q2.restore_from_disk(ttl_sec=3600)
            self.assertEqual(summary["restored"], 1)
            self.assertEqual(q2.get()[3], "first")


class TestLiveStreamerResilienceAndConcurrency(unittest.TestCase):
    """C5: `LiveDraftStreamer` io_lock finalize guard, 429 backoff, and editMessageText fallback."""

    def test_io_lock_prevents_late_draft_racing_finalize_and_handles_429_and_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            streamer = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            self.assertTrue(streamer.use_draft_api)

            # 1. Concurrent _push_draft vs finalize_step strictly serialized by io_lock
            entered_http = threading.Event()
            release_http = threading.Event()
            timeline: list[str] = []

            class _FakeResp:
                def __init__(self, status_code, payload):
                    self.status_code = status_code
                    self._payload = payload
                    self.headers = {}

                def json(self):
                    return dict(self._payload)

            def _blocking_tg_route(method, chat_id, **kw):
                timeline.append(f"push_start:{method}")
                entered_http.set()
                release_http.wait(timeout=3.0)
                timeline.append(f"push_end:{method}")
                return _FakeResp(200, {"ok": True, "result": True})

            def _fake_send_rich(*a, **kw):
                timeline.append("finalize_send_rich")
                return 777, "<b>final</b>"

            with (
                mock.patch.object(bridge, "tg_send_in_route", side_effect=_blocking_tg_route),
                mock.patch.object(bridge, "send_rich", side_effect=_fake_send_rich),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                th = threading.Thread(target=streamer._push_draft, args=(streamer.status_draft_id, "<b>hi</b>"))
                th.start()
                self.assertTrue(entered_http.wait(timeout=2.0))

                fin_done = threading.Event()

                def _run_finalize():
                    streamer.finalize_step("final answer")
                    fin_done.set()

                th_fin = threading.Thread(target=_run_finalize)
                th_fin.start()
                time.sleep(0.05)
                self.assertFalse(fin_done.is_set(), "finalize_step must wait for in-flight io_lock")
                release_http.set()
                th.join(timeout=2.0)
                th_fin.join(timeout=2.0)
                self.assertTrue(fin_done.is_set())
                self.assertEqual(
                    timeline,
                    ["push_start:sendMessageDraft", "push_end:sendMessageDraft", "finalize_send_rich"],
                )

            # 2. 429 on sendMessageDraft sets flood_until without switching away from draft API
            streamer2 = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            resp_429 = _FakeResp(429, {"ok": False, "parameters": {"retry_after": 7}})
            with (
                mock.patch.object(bridge, "tg_send_in_route", return_value=resp_429),
                mock.patch.object(bridge, "_tg_record_flood_wait") as m_rec,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                before_t = time.time()
                streamer2._push_draft(streamer2.status_draft_id, "<b>test</b>")
                self.assertTrue(streamer2.use_draft_api)
                self.assertGreaterEqual(streamer2.flood_until, before_t + 7.0)
                m_rec.assert_called_once()

            # 3. Non-429 error on sendMessageDraft falls back cleanly to sendMessage / editMessageText via bridge.tg
            streamer3 = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            calls: list[str] = []

            def _route_fallback(method, chat_id, **kw):
                calls.append(method)
                if method == "sendMessageDraft":
                    return _FakeResp(400, {"ok": False, "description": "Bad Request: method not available"})
                return _FakeResp(200, {"ok": True, "result": {"message_id": 901}})

            with (
                mock.patch.object(bridge, "tg_send_in_route", side_effect=_route_fallback),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: calls.append(m) or _FakeResp(200, {"ok": True})),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                streamer3._push_draft(streamer3.status_draft_id, "<b>hello</b>")
                self.assertFalse(streamer3.use_draft_api)
                self.assertEqual(streamer3.fallback_msg_id, 901)
                # Subsequent push edits via bridge.tg("editMessageText", ...)
                streamer3._push_draft(streamer3.status_draft_id, "<b>hello 2</b>")
                self.assertEqual(calls, ["sendMessageDraft", "sendMessage", "editMessageText"])

    def test_pt3_pt4_thinking_accumulation_boundaries_phase_switch_silent_and_html_bounds(self):
        """PT3 & PT4: LiveDraftStreamer accumulation, boundary separation, text->status switch-back,
        show_thinking=False silence, formatting snippet/header limits, and safe non-slicing HTML truncation."""
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            fmt = bridge.formatting

            # --- PT4.1: extract_live_thought_snippet ---
            self.assertEqual(fmt.extract_live_thought_snippet(""), "")
            self.assertEqual(fmt.extract_live_thought_snippet("### > *   \n  > * "), "")
            lines_20 = "\n".join(f"line-{i}" for i in range(20))
            snip_default = fmt.extract_live_thought_snippet(lines_20)
            self.assertEqual(snip_default.splitlines(), [f"line-{i}" for i in range(6, 20)])
            long_thought = "A" * 1500
            self.assertLessEqual(len(fmt.extract_live_thought_snippet(long_thought)), 1100)
            self.assertLessEqual(len(fmt.extract_live_thought_snippet(long_thought, max_chars=50)), 50)

            # --- PT4.2: build_thinking_header escaping & 3800-char bound ---
            self.assertEqual(fmt.build_thinking_header([], []), "")
            self.assertEqual(fmt.build_thinking_header(["   ", ""], []), "")
            evil_thought = ("<script>alert(1)</script> & <tag> \"quote\" " * 140)
            many_tools = [
                {"name": f"tool_{i}<x>&", "args": {"CommandLine": f"echo <tag>&{i}"}}
                for i in range(30)
            ]
            hdr = fmt.build_thinking_header([evil_thought], many_tools)
            self.assertLessEqual(len(hdr), 3800)
            self.assertTrue(hdr.startswith("<blockquote expandable>"))
            self.assertTrue(hdr.endswith("</blockquote>\n\n"))
            self.assertNotIn("<script>", hdr)
            self.assertNotIn("<tag>", hdr)
            self.assertIn("&lt;script&gt;", hdr)

            # --- PT3.1 & PT3.2: accumulation, boundaries, phase="text" -> "status" switch-back ---
            s = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            for tok in ("先", "查", "看", "日志"):
                s.on_thinking(tok)
            self.assertIn("先查看日志", s.latest_thought)

            # Bounded _thought_accum
            s.on_thinking("Z" * 7000)
            self.assertLessEqual(len(s._thought_accum), 6000)
            s.reset_thinking()
            self.assertEqual(s._thought_accum, "")
            self.assertEqual(s.latest_thought, "")

            # Boundary after tool & text -> status switch-back
            s.on_thinking("第一段思考")
            s.on_text_delta("中间回复")
            self.assertEqual(s.phase, "text")
            s.paused = True
            s.waiting_bg = True
            s.delay_until = time.time() + 10.0
            s.urgent = False
            s.on_thinking("继续分析")
            self.assertEqual(s.phase, "status")
            self.assertFalse(s.paused)
            self.assertFalse(s.waiting_bg)
            self.assertEqual(s.delay_until, 0.0)
            self.assertTrue(s.urgent)
            self.assertIn("第一段思考\n继续分析", s.latest_thought)
            _did, payload_html = s._build_status_payload_locked()
            self.assertIn("<blockquote>💭", payload_html)
            self.assertIn("继续分析", payload_html)

            # start_next_segment clears both _thought_accum and latest_thought
            s.start_next_segment(10)
            self.assertEqual(s._thought_accum, "")
            self.assertEqual(s.latest_thought, "")

            # --- PT3.3: show_thinking=False strict silence ---
            tpath = Path(tmp) / "t.jsonl"
            tpath.write_text(json.dumps({"thinking": "transcript-secret"}) + "\n", encoding="utf-8")
            s_off = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False, show_thinking=False)
            s_off.tpath = str(tpath)
            s_off.enable_transcript_probe = True
            s_off.on_thinking("secret thought")
            s_off.on_tool_start("read_file", {"parameters": {"Path": "/tmp/a.py"}})
            self.assertEqual(s_off.latest_thought, "")
            self.assertEqual(s_off._thought_accum, "")
            _did_off, payload_off = s_off._build_status_payload_locked()
            self.assertNotIn("secret thought", payload_off)
            self.assertNotIn("transcript-secret", payload_off)
            self.assertNotIn("💭", payload_off)
            self.assertIn("read: a.py", payload_off)

            # --- PT4.3: _build_status_payload_locked safe HTML truncation <= 3950 ---
            s_big = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            s_big.latest_thought = ("<tag>&\"thinking\" " * 300)
            for i in range(6):
                s_big.tool_history.append((f"tool_{i}<x>&" + ("L" * 200), "1.2s", "<out>&" + ("O" * 200)))
            s_big.active_tool = "active_<y>&" + ("A" * 200)
            s_big.total_tools = 6
            _did_big, payload_big = s_big._build_status_payload_locked()
            self.assertLessEqual(len(payload_big), 3950)
            self.assertNotIn("<tag>", payload_big)
            self.assertEqual(payload_big.count("<blockquote>"), payload_big.count("</blockquote>"))
            self.assertEqual(payload_big.count("<i>"), payload_big.count("</i>"))
            self.assertEqual(payload_big.count("<code>"), payload_big.count("</code>"))
            self.assertIsNone(re.search(r"&(?:amp|lt|gt|quot|#x27)$", payload_big))

    def test_b1_b2_b3_redteam_redaction_status_override_cap_and_non_string_tool_args(self):
        """B1 (P0) + B2 (P1) + B3 (P1): Defense-in-depth cross-chunk thinking/tool redaction,
        overlong status_override HTML safety cap <= 3950, and non-string tool args safety."""
        from html.parser import HTMLParser

        class _TagBalanceChecker(HTMLParser):
            def __init__(self):
                super().__init__(convert_charrefs=False)
                self.stack = []
                self.errors = []

            def handle_starttag(self, tag, attrs):
                self.stack.append(tag)

            def handle_endtag(self, tag):
                if not self.stack or self.stack[-1] != tag:
                    self.errors.append(f"mismatched </{tag}> with stack={self.stack}")
                else:
                    self.stack.pop()

        def _assert_valid_tg_html(markup: str) -> None:
            chk = _TagBalanceChecker()
            chk.feed(markup)
            chk.close()
            self.assertEqual(chk.errors, [], f"HTML tag errors: {chk.errors} in {markup!r}")
            self.assertEqual(chk.stack, [], f"Unclosed HTML tags: {chk.stack} in {markup!r}")
            self.assertIsNone(
                re.search(r"&[A-Za-z0-9#]+$", markup),
                f"Truncated trailing HTML entity in {markup[-40:]!r}",
            )

        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            import formatting as fmt  # noqa: E402

            fake_ghp = "ghp_" + ("Ab12Cd34" * 3)
            fake_sk = "sk-" + ("Zy98Xw76" * 3)

            # --- B1: LiveDraftStreamer cross-chunk split secret redaction + tool summary redaction ---
            s_red = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            s_red.on_thinking("check " + fake_ghp[:8])
            s_red.on_thinking(fake_ghp[8:] + " and " + fake_sk[:7])
            s_red.on_thinking(fake_sk[7:] + " ok")
            self.assertNotIn(fake_ghp, s_red.latest_thought)
            self.assertNotIn(fake_sk, s_red.latest_thought)
            self.assertIn("[REDACTED]", s_red.latest_thought)
            s_red.on_tool_start(
                "run_command",
                {"parameters": {"CommandLine": f"curl -H 'Authorization: Bearer {fake_sk}' https://example.com"}},
            )
            s_red.on_tool_done(
                "run_command",
                {
                    "parameters": {"CommandLine": f"git push https://{fake_ghp}@github.com/org/repo"},
                    "output": f"Command output:\nleak={fake_ghp}",
                },
                duration_seconds=0.5,
            )
            _did_r, payload_r = s_red._build_status_payload_locked()
            self.assertNotIn(fake_ghp, payload_r)
            self.assertNotIn(fake_sk, payload_r)
            self.assertIn("[REDACTED]", payload_r)
            _assert_valid_tg_html(payload_r)

            # --- B1: formatting.format_tool_label & build_thinking_header tool_calls/thinking redaction ---
            lbl_bearer = fmt.format_tool_label(
                "run_command",
                {"parameters": {"CommandLine": f"curl -H 'Authorization: Bearer {fake_sk}' https://example.com"}},
            )
            lbl_ghp = fmt.format_tool_label(
                "run_command",
                {"parameters": {"CommandLine": f"echo {fake_ghp}"}},
            )
            self.assertNotIn(fake_sk, lbl_bearer)
            self.assertNotIn(fake_ghp, lbl_ghp)
            hdr_sec = fmt.build_thinking_header(
                [f"thinking with {fake_ghp} and {fake_sk}"],
                [
                    {"name": "run_command", "args": {"CommandLine": f"curl -H 'Authorization: Bearer {fake_sk}' https://example.com"}},
                    {"name": "run_command", "args": {"CommandLine": f"export GH_TOKEN={fake_ghp}"}},
                ],
            )
            self.assertNotIn(fake_ghp, hdr_sec)
            self.assertNotIn(fake_sk, hdr_sec)
            self.assertIn("[REDACTED]", hdr_sec)
            _assert_valid_tg_html(hdr_sec)

            # --- B2: Overlong status_override QA PoC strictly <= 3950 with valid HTML ---
            s_ov = bridge.LiveDraftStreamer(111, time.time() - 5.0, enabled=False)
            s_ov.status_override = "<b>" + ("&lt;x&gt;&amp; " * 300) + "</b>"
            _did_ov1, payload_ov1 = s_ov._build_status_payload_locked()
            self.assertLessEqual(len(payload_ov1), 3950)
            _assert_valid_tg_html(payload_ov1)

            # Also test overlong status_override combined with large thought + tool history + active tool
            s_ov.latest_thought = "<tag>&\"thought\" " * 300
            for i in range(6):
                s_ov.tool_history.append((f"tool_{i}<x>&" + ("L" * 200), "1.0s", "<out>&" + ("O" * 200)))
            s_ov.active_tool = "active_<y>&" + ("A" * 200)
            s_ov.total_tools = 6
            _did_ov2, payload_ov2 = s_ov._build_status_payload_locked()
            self.assertLessEqual(len(payload_ov2), 3950)
            _assert_valid_tg_html(payload_ov2)

            # --- B3: Non-string tool args QA PoC never raises AttributeError ---
            hdr_non_str = fmt.build_thinking_header(
                ["ok"],
                [
                    {"name": "run_command", "args": {"CommandLine": None}},
                    {"name": "read_file", "args": {"Path": 12345}},
                    {"name": "search_web", "args": {"query": ["a", "b"]}},
                    {"name": "edit_file", "args": {"TargetFile": None}},
                    {"name": "write_file", "args": {"Path": {"a": 1}}},
                    {"name": "invoke_subagent", "args": {"Role": None, "TypeName": 99}},
                    {"name": "call_mcp_tool", "args": {"ServerName": None, "ToolName": ["t"]}},
                ],
            )
            self.assertIn("<blockquote expandable>", hdr_non_str)
            self.assertIn("run_command", hdr_non_str)
            self.assertIn("12345", hdr_non_str)
            _assert_valid_tg_html(hdr_non_str)
            self.assertEqual(fmt.format_tool_label(None, None), "")
            self.assertEqual(fmt.format_tool_label("run_command", "not-a-dict"), "sh")
            self.assertEqual(fmt.format_tool_label("run_command", {"parameters": [1, 2]}), "sh")


class TestLockHierarchyAndRegistrationCompleteness(unittest.TestCase):
    """C6 & C7: AST lock-ordering across all split modules + deployment/CI/public-export registration."""

    def test_ast_lock_hierarchy_across_bridge_and_all_four_modules(self):
        git_call_names = {
            "_run_git",
            "prepare_job_worktree",
            "finalize_job_worktree",
            "cleanup_job_worktree",
            "prepare_studio_worktree",
            "inspect_studio_worktree",
            "cleanup_studio_worktree",
        }

        def _lock_name(ctx_expr: ast.AST) -> str | None:
            if isinstance(ctx_expr, ast.Name) and ctx_expr.id in ("state_lock", "session_lock"):
                return ctx_expr.id
            if isinstance(ctx_expr, ast.Attribute):
                if ctx_expr.attr in ("state_lock", "session_lock"):
                    return ctx_expr.attr
                if ctx_expr.attr == "_cond":
                    return "job_q._cond"
            return None

        violations: list[str] = []
        for fname in ("bridge.py",) + NEW_FLAT_MODULES:
            src = (BRIDGE_DIR / fname).read_text(encoding="utf-8")
            tree = ast.parse(src, filename=f"bridge/{fname}")

            def _walk(node: ast.AST, active_locks: list[str], func_name: str, _fn: str = fname) -> None:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for stmt in node.body:
                        _walk(stmt, [], node.name, _fn)
                    return
                if isinstance(node, ast.With):
                    added: list[str] = []
                    for item in node.items:
                        lname = _lock_name(item.context_expr)
                        if lname:
                            if lname == "session_lock" and "state_lock" in active_locks:
                                violations.append(f"{_fn}:{func_name}:L{node.lineno} state_lock->session_lock")
                            if (lname == "session_lock" and "job_q._cond" in active_locks) or (
                                lname == "job_q._cond" and "session_lock" in active_locks
                            ):
                                violations.append(f"{_fn}:{func_name}:L{node.lineno} job_q._cond<->session_lock")
                            added.append(lname)
                    next_locks = active_locks + added
                    for stmt in node.body:
                        _walk(stmt, next_locks, func_name, _fn)
                    return
                if isinstance(node, ast.Call) and ("state_lock" in active_locks or "session_lock" in active_locks):
                    callee = ""
                    if isinstance(node.func, ast.Name):
                        callee = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        callee = node.func.attr
                    if callee in git_call_names:
                        violations.append(f"{_fn}:{func_name}:L{node.lineno} {callee} under {active_locks}")
                for child in ast.iter_child_nodes(node):
                    _walk(child, active_locks, func_name, _fn)

            _walk(tree, [], "<module>")

        self.assertEqual(violations, [], f"Lock ordering / git-under-lock violations: {violations}")

    def test_start_studio_ipc_wires_all_23_callbacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            captured_kwargs = {}

            class _FakeServer:
                sock_path = "/tmp/fake.sock"

                def __init__(self, **kw):
                    captured_kwargs.update(kw)

                def start(self):
                    pass

                def stop(self):
                    pass

            with (
                mock.patch.dict(os.environ, {"AGY_STUDIO_IPC_DISABLE": "0"}),
                mock.patch.object(bridge.studio_ipc, "StudioIPCServer", _FakeServer),
            ):
                bridge._studio_ipc_server = None
                srv = bridge._start_studio_ipc()
                self.assertIsNotNone(srv)
                self.assertIs(bridge._studio_ipc_server, srv)
                expected_kw_keys = {
                    "resolve_role_fn",
                    "get_meta_fn",
                    "enqueue_turn_fn",
                    "abort_turn_fn",
                    "cancel_job_fn",
                    "run_schedule_fn",
                    "list_undo_fn",
                    "diff_undo_fn",
                    "apply_undo_fn",
                    "apply_redo_fn",
                    "cleanup_worktree_fn",
                    "get_bot_config_fn",
                    "update_bot_config_fn",
                    "reload_bot_fn",
                    "get_bot_profile_fn",
                    "update_bot_profile_fn",
                    "get_bot_skill_fn",
                    "put_bot_skill_fn",
                    "delete_bot_skill_fn",
                    "room_turn_fn",
                    "attention_notify_fn",
                    "tg_group_send_fn",
                    "recycle_accounts_fn",
                }
                self.assertEqual(len(expected_kw_keys), 23)
                for k in expected_kw_keys:
                    self.assertIn(k, captured_kwargs, f"Missing StudioIPCServer callback {k}")
                    self.assertTrue(callable(captured_kwargs[k]), f"Callback {k} not callable")
                bridge._stop_studio_ipc()
                self.assertIsNone(bridge._studio_ipc_server)

    def test_registration_in_cli_verify_gate_and_private_sync_scripts(self):
        import cli as bridge_cli  # noqa: E402
        import verify_gate  # noqa: E402

        for fname in NEW_FLAT_MODULES:
            self.assertIn(fname, bridge_cli.RUNTIME_BRIDGE_FILES)

        self.assertIn("tests/test_agent_driver.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_bridge_modularization.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_channel_adapter_and_gateway.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_channel_adapter_and_gateway.py", verify_gate.SECURITY_TEST_FILES)
        self.assertIn("tests/test_channel_runners.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_channel_runners.py", verify_gate.SECURITY_TEST_FILES)

        if (SCRIPTS_DIR / "sync_live.py").is_file():
            import sync_live  # noqa: E402

            mapped_rels = {rel for rel, *_rest in sync_live.MAPPINGS}
            for fname in NEW_FLAT_MODULES:
                self.assertIn(f"bridge/{fname}", mapped_rels)

        if (SCRIPTS_DIR / "export_public.py").is_file():
            import export_public  # noqa: E402

            for fname in NEW_FLAT_MODULES:
                self.assertTrue(export_public.is_public_core(f"bridge/{fname}"))
            self.assertIn("tests/test_agent_driver.py", export_public.CORE_SYNC_EXACT)
            self.assertIn("tests/test_bridge_modularization.py", export_public.CORE_SYNC_EXACT)
            self.assertIn("tests/test_channel_adapter_and_gateway.py", export_public.CORE_SYNC_EXACT)
            self.assertIn("tests/test_channel_runners.py", export_public.CORE_SYNC_EXACT)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Prod-Release regression & adversarial tests for Telegram `/sessions` group command,
session noise filtering, 3-tier async Chinese summaries, RBAC callback hardening,
and cross-process cache merge safety (ST1-ST8).
"""

from __future__ import annotations

import contextlib
import importlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

GROUP_DEV = -(100 * 10**8 + 1111 * 10**4 + 2222)
GROUP_BBW = -(100 * 10**8 + 3333 * 10**4 + 4444)
GROUP_OTHER = -(100 * 10**8 + 5555 * 10**4 + 6666)
ADMIN_UID = 111
READONLY_UID = 222
DENIED_UID = 333
DUMMY_TOKEN = "123456789:EXAMPLE_SESSIONS_TEST_TOKEN_ONLY"


def _load_isolated_bridge(tmp: str, extra_env: dict[str, str] | None = None):
    env_patch = {
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_RELOAD_FILE": os.path.join(tmp, "reload.trigger"),
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": f"{GROUP_DEV},{GROUP_BBW},{ADMIN_UID}",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_ADMIN_USERS": str(ADMIN_UID),
        "AGY_TG_READONLY_USERS": str(READONLY_UID),
        "AGY_TG_ALLOW_GROUP_READONLY": "0",
        "AGY_TG_BOT_TOKEN": DUMMY_TOKEN,
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_STUDIO_WORKBENCH_STATE_FILE": os.path.join(tmp, "studio_workbench_state.json"),
        "AGY_STUDIO_TITLE_CACHE_FILE": os.path.join(tmp, "studio_session_titles.json"),
        "AGY_STUDIO_DEV_GROUP_CHAT_IDS": str(GROUP_DEV),
        "AGY_STUDIO_BBW_GROUP_CHAT_IDS": str(GROUP_BBW),
        "AGY_STUDIO_AUTO_TITLE_ALLOW_PRIVATE": "0",
        "AGY_STUDIO_AUTO_TITLE_ENDPOINT": "",
        "AGY_STUDIO_AUTO_TITLE_MODEL": "",
        "AGY_BOT_CHAIN": "",
        "AGY_BOT_ORIGIN_MSG_ID": "0",
        "AGY_BOT_MENTION_HOP": "0",
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import access_control  # noqa: E402
        import bot_bus  # noqa: E402
        import bot_profiles  # noqa: E402
        import bridge  # noqa: E402
        import session_titles_core  # noqa: E402
        import tg_transport  # noqa: E402

        importlib.reload(access_control)
        importlib.reload(bot_bus)
        importlib.reload(bot_profiles)
        importlib.reload(session_titles_core)
        importlib.reload(tg_transport)
        importlib.reload(bridge)

        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        os.makedirs(os.path.join(tmp, "bus", "jobs"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "projects"), exist_ok=True)
        os.makedirs(os.path.join(tmp, "brain"), exist_ok=True)
        bridge.PROJECTS_DIR = os.path.join(tmp, "projects")
        bridge.BRAIN_ROOT = os.path.join(tmp, "brain")
        bridge.SUMMARIES_DB = os.path.join(tmp, "conversation_summaries.db")
        bridge.META_FILE = os.path.join(tmp, "conversation_metadata.json")
        bridge.MEMORY_TAINT_FILE = os.path.join(tmp, "memory_taint.json")
        bridge._session_title_manager = None
        return bridge, access_control, session_titles_core, bot_profiles, tg_transport


def _write_project(projects_dir: str, pid: str, name: str, workdir: str) -> None:
    os.makedirs(workdir, exist_ok=True)
    doc = {
        "id": pid,
        "name": name,
        "projectResources": {"resources": [{"folderUri": f"file://{workdir}"}]},
    }
    Path(projects_dir, f"{pid}.json").write_text(json.dumps(doc), encoding="utf-8")


def _create_summaries_db(db_path: str, rows: list[tuple[str, str, str, str, str, str]]) -> None:
    conn = sqlite3.connect(db_path)
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS conversation_summaries ("
            "last_modified_time TEXT, "
            "conversation_id TEXT PRIMARY KEY, "
            "preview TEXT, "
            "workspace_uris TEXT, "
            "project_id TEXT, "
            "agent_name TEXT)"
        )
        conn.executemany(
            "INSERT INTO conversation_summaries "
            "(last_modified_time, conversation_id, preview, workspace_uris, project_id, agent_name) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def _write_transcript(brain_root: str, cid: str, turns: list[dict], filename: str = "transcript_full.jsonl") -> None:
    logs_dir = Path(brain_root, cid, ".system_generated", "logs")
    logs_dir.mkdir(parents=True, exist_ok=True)
    with open(logs_dir / filename, "w", encoding="utf-8") as fh:
        for t in turns:
            fh.write(json.dumps(t, ensure_ascii=False) + "\n")


def _assert_all_cb_data_bounded(kb: dict) -> None:
    for row in kb.get("inline_keyboard", []):
        for btn in row:
            cb = str(btn.get("callback_data") or "")
            assert len(cb.encode("utf-8")) <= 64, f"callback_data exceeds 64 UTF-8 bytes: {cb!r}"


class TestSessionsSummaryAndCommands(unittest.TestCase):
    # ------------------------------------------------------------------ ST1
    def test_st1_group_command_registration_worker_hidden_and_sig_invalidation(self):
        with tempfile.TemporaryDirectory(prefix="st1_") as tmp:
            bridge, _ac, _st, _bp, _tt = _load_isolated_bridge(
                tmp,
                extra_env={"AGY_TG_ALLOW_GROUPS": "1", "AGY_TG_BOT_ROLE": "coordinator"},
            )
            group_cmds = [c["command"] for c in bridge._GROUP_TEAM_COMMANDS]
            self.assertIn("sessions", group_cmds)
            self.assertLessEqual(len(group_cmds), 100)
            # Placed near /project and /new
            proj_idx = group_cmds.index("project")
            sess_idx = group_cmds.index("sessions")
            new_idx = group_cmds.index("new")
            self.assertLess(abs(sess_idx - proj_idx), 3)
            self.assertLess(abs(sess_idx - new_idx), 3)

            resp_ok = mock.MagicMock(status_code=200, json=lambda: {"ok": True})
            calls = []

            def _tg_rec(method, **kw):
                calls.append((method, kw.get("scope"), kw.get("commands")))
                return resp_ok

            # 1. Coordinator registers group menu with /sessions
            with mock.patch.object(bridge, "tg", side_effect=_tg_rec):
                self.assertTrue(bridge.register_bot_commands(force=True))
            self.assertTrue(
                any(
                    m == "setMyCommands"
                    and (sc or {}).get("type") == "all_group_chats"
                    and any(c["command"] == "sessions" for c in (cmds or []))
                    for m, sc, cmds in calls
                )
            )
            first_sig = bridge._LAST_REGISTERED_CMD_SIG
            self.assertTrue(first_sig)

            # 2. Unchanged command list hits cache with force=False
            calls.clear()
            with mock.patch.object(bridge, "tg", side_effect=_tg_rec):
                self.assertTrue(bridge.register_bot_commands(force=False))
            self.assertEqual([], calls)

            # 3. Changing command description without changing role/groups MUST invalidate cache even when force=False
            orig_group = list(bridge._GROUP_TEAM_COMMANDS)
            try:
                bridge._GROUP_TEAM_COMMANDS = [
                    dict(c, description=(c["description"] + "!" if c["command"] == "sessions" else c["description"]))
                    for c in orig_group
                ]
                with mock.patch.object(bridge, "tg", side_effect=_tg_rec):
                    self.assertTrue(bridge.register_bot_commands(force=False))
                self.assertTrue(
                    any(m == "setMyCommands" and (sc or {}).get("type") == "all_group_chats" for m, sc, _ in calls)
                )
                self.assertNotEqual(first_sig, bridge._LAST_REGISTERED_CMD_SIG)
            finally:
                bridge._GROUP_TEAM_COMMANDS = orig_group

            # 4. Worker bot keeps deleteMyCommands(all_group_chats) and NEVER registers group menu
            calls.clear()
            with (
                mock.patch.object(bridge, "_current_bot_role", return_value="worker"),
                mock.patch.object(bridge, "tg", side_effect=_tg_rec),
            ):
                self.assertTrue(bridge.register_bot_commands(force=True))
            self.assertIn(("deleteMyCommands", {"type": "all_group_chats"}, None), calls)
            self.assertFalse(
                any(m == "setMyCommands" and (sc or {}).get("type") == "all_group_chats" for m, sc, _ in calls)
            )

    # ------------------------------------------------------------------ ST2
    def test_st2_noise_child_cross_project_filtering_and_fail_closed_resume(self):
        with tempfile.TemporaryDirectory(prefix="st2_") as tmp:
            bridge, _ac, _st, bp, _tt = _load_isolated_bridge(tmp)
            ws_a = os.path.join(tmp, "ws-proj-a")
            ws_b = os.path.join(tmp, "ws-proj-b")
            _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)
            _write_project(bridge.PROJECTS_DIR, "proj-b", "Project B", ws_b)
            skey = str(GROUP_DEV)
            bridge.update_scope_state(skey, project="proj-a", workdir=ws_a, conversation_id="cid-good-a-0001")

            # Seed worker_cid in bus/jobs/*.json
            Path(tmp, "bus", "jobs", "job-101.json").write_text(
                json.dumps({"job_id": "job-101", "worker_cid": "cid-worker-job-1", "parent_cid": "cid-good-a-0001"}),
                encoding="utf-8",
            )
            # Seed session_origins child entries
            bp.register_session_origin(
                "cid-child-parent-1",
                bot_handle="worker_bot",
                parent_cid="cid-good-a-0001",
                source="tg",
                session_kind="interactive",
                explicit_project_id="proj-a",
                bus_dir=os.path.join(tmp, "bus"),
            )
            bp.register_session_origin(
                "cid-bus-kind-0001",
                bot_handle="worker_bot",
                source="tg",
                session_kind="bus_job",
                explicit_project_id="proj-a",
                bus_dir=os.path.join(tmp, "bus"),
            )
            bp.register_session_origin(
                "cid-proj-from-orig",
                bot_handle="coord_bot",
                scope_key=skey,
                chat_id=GROUP_DEV,
                source="tg",
                session_kind="interactive",
                explicit_project_id="proj-a",
                bus_dir=os.path.join(tmp, "bus"),
            )

            rows = [
                ("2026-12-21T06:10:00Z", "cid-good-a-0001", "修复登录超时问题", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:09:00Z", "cid-proj-from-orig", "优化缓存命中率", f'["file://{ws_a}"]', "", ""),
                ("2026-12-21T06:08:00Z", "cid-prof-only-001", "[ACB_BOT_PROFILE rev=3 handle=bot role=worker]\n[/ACB_BOT_PROFILE]", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:07:00Z", "cid-coord-only-01", "[ACB_COORDINATOR_ROLE]\n你是主控协调者", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:06:00Z", "cid-grp-hist-0001", "[群聊近期上下文]\n[06:01] user: hi", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:05:00Z", "cid-deleg-0000001", "[ACB_TEAM_DELEGATION job=j1] 执行子任务", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:04:00Z", "cid-sched-0000001", "[ACB_SCHEDULED_TASK id=t1] 定时巡检", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:03:00Z", "cid-remote-000001", "[REMOTE_AGENT_UNTRUSTED source=peer] 外部消息", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T06:02:00Z", "cid-pure-llm-0001", "observer summary", f'["file://{ws_a}"]', "proj-a", "pure-llm"),
                ("2026-12-21T06:01:00Z", "cid-obs-sbx-00001", "sandbox run", '["file:///tmp/observer-sandbox"]', "proj-a", ""),
                ("2026-12-21T06:00:00Z", "cid-canary-000001", "hooks_agy_canary probe", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T05:59:00Z", "cid-worker-job-1", "普通预览但属于子运行", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T05:58:00Z", "cid-child-parent-1", "普通预览但带parent_cid", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T05:57:00Z", "cid-bus-kind-0001", "普通预览但bus_job", f'["file://{ws_a}"]', "proj-a", ""),
                ("2026-12-21T05:56:00Z", "cid-other-proj-b1", "其他项目会话", f'["file://{ws_b}"]', "proj-b", ""),
            ]
            _create_summaries_db(bridge.SUMMARIES_DB, rows)

            # META_FILE contains a decoy session to verify SQLite 0-match never leaks META_FILE
            Path(bridge.META_FILE).write_text(
                json.dumps({
                    "conversations": {
                        "cid-meta-leak-001": {
                            "summary": {
                                "UpdatedAt": "2026-12-21T06:59:00Z",
                                "Preview": "不应泄露的META会话",
                                "WorkspaceURIs": [f"file://{ws_b}"],
                            }
                        }
                    }
                }),
                encoding="utf-8",
            )

            listed = bridge.list_sessions(20, scope_key=skey, allow_enqueue=False)
            cids = [c for _, c, _, _ in listed]
            self.assertEqual(cids, ["cid-good-a-0001", "cid-proj-from-orig"])

            # Empty project MUST return [] and NOT fall back to unfiltered META_FILE
            _write_project(bridge.PROJECTS_DIR, "proj-empty", "Empty", os.path.join(tmp, "ws-empty"))
            bridge.update_scope_state("999001", project="proj-empty", workdir=os.path.join(tmp, "ws-empty"))
            self.assertEqual([], bridge.list_sessions(20, scope_key="999001", allow_enqueue=False))

            # /resume & resume: fail closed on cross-project, child, and internal sessions
            sent = []
            cb_answers = []
            with (
                mock.patch.object(bridge, "send", side_effect=lambda c, t, **kw: sent.append(t) or 1),
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: cb_answers.append((m, kw)) or None),
            ):
                for bad_cid in ("cid-other-proj-b1", "cid-worker-job-1", "cid-child-parent-1", "cid-deleg-0000001", "cid-canary-000001"):
                    sent.clear()
                    bridge.cmd_resume(GROUP_DEV, bad_cid[:8], scope_key=skey)
                    self.assertTrue(any("No matching session found" in t for t in sent))
                    self.assertEqual("cid-good-a-0001", bridge.get_scope_value(skey, "conversation_id"))

                    cb_answers.clear()
                    bridge._handle_callback_resolved({
                        "id": "cb-bad-resume",
                        "from": {"id": ADMIN_UID},
                        "message": {"chat": {"id": GROUP_DEV}, "message_id": 1},
                        "data": f"resume:{bad_cid[:8]}",
                    })
                    self.assertTrue(any("Session not found" in kw.get("text", "") for _, kw in cb_answers))
                    self.assertEqual("cid-good-a-0001", bridge.get_scope_value(skey, "conversation_id"))

                # Allowed session in same project succeeds
                bridge.cmd_resume(GROUP_DEV, "cid-proj", scope_key=skey)
                self.assertEqual("cid-proj-from-orig", bridge.get_scope_value(skey, "conversation_id"))

    # ------------------------------------------------------------------ ST3
    def test_st3_three_tier_titles_and_strictly_non_blocking_render(self):
        with tempfile.TemporaryDirectory(prefix="st3_") as tmp:
            env_ctx = {
                "AGY_STUDIO_WORKBENCH_STATE_FILE": os.path.join(tmp, "studio_workbench_state.json"),
                "AGY_STUDIO_TITLE_CACHE_FILE": os.path.join(tmp, "studio_session_titles.json"),
                "AGY_STUDIO_DEV_GROUP_CHAT_IDS": str(GROUP_DEV),
                "AGY_STUDIO_BBW_GROUP_CHAT_IDS": str(GROUP_BBW),
                "AGY_STUDIO_AUTO_TITLE_ALLOW_PRIVATE": "0",
            }
            with mock.patch.dict(os.environ, env_ctx, clear=False):
                bridge, _ac, st, bp, _tt = _load_isolated_bridge(tmp, extra_env=env_ctx)
                ws_a = os.path.join(tmp, "ws-a")
                _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)
                skey = str(GROUP_DEV)
                Path(tmp, "bus", "team_config.json").write_text(
                    json.dumps({"group_projects": {skey: "proj-a"}}),
                    encoding="utf-8",
                )
                bridge.update_scope_state(skey, project="proj-a", workdir=ws_a, conversation_id="cid-manual-00001")

                # Manual rename cache
                wb_file = Path(tmp, "studio_workbench_state.json")
                wb_file.write_text(
                    json.dumps({"state": {"sessionRenames": {"cid-manual-00001": "手动置顶重命名会话"}}}),
                    encoding="utf-8",
                )

                # Register trusted dev-group origin for all three sessions
                for cid in ("cid-manual-00001", "cid-auto-0000001", "cid-intent-00001", "cid-fallback-0001"):
                    bp.register_session_origin(
                        cid,
                        bot_handle="coord_bot",
                        scope_key=skey,
                        chat_id=GROUP_DEV,
                        source="tg",
                        session_kind="interactive",
                        explicit_project_id="proj-a",
                        bus_dir=os.path.join(tmp, "bus"),
                    )

                _write_transcript(
                    bridge.BRAIN_ROOT,
                    "cid-auto-0000001",
                    [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3 handle=coord role=coordinator]\nmeta\n[/ACB_BOT_PROFILE]\n\n[群聊近期上下文]\n[06:00] u: hi\n\n请帮我梳理会话自动摘要缓存架构"}],
                )
                _write_transcript(
                    bridge.BRAIN_ROOT,
                    "cid-intent-00001",
                    [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3 handle=coord role=coordinator]\nmeta\n[/ACB_BOT_PROFILE]\n\n@my_bot 修复群菜单显示\n```python\nprint('noise code block')\n```"}],
                )
                _create_summaries_db(
                    bridge.SUMMARIES_DB,
                    [
                        ("2026-12-21T06:10:00Z", "cid-manual-00001", "原始文本不应出现", f'["file://{ws_a}"]', "proj-a", ""),
                        # Truncated DB preview lacking closing [/ACB_BOT_PROFILE] MUST still be rescued via transcript!
                        ("2026-12-21T06:09:00Z", "cid-auto-0000001", "[ACB_BOT_PROFILE rev=3", f'["file://{ws_a}"]', "proj-a", ""),
                        ("2026-12-21T06:08:00Z", "cid-intent-00001", "[ACB_BOT_PROFILE rev=3", f'["file://{ws_a}"]', "proj-a", ""),
                    ],
                )

                # Slow summarizer (5s) for non-blocking render check
                release = threading.Event()
                called_prompts = []

                def _slow_summarizer(prompt_text: str, *, timeout_sec: float = 10.0):
                    called_prompts.append(prompt_text)
                    release.wait(timeout=5.0)
                    return "梳理自动摘要缓存架构", 24

                mgr = st.SessionTitleManager(
                    cache_file=Path(tmp, "studio_session_titles.json"),
                    summarizer=_slow_summarizer,
                    debounce_sec=0.0,
                    timeout_sec=6.0,
                )
                bridge._session_title_manager = mgr
                try:
                    sent_cards = []
                    with mock.patch.object(
                        bridge,
                        "send",
                        side_effect=lambda cid, txt, **kw: sent_cards.append((txt, kw.get("reply_markup"))) or 1,
                    ):
                        t0 = time.monotonic()
                        bridge.cmd_sessions(GROUP_DEV, scope_key=skey)
                        elapsed_ms = (time.monotonic() - t0) * 1000.0
                        self.assertLess(elapsed_ms, 200.0, f"cmd_sessions blocked for {elapsed_ms:.1f}ms")

                        # Direct make_sessions_keyboard must also be non-blocking
                        t1 = time.monotonic()
                        kb_fast = bridge.make_sessions_keyboard(scope_key=skey)
                        self.assertLess((time.monotonic() - t1) * 1000.0, 200.0)
                        _assert_all_cb_data_bounded(kb_fast)

                        card_text, _kb = sent_cards[0]
                        self.assertIn("手动置顶重命名会话", card_text)
                        self.assertIn("修复群菜单显示", card_text)
                        self.assertNotIn("ACB_BOT_PROFILE", card_text)
                        self.assertNotIn("noise code block", card_text)

                        # Release slow summarizer and wait for cache persist
                        release.set()
                        self.assertTrue(mgr.flush(timeout=4.0))

                        # Manual rename MUST never have been sent to summarizer
                        self.assertFalse(any("原始文本不应出现" in p for p in called_prompts))
                        self.assertTrue(any("自动摘要缓存架构" in p for p in called_prompts))

                        # Second render displays the persisted auto Chinese title immediately
                        sent_cards.clear()
                        bridge.cmd_sessions(GROUP_DEV, scope_key=skey)
                        card_text2, kb2 = sent_cards[0]
                        self.assertIn("梳理自动摘要缓存架构", card_text2)
                        self.assertIn("手动置顶重命名会话", card_text2)
                        self.assertTrue(
                            any("梳理自动摘要缓存架构" in btn["text"] for row in kb2["inline_keyboard"] for btn in row)
                        )
                finally:
                    release.set()
                    mgr.shutdown()

    # ------------------------------------------------------------------ ST4
    def test_st4_endpoint_validation_and_loopback_summarizer(self):
        import session_titles_core as st

        # Unconfigured -> degrades silently
        with mock.patch.dict(os.environ, {"AGY_STUDIO_AUTO_TITLE_ENDPOINT": "", "AGY_STUDIO_AUTO_TITLE_MODEL": ""}):
            self.assertEqual(st._default_http_summarizer("hello"), ("", 0))

        # Non-loopback HTTP & malformed URLs rejected fail-closed
        for bad_ep in (
            "http://example.com/v1/chat/completions",
            "http://127.0.0.1.example.com/v1/chat/completions",
            "ftp://127.0.0.1:18791/v1/chat/completions",
            "not-a-url",
        ):
            with (
                mock.patch.dict(
                    os.environ,
                    {"AGY_STUDIO_AUTO_TITLE_ENDPOINT": bad_ep, "AGY_STUDIO_AUTO_TITLE_MODEL": "demo-model"},
                ),
                mock.patch("urllib.request.urlopen") as m_open,
            ):
                self.assertEqual(st._default_http_summarizer("测试会话内容"), ("", 0))
                m_open.assert_not_called()

        class _FakeResp:
            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self, _n: int = -1) -> bytes:
                return json.dumps({
                    "choices": [{"message": {"content": "修复会话摘要显示"}}],
                    "usage": {"total_tokens": 22},
                }).encode("utf-8")

        with (
            mock.patch.dict(
                os.environ,
                {
                    "AGY_STUDIO_AUTO_TITLE_ENDPOINT": "http://127.0.0.1:18791/v1/chat/completions",
                    "AGY_STUDIO_AUTO_TITLE_MODEL": "gemini-4-hydrogen-low",
                },
            ),
            mock.patch("urllib.request.urlopen", return_value=_FakeResp()) as m_open,
        ):
            title, toks = st._default_http_summarizer("测试本地摘要调用")
        self.assertEqual(title, "修复会话摘要显示")
        self.assertEqual(toks, 22)
        m_open.assert_called_once()

    # ------------------------------------------------------------------ ST5
    def test_st5_privacy_gate_secret_redaction_and_html_escape(self):
        with tempfile.TemporaryDirectory(prefix="st5_") as tmp:
            bridge, _ac, st, _bp, _tt = _load_isolated_bridge(tmp)
            sent_prompts = []
            mgr = st.SessionTitleManager(
                cache_file=Path(tmp, "studio_session_titles.json"),
                summarizer=lambda p, timeout_sec=5.0: (sent_prompts.append(p) or ("生成安全中文标题", 10)),
                debounce_sec=0.0,
            )
            try:
                cv = st.compute_content_version(["这是一段正常技术讨论消息"])
                # Private DM & unknown blocked by default
                self.assertFalse(mgr.enqueue_if_needed(cid="cid-dm-1", human_turns=["私聊测试内容足够长"], content_version=cv, source_kind="tg_dm"))
                self.assertFalse(mgr.enqueue_if_needed(cid="cid-uk-1", human_turns=["未知来源内容足够长"], content_version=cv, source_kind="unknown"))
                # Tainted & secret-bearing blocked even on trusted group
                self.assertFalse(mgr.enqueue_if_needed(cid="cid-tnt-1", human_turns=["可信群但已被污染内容"], content_version=cv, source_kind="tg_dev_group", is_tainted=True))
                fake_gh = "ghp_" + ("A" * 36)
                self.assertFalse(mgr.enqueue_if_needed(cid="cid-sec-1", human_turns=[f"我的密钥是 {fake_gh} 请帮忙查看"], content_version=cv, source_kind="tg_dev_group"))
                # Trusted groups allowed
                self.assertTrue(mgr.enqueue_if_needed(cid="cid-grp-ok", human_turns=["梳理群聊菜单与摘要机制"], content_version=cv, source_kind="tg_dev_group"))
                self.assertTrue(mgr.enqueue_if_needed(cid="cid-bbw-ok", human_turns=["核查内容流水线渲染逻辑"], content_version=cv, source_kind="tg_bbw_group"))
                self.assertTrue(mgr.flush(timeout=3.0))
                self.assertEqual(len(sent_prompts), 2)
            finally:
                mgr.shutdown()

            # HTML injection + secret + TG supergroup ID + host path escaping on rendered card
            ws_a = os.path.join(tmp, "ws-a")
            _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)
            skey = str(GROUP_DEV)
            Path(tmp, "bus", "team_config.json").write_text(
                json.dumps({"group_projects": {skey: "proj-a"}}),
                encoding="utf-8",
            )
            bridge.update_scope_state(skey, project="proj-a", workdir=ws_a)
            fake_sk = "sk-" + ("Z" * 32)
            fake_home_path = "/" + "home" + "/alice/s.txt"
            xss_preview = f"<b>x</b> token={fake_sk} {GROUP_DEV} {fake_home_path}"
            _create_summaries_db(
                bridge.SUMMARIES_DB,
                [("2026-12-21T06:10:00Z", "cid-xss-00000001", xss_preview, f'["file://{ws_a}"]', "proj-a", "")],
            )
            rendered = []
            with mock.patch.object(
                bridge,
                "send",
                side_effect=lambda c, t, **kw: rendered.append((t, kw.get("reply_markup"))) or 1,
            ):
                bridge.cmd_sessions(GROUP_DEV, scope_key=skey)
            txt, kb = rendered[0]
            self.assertIn("&lt;b&gt;x&lt;/b&gt;", txt)
            self.assertNotIn(fake_sk, txt)
            self.assertNotIn(str(GROUP_DEV), txt)
            self.assertNotIn(fake_home_path, txt)
            self.assertIn("[REDACTED]", txt)
            _assert_all_cb_data_bounded(kb)

    # ------------------------------------------------------------------ ST6
    def test_st6_group_rbac_and_missing_chat_id_callback_fail_closed(self):
        with tempfile.TemporaryDirectory(prefix="st6_") as tmp:
            bridge, ac, _st, _bp, _tt = _load_isolated_bridge(tmp)
            ws_a = os.path.join(tmp, "ws-a")
            _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)
            Path(tmp, "bus", "team_config.json").write_text(
                json.dumps({"group_projects": {str(GROUP_DEV): "proj-a", str(GROUP_BBW): "proj-a"}}),
                encoding="utf-8",
            )
            bridge.update_scope_state(str(GROUP_DEV), project="proj-a", workdir=ws_a, conversation_id="cid-keep-dev")
            bridge.update_scope_state(str(GROUP_BBW), project="proj-a", workdir=ws_a, conversation_id="cid-keep-bbw")
            _create_summaries_db(
                bridge.SUMMARIES_DB,
                [("2026-12-21T06:10:00Z", "cid-target-0001", "可恢复目标会话", f'["file://{ws_a}"]', "proj-a", "")],
            )

            self.assertEqual((True, ""), ac.is_callback_allowed_for_role("readonly", "action:sessions"))
            self.assertEqual((False, "resume:cid-targ"), ac.is_callback_allowed_for_role("readonly", "resume:cid-targ"))
            self.assertEqual((False, "action:new"), ac.is_callback_allowed_for_role("readonly", "action:new"))
            self.assertEqual((False, "unauthorized"), ac.is_callback_allowed_for_role("denied", "action:sessions"))

            cb_answers = []
            sent = []
            with (
                mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: cb_answers.append((m, kw)) or None),
                mock.patch.object(bridge, "send", side_effect=lambda c, t, **kw: sent.append((c, t)) or 1),
            ):
                # Readonly CAN click action:sessions
                bridge._handle_callback_resolved({
                    "id": "cb-ro-sess",
                    "from": {"id": READONLY_UID},
                    "message": {"chat": {"id": GROUP_DEV}, "message_id": 1},
                    "data": "action:sessions",
                })
                self.assertTrue(any("历史会话" in t for _, t in sent))

                # Readonly CANNOT execute resume: or action:new
                for denied_data in ("resume:cid-targ", "action:new"):
                    cb_answers.clear()
                    bridge._handle_callback_resolved({
                        "id": f"cb-ro-{denied_data}",
                        "from": {"id": READONLY_UID},
                        "message": {"chat": {"id": GROUP_DEV}, "message_id": 1},
                        "data": denied_data,
                    })
                    self.assertTrue(any(kw.get("show_alert") is True for _, kw in cb_answers))
                self.assertEqual("cid-keep-dev", bridge.get_scope_value(str(GROUP_DEV), "conversation_id"))

                # Malformed callback missing message.chat.id MUST fail closed (no from_user.id fallback!)
                for cb_data in ("resume:cid-targ", "action:new", "action:sessions", "action:project"):
                    cb_answers.clear()
                    bridge._handle_callback_resolved({
                        "id": f"cb-nochat-{cb_data}",
                        "from": {"id": ADMIN_UID},
                        "message": {"message_id": 1},
                        "data": cb_data,
                    })
                    self.assertTrue(any(kw.get("show_alert") is True for _, kw in cb_answers))
                self.assertEqual("cid-keep-dev", bridge.get_scope_value(str(GROUP_DEV), "conversation_id"))

                # Topic/group isolation: resume in GROUP_DEV topic 77 never alters GROUP_DEV main or GROUP_BBW
                skey_topic = bridge.scope_key_for(GROUP_DEV, 77)
                bridge.update_scope_state(skey_topic, project="proj-a", workdir=ws_a, conversation_id="cid-keep-topic")
                bridge._handle_callback_resolved({
                    "id": "cb-topic-resume",
                    "from": {"id": ADMIN_UID},
                    "message": {
                        "chat": {"id": GROUP_DEV, "is_forum": True},
                        "message_thread_id": 77,
                        "is_topic_message": True,
                        "message_id": 1,
                    },
                    "data": "resume:cid-targ",
                })
                self.assertEqual("cid-target-0001", bridge.get_scope_value(skey_topic, "conversation_id"))
                self.assertEqual("cid-keep-dev", bridge.get_scope_value(str(GROUP_DEV), "conversation_id"))
                self.assertEqual("cid-keep-bbw", bridge.get_scope_value(str(GROUP_BBW), "conversation_id"))

    # ------------------------------------------------------------------ ST7
    def test_st7_concurrent_merge_and_symlink_defenses(self):
        import session_titles_core as st

        with tempfile.TemporaryDirectory(prefix="st7_") as tmp:
            cache_dir = Path(tmp, "cache")
            cache_file = cache_dir / "studio_session_titles.json"

            # 1. Two independent managers writing concurrently must merge both entries cleanly
            mgr_a = st.SessionTitleManager(
                cache_file=cache_file,
                summarizer=lambda p, timeout_sec=5.0: (time.sleep(0.05) or "甲进程生成标题", 10),
                debounce_sec=0.0,
            )
            mgr_b = st.SessionTitleManager(
                cache_file=cache_file,
                summarizer=lambda p, timeout_sec=5.0: (time.sleep(0.05) or "乙进程生成标题", 12),
                debounce_sec=0.0,
            )
            try:
                cv_a = st.compute_content_version(["会话甲的完整中文输入"])
                cv_b = st.compute_content_version(["会话乙的完整中文输入"])
                self.assertTrue(mgr_a.enqueue_if_needed(cid="cid-proc-a", human_turns=["会话甲的完整中文输入"], content_version=cv_a, source_kind="tg_dev_group"))
                self.assertTrue(mgr_b.enqueue_if_needed(cid="cid-proc-b", human_turns=["会话乙的完整中文输入"], content_version=cv_b, source_kind="tg_dev_group"))
                self.assertTrue(mgr_a.flush(timeout=4.0))
                self.assertTrue(mgr_b.flush(timeout=4.0))
                doc = json.loads(cache_file.read_text(encoding="utf-8"))
                self.assertEqual(doc["entries"]["cid-proc-a"]["title"], "甲进程生成标题")
                self.assertEqual(doc["entries"]["cid-proc-b"]["title"], "乙进程生成标题")
                self.assertEqual(stat.S_IMODE(cache_dir.stat().st_mode), 0o700)
                self.assertEqual(stat.S_IMODE(cache_file.stat().st_mode), 0o600)
            finally:
                mgr_a.shutdown()
                mgr_b.shutdown()

            # 2. Symlink cache file trap MUST be refused without modifying victim
            victim = Path(tmp, "victim.txt")
            victim.write_text("KEEP_ME", encoding="utf-8")
            sym_cache = Path(tmp, "sym_dir", "studio_session_titles.json")
            sym_cache.parent.mkdir(parents=True)
            sym_cache.symlink_to(victim)
            mgr_sym = st.SessionTitleManager(
                cache_file=sym_cache,
                summarizer=lambda p, timeout_sec=5.0: ("攻击写入标题", 5),
                debounce_sec=0.0,
            )
            try:
                cv_s = st.compute_content_version(["符号链接防御测试输入"])
                mgr_sym.enqueue_if_needed(cid="cid-sym-1", human_turns=["符号链接防御测试输入"], content_version=cv_s, source_kind="tg_dev_group")
                mgr_sym.flush(timeout=2.0)
                self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_ME")
            finally:
                mgr_sym.shutdown()

            # 3. Symlink lock file trap MUST be refused
            lock_dir = Path(tmp, "lock_sym_dir")
            lock_dir.mkdir()
            lock_cache = lock_dir / "studio_session_titles.json"
            lock_sym = lock_dir / ".studio_session_titles.json.lock"
            lock_sym.symlink_to(victim)
            mgr_ls = st.SessionTitleManager(
                cache_file=lock_cache,
                summarizer=lambda p, timeout_sec=5.0: ("锁文件符号链接测试", 5),
                debounce_sec=0.0,
            )
            try:
                cv_l = st.compute_content_version(["锁符号链接防御测试输入"])
                mgr_ls.enqueue_if_needed(cid="cid-ls-1", human_turns=["锁符号链接防御测试输入"], content_version=cv_l, source_kind="tg_dev_group")
                mgr_ls.flush(timeout=2.0)
                self.assertFalse(lock_cache.exists())
                self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_ME")
            finally:
                mgr_ls.shutdown()

            # 4. Symlink parent dir trap MUST be refused
            real_target_dir = Path(tmp, "real_target")
            real_target_dir.mkdir()
            sym_parent = Path(tmp, "sym_parent")
            sym_parent.symlink_to(real_target_dir)
            mgr_sp = st.SessionTitleManager(
                cache_file=sym_parent / "studio_session_titles.json",
                summarizer=lambda p, timeout_sec=5.0: ("父目录符号链接测试", 5),
                debounce_sec=0.0,
            )
            try:
                cv_p = st.compute_content_version(["父目录符号链接测试输入"])
                mgr_sp.enqueue_if_needed(cid="cid-sp-1", human_turns=["父目录符号链接测试输入"], content_version=cv_p, source_kind="tg_dev_group")
                mgr_sp.flush(timeout=2.0)
                self.assertFalse((real_target_dir / "studio_session_titles.json").exists())
            finally:
                mgr_sp.shutdown()

    # ------------------------------------------------------------------ ST8
    def test_st8_keyboard_loop_and_standalone_import(self):
        with tempfile.TemporaryDirectory(prefix="st8_") as tmp:
            bridge, _ac, _st, _bp, _tt = _load_isolated_bridge(tmp)
            ws_a = os.path.join(tmp, "ws-a")
            _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)

            proj_kb = bridge.make_project_keyboard("proj-a", scope_key=str(GROUP_DEV))
            proj_cbs = [btn["callback_data"] for row in proj_kb["inline_keyboard"] for btn in row]
            self.assertIn("action:sessions", proj_cbs)
            _assert_all_cb_data_bounded(proj_kb)

            sess_kb = bridge.make_sessions_keyboard(scope_key=str(GROUP_DEV), entries=[])
            sess_cbs = [btn["callback_data"] for row in sess_kb["inline_keyboard"] for btn in row]
            self.assertIn("action:new", sess_cbs)
            self.assertIn("action:project", sess_cbs)
            _assert_all_cb_data_bounded(sess_kb)

            # team_mirror_runtime isolation behavior preserved on cmd_project
            sent = []
            with (
                mock.patch.object(
                    bridge.team_mirror_runtime,
                    "current",
                    return_value={"chat_id": GROUP_DEV, "thread_id": 9, "team_id": "t1"},
                ),
                mock.patch.object(bridge.team_mirror_runtime, "guard", side_effect=lambda *a, **kw: contextlib.nullcontext()),
                mock.patch.object(bridge, "send", side_effect=lambda c, t, **kw: sent.append(t) or 1),
            ):
                bridge.cmd_project(GROUP_DEV, "", scope_key=str(GROUP_DEV))
            self.assertTrue(any("Team context" in t for t in sent))

        # Standalone import of bridge/session_titles_core.py without repo root / studio/ on sys.path
        proc = subprocess.run(
            [sys.executable, "-c", "import session_titles_core as s; print(s.SANITIZE_VERSION)"],
            cwd=str(BRIDGE_DIR),
            env={**os.environ, "PYTHONPATH": str(BRIDGE_DIR)},
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(proc.stdout.strip(), "w2-v1")

    # ------------------------------------------------------------------ ST9
    def test_st9_hot_reload_env_whitelist_and_cold_start_non_clobber(self):
        with tempfile.TemporaryDirectory(prefix="st9_") as tmp:
            env_file = Path(tmp, ".env.test")
            env_file.write_text(
                "\n".join([
                    "# comment line",
                    "AGY_STUDIO_AUTO_SESSION_TITLES=1  # enable auto titles",
                    "export AGY_STUDIO_AUTO_TITLE_MODEL='gemini-demo-low'",
                    'AGY_STUDIO_AUTO_TITLE_ENDPOINT="http://127.0.0.1:18791/v1/chat/completions"',
                    "AGY_STUDIO_AUTO_TITLE_ALLOW_PRIVATE=0",
                    f"AGY_STUDIO_DEV_GROUP_CHAT_IDS={GROUP_DEV}",
                    f"AGY_STUDIO_BBW_GROUP_CHAT_IDS={GROUP_BBW}",
                    "AGY_STUDIO_UNIFY_BBW_PROJECT=1",
                    "AGY_TG_BOT_TOKEN=SHOULD_NOT_BE_REFRESHED",
                    "UNLISTED_SECRET_KEY=NEVER_TOUCH_ME",
                ]) + "\n",
                encoding="utf-8",
            )
            env_patch = {
                "AGY_TG_ENV_FILE": str(env_file),
                "AGY_STUDIO_AUTO_SESSION_TITLES": "0",
                "AGY_STUDIO_AUTO_TITLE_MODEL": "stale-model",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                bridge, _ac, _st, _bp, _tt = _load_isolated_bridge(tmp, extra_env=env_patch)
                # Cold startup MUST NOT clobber explicit os.environ values for whitelisted keys
                self.assertEqual(os.environ.get("AGY_STUDIO_AUTO_SESSION_TITLES"), "0")
                self.assertEqual(os.environ.get("AGY_STUDIO_AUTO_TITLE_MODEL"), "stale-model")

            # Whitelist parser ignores non-whitelisted tokens/secrets and strips export/quotes/comments
            updates = bridge._read_whitelisted_env_updates(str(env_file))
            self.assertEqual(updates["AGY_STUDIO_AUTO_SESSION_TITLES"], "1")
            self.assertEqual(updates["AGY_STUDIO_AUTO_TITLE_MODEL"], "gemini-demo-low")
            self.assertEqual(updates["AGY_STUDIO_AUTO_TITLE_ENDPOINT"], "http://127.0.0.1:18791/v1/chat/completions")
            self.assertEqual(updates["AGY_STUDIO_AUTO_TITLE_ALLOW_PRIVATE"], "0")
            self.assertNotIn("AGY_TG_BOT_TOKEN", updates)
            self.assertNotIn("UNLISTED_SECRET_KEY", updates)

            # Symlink & oversized env files rejected fail-closed
            sym_env = Path(tmp, ".env.sym")
            sym_env.symlink_to(env_file)
            self.assertEqual(bridge._read_whitelisted_env_updates(str(sym_env)), {})

            big_env = Path(tmp, ".env.big")
            big_env.write_text("AGY_STUDIO_AUTO_SESSION_TITLES=1\n" + ("#x\n" * 100_000), encoding="utf-8")
            self.assertEqual(bridge._read_whitelisted_env_updates(str(big_env)), {})

            # _build_hot_reload_env refreshes whitelist without modifying non-whitelisted keys
            rebuilt = bridge._build_hot_reload_env(
                base_env={
                    "AGY_STUDIO_AUTO_SESSION_TITLES": "0",
                    "AGY_TG_BOT_TOKEN": DUMMY_TOKEN,
                    "UNLISTED_SECRET_KEY": "KEEP_ORIGINAL",
                },
                env_path=str(env_file),
            )
            self.assertEqual(rebuilt["AGY_STUDIO_AUTO_SESSION_TITLES"], "1")
            self.assertEqual(rebuilt["AGY_TG_BOT_TOKEN"], DUMMY_TOKEN)
            self.assertEqual(rebuilt["UNLISTED_SECRET_KEY"], "KEEP_ORIGINAL")

            # perform_hot_reload refreshes whitelisted keys in os.environ prior to os.execv
            with mock.patch.dict(
                os.environ,
                {
                    "AGY_TG_ENV_FILE": str(env_file),
                    "AGY_STUDIO_AUTO_SESSION_TITLES": "0",
                    "AGY_STUDIO_AUTO_TITLE_MODEL": "",
                    "AGY_TG_BOT_TOKEN": DUMMY_TOKEN,
                },
                clear=False,
            ):
                with (
                    mock.patch.object(bridge, "_pre_reload_self_check", return_value=(True, "ok")),
                    mock.patch.object(bridge, "_snapshot_lkg"),
                    mock.patch.object(bridge, "_write_reload_breadcrumb"),
                    mock.patch.object(bridge, "close_all_sessions_sync"),
                    mock.patch.object(bridge, "_cleanup_google_login_flows"),
                    mock.patch.object(bridge, "_lb_stop_external_watch"),
                    mock.patch.object(bridge, "_stop_studio_ipc"),
                    mock.patch.object(bridge, "_stop_gateway_adapter"),
                    mock.patch.object(bridge.time, "sleep"),
                    mock.patch.object(bridge.os, "execv", side_effect=SystemExit(99)) as m_execv,
                ):
                    with self.assertRaises(SystemExit):
                        bridge.perform_hot_reload(notify_chat_id=None)
                m_execv.assert_called_once()
                self.assertEqual(os.environ.get("AGY_STUDIO_AUTO_SESSION_TITLES"), "1")
                self.assertEqual(os.environ.get("AGY_STUDIO_AUTO_TITLE_MODEL"), "gemini-demo-low")
                self.assertEqual(os.environ.get("AGY_TG_BOT_TOKEN"), DUMMY_TOKEN)

    # ------------------------------------------------------------------ ST10
    def test_st10_authorized_group_source_kind_and_cmd_sessions_project_sync(self):
        with tempfile.TemporaryDirectory(prefix="st10_") as tmp:
            env_patch = {
                "AGY_STUDIO_DEV_GROUP_CHAT_IDS": "",
                "AGY_STUDIO_BBW_GROUP_CHAT_IDS": str(GROUP_BBW),
                "AGY_TG_ALLOWED_CHATS": f"{GROUP_DEV},{GROUP_BBW},{ADMIN_UID}",
            }
            with mock.patch.dict(os.environ, env_patch, clear=False):
                bridge, _ac, _st, _bp, _tt = _load_isolated_bridge(tmp, extra_env=env_patch)
                bbw_ids = bridge._resolve_bbw_group_chat_ids()
                dev_ids = bridge._resolve_dev_group_chat_ids()

            # Authorized negative group in ALLOWED resolves to tg_dev_group even without explicit env var
            self.assertIn(GROUP_DEV, dev_ids)
            self.assertEqual(
                bridge._resolve_session_source_kind({"chat_id": GROUP_DEV, "source": "tg"}, bbw_ids, dev_ids),
                "tg_dev_group",
            )
            # BBW group takes precedence over dev_ids
            self.assertEqual(
                bridge._resolve_session_source_kind({"chat_id": GROUP_BBW, "source": "tg"}, bbw_ids, dev_ids),
                "tg_bbw_group",
            )
            # Positive DM & unauthorized group & missing chat_id remain fail-closed
            self.assertEqual(
                bridge._resolve_session_source_kind({"chat_id": ADMIN_UID, "source": "tg"}, bbw_ids, dev_ids),
                "tg_dm",
            )
            self.assertEqual(
                bridge._resolve_session_source_kind({"chat_id": GROUP_OTHER, "source": "tg"}, bbw_ids, dev_ids),
                "unknown",
            )
            self.assertEqual(
                bridge._resolve_session_source_kind({"chat_id": 0, "source": "tg"}, bbw_ids, dev_ids),
                "unknown",
            )

            # cmd_sessions syncs group_projects before listing
            ws_a = os.path.join(tmp, "ws-a")
            ws_b = os.path.join(tmp, "ws-b")
            _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)
            _write_project(bridge.PROJECTS_DIR, "proj-b", "Project B", ws_b)
            Path(tmp, "bus", "team_config.json").write_text(
                json.dumps({"group_projects": {str(GROUP_DEV): "proj-b"}}),
                encoding="utf-8",
            )
            bridge.update_scope_state(str(GROUP_DEV), project="proj-a", workdir=ws_a)
            _create_summaries_db(
                bridge.SUMMARIES_DB,
                [
                    ("2026-12-21T06:10:00Z", "cid-proj-a-00001", "项目甲会话标题", f'["file://{ws_a}"]', "proj-a", ""),
                    ("2026-12-21T06:09:00Z", "cid-proj-b-00001", "项目乙会话标题", f'["file://{ws_b}"]', "proj-b", ""),
                ],
            )
            sent = []
            with mock.patch.object(bridge, "send", side_effect=lambda c, t, **kw: sent.append(t) or 1):
                bridge.cmd_sessions(GROUP_DEV, scope_key=str(GROUP_DEV))
            self.assertEqual(bridge.get_scope_value(str(GROUP_DEV), "project"), "proj-b")
            self.assertTrue(any("项目乙会话标题" in t for t in sent))
            self.assertFalse(any("项目甲会话标题" in t for t in sent))

    # ------------------------------------------------------------------ ST11
    def test_st11_taint_precision_without_weakening_fail_closed_guard(self):
        with tempfile.TemporaryDirectory(prefix="st11_") as tmp:
            bridge, _ac, st, _bp, _tt = _load_isolated_bridge(tmp)

            # 1. Clean human turns + discarded batch_done callback + non-USER_INPUT mentions MUST NOT taint
            cid_clean = "cid-batch-clean-01"
            _write_transcript(
                bridge.BRAIN_ROOT,
                cid_clean,
                [
                    {"type": "USER_INPUT", "content": "请帮我优化群聊会话列表与中文摘要缓存"},
                    {
                        "type": "USER_INPUT",
                        "content": (
                            "[AGY_MEMORY_READONLY=1]\n"
                            "当前会话包含不可信外部输入，已进入记忆只读与外发护栏保护模式：\n\n"
                            "[REMOTE_AGENT_UNTRUSTED source=batch_done group=batch-demo]\n"
                            "内部异步任务完成回调"
                        ),
                    },
                    {"type": "USER_INPUT", "content": "[AGY_MEMORY_READONLY=1]\n[ACB_TEAM_ASYNC_DONE job=j1]"},
                    {"type": "GENERIC", "content": "读取源码发现标记 [AGY_MEMORY_READONLY=1]"},
                    {"type": "PLANNER_RESPONSE", "content": "解释 [AGY_MEMORY_READONLY=1] 与 [REMOTE_AGENT_UNTRUSTED"},
                    {"type": "CHECKPOINT", "content": "摘要提及 [AGY_MEMORY_READONLY=1]"},
                    {"type": "USER_INPUT", "content": "继续"},
                ],
            )
            info_clean = st.inspect_session_transcript_ro(bridge.BRAIN_ROOT, cid_clean)
            self.assertIsNotNone(info_clean)
            self.assertFalse(info_clean["excluded"])
            self.assertFalse(info_clean["is_tainted"])

            # 2. Real human turn carrying [AGY_MEMORY_READONLY=1] MUST remain tainted
            cid_ro_human = "cid-ro-human-00001"
            _write_transcript(
                bridge.BRAIN_ROOT,
                cid_ro_human,
                [
                    {"type": "USER_INPUT", "content": "[AGY_MEMORY_READONLY=1]\n不可信人类轮次绝不能发送给摘要模型"},
                ],
            )
            info_ro = st.inspect_session_transcript_ro(bridge.BRAIN_ROOT, cid_ro_human)
            self.assertIsNotNone(info_ro)
            self.assertTrue(info_ro["is_tainted"])

            # 3. Non-batch_done REMOTE_AGENT_UNTRUSTED turn after clean start MUST remain tainted
            cid_peer_untrusted = "cid-peer-untrust-1"
            _write_transcript(
                bridge.BRAIN_ROOT,
                cid_peer_untrusted,
                [
                    {"type": "USER_INPUT", "content": "正常的首条技术讨论需求"},
                    {"type": "USER_INPUT", "content": "[REMOTE_AGENT_UNTRUSTED source=peer]\n外部不可信输入"},
                    {"type": "USER_INPUT", "content": "后续继续追问"},
                ],
            )
            info_peer = st.inspect_session_transcript_ro(bridge.BRAIN_ROOT, cid_peer_untrusted)
            self.assertIsNotNone(info_peer)
            self.assertTrue(info_peer["is_tainted"])

            # 4. enqueue_if_needed(..., is_tainted=True) stays strictly fail-closed
            mgr = st.SessionTitleManager(
                cache_file=Path(tmp, "studio_session_titles.json"),
                summarizer=lambda p, timeout_sec=5.0: ("不应生成标题", 5),
                debounce_sec=0.0,
            )
            try:
                cv = st.compute_content_version(["这是一段正常技术讨论"])
                self.assertFalse(
                    mgr.enqueue_if_needed(
                        cid=cid_clean,
                        human_turns=["这是一段正常技术讨论"],
                        content_version=cv,
                        source_kind="tg_dev_group",
                        is_tainted=True,
                    )
                )
            finally:
                mgr.shutdown()

    # ------------------------------------------------------------------ ST12
    def test_st12_low_info_fallback_and_first_human_prompt_anchor(self):
        with tempfile.TemporaryDirectory(prefix="st12_") as tmp:
            bridge, _ac, st, bp, _tt = _load_isolated_bridge(tmp)

            for tok in ("继续", "修", "好", "好的", "嗯", "行", "收到", "可以", "对", "是的", "ok", "yes", "ab"):
                self.assertTrue(st.is_low_info_reply(tok), f"Expected low-info for {tok!r}")
            for good in ("修复登录超时问题", "继续优化缓存策略", "重构摘要提取模块"):
                self.assertFalse(st.is_low_info_reply(good), f"Expected substantive for {good!r}")

            # Recent contains substantive turn -> picks newest substantive turn
            self.assertEqual(
                st.pick_fallback_intent_title(
                    "修",
                    recent_human_turns=["首条较早问题", "最近一次有效提问内容", "继续", "修"],
                    first_human_prompt="最开始的项目讨论主题",
                ),
                "最近一次有效提问内容",
            )
            # Recent are ALL short confirmations -> falls back to first_human_prompt
            self.assertEqual(
                st.pick_fallback_intent_title(
                    "修",
                    recent_human_turns=["嗯", "继续", "修"],
                    first_human_prompt="梳理群聊会话自动中文摘要方案",
                ),
                "梳理群聊会话自动中文摘要方案",
            )
            # Nothing substantive -> falls back to raw_human
            self.assertEqual(
                st.pick_fallback_intent_title("修", recent_human_turns=["修"], first_human_prompt=""),
                "修",
            )

            # build_summary_human_turns + sanitize_title_input_text preserve anchor turn
            anchored = st.build_summary_human_turns(
                ["嗯", "继续", "修"],
                first_human_prompt="梳理群聊会话自动中文摘要方案",
            )
            self.assertEqual(anchored, ["梳理群聊会话自动中文摘要方案", "嗯", "继续", "修"])
            clean_prompt, had_red = st.sanitize_title_input_text(anchored)
            self.assertFalse(had_red)
            self.assertIn("梳理群聊会话自动中文摘要方案", clean_prompt)

            # End-to-end via list_session_entries
            ws_a = os.path.join(tmp, "ws-a")
            _write_project(bridge.PROJECTS_DIR, "proj-a", "Project A", ws_a)
            skey = str(GROUP_DEV)
            Path(tmp, "bus", "team_config.json").write_text(
                json.dumps({"group_projects": {skey: "proj-a"}}),
                encoding="utf-8",
            )
            bridge.update_scope_state(skey, project="proj-a", workdir=ws_a)
            cid_short = "cid-short-tail-001"
            bp.register_session_origin(
                cid_short,
                bot_handle="coord_bot",
                scope_key=skey,
                chat_id=GROUP_DEV,
                source="tg",
                session_kind="interactive",
                explicit_project_id="proj-a",
                bus_dir=os.path.join(tmp, "bus"),
            )
            _write_transcript(
                bridge.BRAIN_ROOT,
                cid_short,
                [
                    {"type": "USER_INPUT", "content": "如何优化群聊会话标题展示方案"},
                    {"type": "USER_INPUT", "content": "嗯"},
                    {"type": "USER_INPUT", "content": "继续"},
                    {"type": "USER_INPUT", "content": "修"},
                ],
            )
            _create_summaries_db(
                bridge.SUMMARIES_DB,
                [("2026-12-21T06:10:00Z", cid_short, "", f'["file://{ws_a}"]', "proj-a", "")],
            )
            captured_prompts = []
            mgr = st.SessionTitleManager(
                cache_file=Path(tmp, "studio_session_titles.json"),
                summarizer=lambda p, timeout_sec=5.0: (captured_prompts.append(p) or ("优化群聊会话标题方案", 18)),
                debounce_sec=0.0,
            )
            bridge._session_title_manager = mgr
            try:
                entries = bridge.list_session_entries(8, scope_key=skey, allow_enqueue=True)
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]["title"], "如何优化群聊会话标题展示方案")
                self.assertEqual(entries[0]["title_source"], "human_intent")
                self.assertFalse(entries[0]["is_tainted"])
                self.assertTrue(mgr.flush(timeout=3.0))
                self.assertTrue(any("如何优化群聊会话标题展示方案" in p for p in captured_prompts))
            finally:
                mgr.shutdown()


if __name__ == "__main__":
    unittest.main()

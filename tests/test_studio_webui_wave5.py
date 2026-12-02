#!/usr/bin/env python3
"""Wave 5 Prod-Release acceptance & regression tests (`W5-C1` .. `W5-C7`, `W5-C9` .. `W5-C14`).

Covers:
  - 5A: Session denoising, real human prompt extraction, bounded symlink/FIFO-safe transcript
        reader + LRU cache, redaction & zero search side-channel, and `event_hub` alignment.
  - 5B: `OverviewView.tsx` Live-Browser card removal while preserving core panels & backend compat.
  - 5C: Parallel `verify_gate.py:step_unittest` isolation, fail-fast orphan cleanup, and error reporting.
  - 5D: Schedule execution Bot bidirectional matching (`instance_id` + `handle`), PI match fix,
        `bot` injection rejection, CLI/readonly redlines, and read-only `agy-*.timer` listing.
  - 5E: `✦ Team` (`lobby` `tg_mirror`) non-member `@` HTTP 400 interception, zero ID leak,
        backward compatibility, and Create/Edit Team modal error preservation + `team_id` validation.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(REPO_ROOT), str(BRIDGE_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import bot_bus  # noqa: E402
import scheduler  # noqa: E402
import security_audit  # noqa: E402
import studio_ipc  # noqa: E402
import verify_gate  # noqa: E402
from studio.auth import (  # noqa: E402
    SESSION_COOKIE_NAME,
    StudioAuthManager,
    hash_password_scrypt,
    save_users_file_atomic,
)
from studio.data_sources import StudioDataSources  # noqa: E402
from studio.event_hub import StudioEventHub  # noqa: E402
from studio.server import create_app  # noqa: E402


ADMIN_UID = 90001
READONLY_UID = 90002
SYNTH_MIRROR_CHAT_ID = int("-100" + "9988" + "776655")
TEST_PASS_ADMIN = "Wave5AdminPass!2026"
TEST_PASS_RO = "Wave5ReadOnlyPass!2026"
AT = "@"


def _create_summaries_db(db_path: Path, rows: list[tuple[str, str, str, str, str, str]]) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS conversation_summaries (
                last_modified_time TEXT,
                conversation_id TEXT PRIMARY KEY,
                preview TEXT,
                workspace_uris TEXT,
                project_id TEXT,
                agent_name TEXT
            )
            """
        )
        conn.executemany(
            "INSERT OR REPLACE INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def _write_transcript(
    brain_root: Path,
    cid: str,
    records: list[dict],
    *,
    filename: str = "transcript_full.jsonl",
) -> Path:
    logs_dir = brain_root / cid / ".system_generated" / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    path = logs_dir / filename
    lines = [json.dumps(r, ensure_ascii=False) for r in records]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


class TestWave5ASessionsAndEventHub(unittest.TestCase):
    """W5-C1 .. W5-C4 & W5-C6: Session denoising, real prompt extraction, symlink/FIFO/LRU, redaction."""

    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="w5a_sessions_")
        self.root = Path(self._td.name)
        self.bus_dir = self.root / "bus"
        self.bus_dir.mkdir(parents=True)
        self.brain_root = self.root / "brain"
        self.brain_root.mkdir(parents=True)
        self.summaries_db = self.root / "conversation_summaries.db"
        self.meta_file = self.root / "conversation_metadata.json"
        self.schedules_file = self.root / "scheduled_tasks.json"
        self.projects_dir = self.root / "projects"
        self.projects_dir.mkdir(parents=True)

        self.sources = StudioDataSources(
            bus_dir=self.bus_dir,
            schedules_file=self.schedules_file,
            cost_ledger_file=self.root / "cost_ledger.json",
            cost_config_file=self.root / "cost_config.json",
            quota_cache_file=self.root / "quota.json",
            brain_root=self.brain_root,
            summaries_db=self.summaries_db,
            meta_file=self.meta_file,
            projects_dir=self.projects_dir,
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_w5_c1_session_filtering_and_event_hub_alignment(self) -> None:
        """W5-C1: Excluded worker/delegation/scheduled/canary/remote sessions excluded consistently in get_sessions and EventHub."""
        truncated_prof = (
            "[ACB_BOT_PROFILE rev=3 handle=demo_worker_bot role=worker]\n"
            "## SOUL\nWorker system prompt text that exceeds 120 chars..."
        )
        _create_summaries_db(
            self.summaries_db,
            [
                ("2026-12-02T10:10:00Z", "cid_deleg_0001", truncated_prof, "[]", "proj-a", ""),
                ("2026-12-02T10:09:00Z", "cid_sched_0001", truncated_prof, "[]", "proj-a", ""),
                ("2026-12-02T10:08:00Z", "cid_handoff_01", truncated_prof, "[]", "proj-a", ""),
                ("2026-12-02T10:07:00Z", "cid_remote_001", truncated_prof, "[]", "proj-a", ""),
                ("2026-12-02T10:06:00Z", "cid_worker_job", "Normal preview", "[]", "proj-a", ""),
                ("2026-12-02T10:05:00Z", "cid_canary_001", "Canary preview", "[]", "proj-a", ""),
                ("2026-12-02T10:04:00Z", "cid_worker_bg1", truncated_prof, "[]", "proj-a", ""),
                ("2026-12-02T10:03:00Z", "cid_human_prof", truncated_prof, "[]", "proj-a", ""),
                ("2026-12-02T10:02:00Z", "cid_human_notr", "Existing DB-only test session", "[]", "proj-a", ""),
            ],
        )

        # Write local bus job referencing cid_worker_job
        jobs_dir = self.bus_dir / "jobs"
        jobs_dir.mkdir(parents=True)
        (jobs_dir / "job-demo-1.json").write_text(
            json.dumps({"job_id": "job-demo-1", "worker_cid": "cid_worker_job", "status": "done"}),
            encoding="utf-8",
        )

        # Transcripts for each scenario
        _write_transcript(
            self.brain_root,
            "cid_deleg_0001",
            [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3 role=worker]\nSOUL\n[/ACB_BOT_PROFILE]\n\n[ACB_TEAM_DELEGATION job=job-1] Do task"}],
        )
        _write_transcript(
            self.brain_root,
            "cid_sched_0001",
            [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3 role=worker]\nSOUL\n[/ACB_BOT_PROFILE]\n\n[ACB_SCHEDULED_TASK id=t1] Run report"}],
        )
        _write_transcript(
            self.brain_root,
            "cid_handoff_01",
            [{"type": "USER_INPUT", "content": f"[ACB_BOT_PROFILE rev=3 role=worker]\nSOUL\n[/ACB_BOT_PROFILE]\n\n[ACB_SCHEDULED_HANDOFF from={AT}coord] Follow up"}],
        )
        _write_transcript(
            self.brain_root,
            "cid_remote_001",
            [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3 role=worker]\nSOUL\n[/ACB_BOT_PROFILE]\n\n[REMOTE_AGENT_UNTRUSTED from=peer] External call"}],
        )
        _write_transcript(
            self.brain_root,
            "cid_canary_001",
            [{"type": "USER_INPUT", "content": "This is an automated local PreToolUse hook regression test (case: clean_pass)."}],
        )
        _write_transcript(
            self.brain_root,
            "cid_worker_bg1",
            [
                {"type": "USER_INPUT", "content": f"[ACB_BOT_PROFILE rev=3 handle=demo_worker_bot role=worker]\nSOUL\n[/ACB_BOT_PROFILE]\n\n[ACB_GROUP_MENTION from={AT}coord hop=1]\nping"},
                {"type": "USER_INPUT", "content": "[ACB_TEAM_ASYNC_DONE group=g1]\ndone"},
            ],
        )
        _write_transcript(
            self.brain_root,
            "cid_human_prof",
            [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3 handle=demo_worker_bot role=worker]\nSOUL\n[/ACB_BOT_PROFILE]\n\n请帮我检查部署脚本"}],
        )

        # Must NEVER call global bot_bus.list_jobs()
        with mock.patch.object(bot_bus, "list_jobs", side_effect=AssertionError("Must not call global bot_bus.list_jobs")):
            res = self.sources.get_sessions(limit=50)

        kept_cids = {s["cid"] for s in res["sessions"]}
        self.assertEqual(kept_cids, {"cid_human_prof", "cid_human_notr"})
        by_cid = {s["cid"]: s for s in res["sessions"]}
        self.assertEqual(by_cid["cid_human_prof"]["title"], "请帮我检查部署脚本")
        self.assertEqual(by_cid["cid_human_notr"]["title"], "Existing DB-only test session")

        # EventHub._is_excluded_sync_cid() must match 100%, and emit 0 session_updated while preserving room_activity
        hub = StudioEventHub(mock.MagicMock(), self.sources)
        emitted: list[tuple[str, dict]] = []
        hub.publish = lambda ev, payload: emitted.append((ev, payload))  # type: ignore[assignment]

        excluded_cids = (
            "cid_deleg_0001",
            "cid_sched_0001",
            "cid_handoff_01",
            "cid_remote_001",
            "cid_worker_job",
            "cid_canary_001",
            "cid_worker_bg1",
        )
        with mock.patch.object(bot_bus, "list_jobs", side_effect=AssertionError("Must not call global bot_bus.list_jobs")):
            for ecid in excluded_cids:
                self.assertTrue(hub._is_excluded_sync_cid(ecid), f"EventHub must exclude {ecid}")
                emitted.clear()
                raw_doc = json.dumps({"cid": ecid, "status": "running", "bot": "demo_worker_bot", "source": "tg"}).encode("utf-8")
                hub._publish_chat_sync_doc("demo_worker_bot.json", raw_doc)
                self.assertEqual([e for e in emitted if e[0] == "session_updated"], [], f"Leaked session_updated for {ecid}")
                self.assertTrue(any(e[0] == "room_activity" for e in emitted), f"room_activity must still fire for {ecid}")

            for kcid in ("cid_human_prof", "cid_human_notr"):
                self.assertFalse(hub._is_excluded_sync_cid(kcid), f"EventHub must keep {kcid}")
                emitted.clear()
                raw_doc = json.dumps({"cid": kcid, "status": "done", "bot": "demo_worker_bot", "source": "web"}).encode("utf-8")
                hub._publish_chat_sync_doc("demo_worker_bot.json", raw_doc)
                self.assertTrue(any(e[0] == "session_updated" for e in emitted), f"Expected session_updated for {kcid}")

    def test_w5_c2_and_w5_c6_prompt_extraction_multiturn_skip_and_source_tg(self) -> None:
        """W5-C2 & W5-C6: Prefer transcript_full, strip nested wrappers, skip control turns, keep [BUG]/[PR #42], limit=0 clamp."""
        _create_summaries_db(
            self.summaries_db,
            [
                ("2026-12-02T11:05:00Z", "cid_nested_001", "", "[]", "proj-a", ""),
                ("2026-12-02T11:04:00Z", "cid_skip_ctrl1", "[REMOTE_AGENT_UNTRUSTED source=batch_done]", "[]", "proj-a", ""),
                ("2026-12-02T11:03:00Z", "cid_bracket_01", "", "[]", "proj-a", ""),
                ("2026-12-02T11:02:00Z", "cid_bracket_02", "", "[]", "proj-a", ""),
                ("2026-12-02T11:01:00Z", "cid_slash_skip", "/compact", "[]", "proj-a", ""),
            ],
        )

        # cid_nested_001: transcript.jsonl truncated, transcript_full.jsonl has full nested wrappers + real prompt
        _write_transcript(
            self.brain_root,
            "cid_nested_001",
            [{"type": "USER_INPUT", "content": "[ACB_BOT_PROFILE rev=3] truncated...", "truncated_fields": ["content"]}],
            filename="transcript.jsonl",
        )
        nested_prompt = (
            "<USER_REQUEST>\n"
            "[ACB_BOT_PROFILE rev=3 handle=demo_coord role=coordinator]\n"
            "## SOUL\nCoordinator personality\n"
            "[/ACB_BOT_PROFILE]\n\n"
            f"[ACB_COORDINATOR_ROLE] bot={AT}demo_coord role=coordinator\n"
            "专长职责：总指挥\n\n"
            "[ACB_MD_DELIVERY_HINT rev=1]\n- 自动下发\n\n"
            "[ACB_READONLY_GUEST user_id=123 role=readonly]\n只读提示\n\n"
            f"[ACB_FAST_GROUP_CHAT bot={AT}demo_coord]\n快答旁路\n\n"
            "[群聊近期上下文（最近 2 条你尚未看过的同群/同Topic消息，仅供衔接前文）]\n"
            f"[15:26] {AT}demo_coord: 上文\n\n"
            "[BRIDGE_NOTICE] 上一轮任务被打断。\n\n"
            "[TG user=alice]\n"
            "[引用回复自 alice]:\n> 引用的历史内容\n\n"
            "当前群消息：\n"
            "帮我把 Wave 5 的五个模块按优先级拆解并落地\n\n"
            "[已附加文件]\n"
            "- [document] spec.md (1.2 KB, id: att-12345678, 文件位置: /tmp/spec.md)\n\n"
            "[已引用工作区文件]\n"
            f"- {AT}studio/data_sources.py (项目: proj-a, 文件位置: /tmp/data_sources.py)\n"
            "</USER_REQUEST>"
        )
        _write_transcript(
            self.brain_root,
            "cid_nested_001",
            [{"type": "USER_INPUT", "content": nested_prompt}],
            filename="transcript_full.jsonl",
        )

        # cid_skip_ctrl1: Turn 1 batch_done control, Turn 2 real human question
        _write_transcript(
            self.brain_root,
            "cid_skip_ctrl1",
            [
                {"type": "USER_INPUT", "content": "[REMOTE_AGENT_UNTRUSTED source=batch_done group=g1]\nAll jobs finished"},
                {"type": "USER_INPUT", "content": "[ACB_TEAM_ASYNC_DONE group=g2]\ndone"},
                {"type": "USER_INPUT", "content": "请汇总所有子任务的验收结果并生成简报"},
            ],
        )

        # cid_bracket_01 & cid_bracket_02: Normal bracket-prefixed human questions preserved 100%
        _write_transcript(
            self.brain_root,
            "cid_bracket_01",
            [{"type": "USER_INPUT", "content": "[BUG] 侧栏标题被截断"}],
        )
        _write_transcript(
            self.brain_root,
            "cid_bracket_02",
            [{"type": "USER_INPUT", "content": "[PR #42] 请审阅这段 WebSocket 重连逻辑"}],
        )

        # cid_slash_skip: Turn 1 /compact, Turn 2 /status, Turn 3 real human prompt
        _write_transcript(
            self.brain_root,
            "cid_slash_skip",
            [
                {"type": "USER_INPUT", "content": "/compact"},
                {"type": "USER_INPUT", "content": "/status"},
                {"type": "USER_INPUT", "content": "检查定时任务调度器的时区处理"},
            ],
        )

        res = self.sources.get_sessions(limit=50)
        by_cid = {s["cid"]: s for s in res["sessions"]}
        self.assertEqual(len(by_cid), 5)

        s_nested = by_cid["cid_nested_001"]
        self.assertEqual(s_nested["title"], "帮我把 Wave 5 的五个模块按优先级拆解并落地")
        self.assertEqual(s_nested["source"], "tg")  # W5-C6: TG detected BEFORE stripping
        self.assertNotIn("ACB_BOT_PROFILE", s_nested["preview"])
        self.assertNotIn("已附加文件", s_nested["preview"])
        self.assertLessEqual(len(s_nested["title"]), 80)
        self.assertLessEqual(len(s_nested["preview"]), 160)

        self.assertEqual(by_cid["cid_skip_ctrl1"]["title"], "请汇总所有子任务的验收结果并生成简报")
        self.assertEqual(by_cid["cid_bracket_01"]["title"], "[BUG] 侧栏标题被截断")
        self.assertEqual(by_cid["cid_bracket_02"]["title"], "[PR #42] 请审阅这段 WebSocket 重连逻辑")
        self.assertEqual(by_cid["cid_slash_skip"]["title"], "检查定时任务调度器的时区处理")

        # W5-C6: limit=0 still clamped to <= 1
        res_zero = self.sources.get_sessions(limit=0)
        self.assertEqual(len(res_zero["sessions"]), 1)

    def test_w5_c3_symlink_fifo_oversized_and_lru_cache(self) -> None:
        """W5-C3: Fail-closed on symlinks & FIFOs, bounded on huge files/lines, LRU cache zero-reread + invalidation."""
        outside_file = self.root / "outside_secret.txt"
        outside_file.write_text(
            json.dumps({"type": "USER_INPUT", "content": "OUTSIDE_LEAK_SHOULD_NEVER_APPEAR"}) + "\n",
            encoding="utf-8",
        )

        # 1. Symlink at <cid> level, logs level, and transcript_full.jsonl level
        outside_dir = self.root / "outside_cid_dir"
        (outside_dir / ".system_generated" / "logs").mkdir(parents=True)
        (outside_dir / ".system_generated" / "logs" / "transcript_full.jsonl").write_text(
            json.dumps({"type": "USER_INPUT", "content": "OUTSIDE_CID_LINK"}) + "\n",
            encoding="utf-8",
        )
        os.symlink(outside_dir, self.brain_root / "cid_sym_root")

        logs_sym_parent = self.brain_root / "cid_sym_file" / ".system_generated" / "logs"
        logs_sym_parent.mkdir(parents=True)
        os.symlink(outside_file, logs_sym_parent / "transcript_full.jsonl")

        # 2. FIFO named pipe (must skip immediately without blocking!)
        logs_fifo = self.brain_root / "cid_fifo_001" / ".system_generated" / "logs"
        logs_fifo.mkdir(parents=True)
        os.mkfifo(logs_fifo / "transcript_full.jsonl")

        # 3. 20 MiB single line + 50 MiB file with 5000 control lines
        logs_huge = self.brain_root / "cid_huge_line" / ".system_generated" / "logs"
        logs_huge.mkdir(parents=True)
        with open(logs_huge / "transcript_full.jsonl", "wb") as fh:
            # First write a 2 MiB+ single line (exceeds 256 KiB single-line cap)
            fh.write(b'{"type":"USER_INPUT","content":"' + (b"X" * (2 * 1024 * 1024 + 4096)) + b'"}\n')

        logs_many = self.brain_root / "cid_many_ctrl" / ".system_generated" / "logs"
        logs_many.mkdir(parents=True)
        ctrl_line = json.dumps({"type": "USER_INPUT", "content": "/status"}) + "\n"
        with open(logs_many / "transcript_full.jsonl", "w", encoding="utf-8") as fh:
            for _ in range(5000):
                fh.write(ctrl_line)

        _create_summaries_db(
            self.summaries_db,
            [
                ("2026-12-02T12:05:00Z", "cid_sym_root", "safe fallback 1", "[]", "p", ""),
                ("2026-12-02T12:04:00Z", "cid_sym_file", "safe fallback 2", "[]", "p", ""),
                ("2026-12-02T12:03:00Z", "cid_fifo_001", "safe fallback 3", "[]", "p", ""),
                ("2026-12-02T12:02:00Z", "cid_huge_line", "safe fallback 4", "[]", "p", ""),
                ("2026-12-02T12:01:00Z", "cid_many_ctrl", "safe fallback 5", "[]", "p", ""),
            ],
        )

        t0 = time.monotonic()
        res = self.sources.get_sessions(limit=20)
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 3.0, f"Bounded scan took too long: {elapsed:.2f}s")
        serialized = json.dumps(res, ensure_ascii=False)
        self.assertNotIn("OUTSIDE_LEAK_SHOULD_NEVER_APPEAR", serialized)
        self.assertNotIn("OUTSIDE_CID_LINK", serialized)

        # 4. LRU cache: 300 sessions called twice -> zero os.open re-reads on 2nd call; mutating 1 refreshes it
        self.summaries_db.unlink(missing_ok=True)
        rows_300 = []
        for idx in range(300):
            cid = f"cid_lru_{idx:04d}"
            rows_300.append((f"2026-12-02T12:{idx // 60:02d}:{idx % 60:02d}Z", cid, "", "[]", "p", ""))
            _write_transcript(
                self.brain_root,
                cid,
                [{"type": "USER_INPUT", "content": f"Question number {idx}"}],
            )
        _create_summaries_db(self.summaries_db, rows_300)

        self.sources._session_inspect_cache.clear()
        res1 = self.sources.get_sessions(limit=100)
        self.assertEqual(res1["total"], 300)
        self.assertEqual(len(self.sources._session_inspect_cache), 300)

        real_os_open = os.open
        open_calls: list[str] = []

        def counting_open(path, flags, *args, **kwargs):
            p_str = str(path)
            if "transcript" in p_str:
                open_calls.append(p_str)
            return real_os_open(path, flags, *args, **kwargs)

        with mock.patch("studio.data_sources.os.open", side_effect=counting_open):
            res2 = self.sources.get_sessions(limit=100)
        self.assertEqual(res2["total"], 300)
        self.assertEqual(open_calls, [], f"Expected 0 transcript disk opens on warm LRU cache, got {len(open_calls)}")

        # Mutate 1 file's content & mtime -> only that 1 file re-reads and updates title
        mut_path = self.brain_root / "cid_lru_0299" / ".system_generated" / "logs" / "transcript_full.jsonl"
        mut_path.write_text(
            json.dumps({"type": "USER_INPUT", "content": "Updated question 299 after edit"}) + "\n",
            encoding="utf-8",
        )
        st_now = mut_path.stat()
        os.utime(mut_path, ns=(st_now.st_atime_ns, st_now.st_mtime_ns + 5_000_000))

        open_calls.clear()
        with mock.patch("studio.data_sources.os.open", side_effect=counting_open):
            res3 = self.sources.get_sessions(limit=100)
        self.assertEqual(len(open_calls), 1, f"Expected exactly 1 re-read after 1 file changed, got {open_calls}")
        self.assertEqual(res3["sessions"][0]["title"], "Updated question 299 after edit")

    def test_w5_c4_redaction_and_zero_search_side_channel(self) -> None:
        """W5-C4: Secrets/TG-ID/host-paths redacted in title & preview; `?q=` never matches raw secret or stripped SOUL."""
        syn_ghp = "ghp_" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
        syn_sk = "sk-proj-" + "ZyXwVuTsRqPoNmLkJiHgFeDcBa987654"
        syn_aiza = "AIza" + "SyDemoFakeKeyValue1234567890"
        syn_fed = "agy_fed_" + "TokenSecretDemo1234567890"
        syn_pem = "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----"
        syn_path = "/home/" + "alice_ops/secrets/prod.env"
        syn_tg_gid = "-100" + "1234" + "567890"
        syn_tg_probe = "100" + "1234" + "567890"

        _create_summaries_db(
            self.summaries_db,
            [("2026-12-02T13:00:00Z", "cid_sec_0001", "", "[]", "proj-sec", "")],
        )
        _write_transcript(
            self.brain_root,
            "cid_sec_0001",
            [
                {
                    "type": "USER_INPUT",
                    "content": (
                        "[ACB_BOT_PROFILE rev=3 handle=demo_coord role=coordinator]\n"
                        "## SOUL\nUNIQUE_SOUL_SENTINEL_XYZ\n"
                        "[/ACB_BOT_PROFILE]\n\n"
                        f"Check creds {syn_ghp} {syn_sk} {syn_aiza} {syn_fed} token=SuperSecret9988 "
                        f"group {syn_tg_gid} path {syn_path} {syn_pem}"
                    ),
                }
            ],
        )

        res = self.sources.get_sessions(limit=20)
        self.assertEqual(len(res["sessions"]), 1)
        item = res["sessions"][0]
        blob = item["title"] + " " + item["preview"]
        for leaked in (syn_ghp, syn_sk, syn_aiza, syn_fed, "SuperSecret9988", syn_tg_gid, syn_path, "MIIEvQIBADANBg==", "UNIQUE_SOUL_SENTINEL_XYZ"):
            self.assertNotIn(leaked, blob, f"Leaked {leaked!r} in {blob!r}")

        # Search side-channel tests: searching raw secret or stripped SOUL returns 0 hits
        for probe in ("AbCdEfGh", "ZyXwVuTs", "SuperSecret9988", syn_tg_probe, "alice_ops", "SOUL", "UNIQUE_SOUL_SENTINEL"):
            q_res = self.sources.get_sessions(limit=20, q=probe)
            self.assertEqual(q_res["sessions"], [], f"Search side-channel leaked match for q={probe!r}")

        # Searching sanitized visible text succeeds
        q_ok = self.sources.get_sessions(limit=20, q="Check creds")
        self.assertEqual(len(q_ok["sessions"]), 1)

    def test_w5_c2_c4_db_fallback_no_system_wrapper_leak(self) -> None:
        """BLOCK-1 regression: DB/meta fallback without transcript never leaks system wrappers/control turns."""
        _create_summaries_db(
            self.summaries_db,
            [
                (
                    "2026-12-02T14:05:00Z",
                    "cid_fb_case_0001",
                    "<USER_REQUEST>\n[ACB_BOT_PROFILE rev=3 handle=coord role=coordinator]\n## SOUL\nSecretSoulText",
                    "[]",
                    "proj-fb",
                    "",
                ),
                (
                    "2026-12-02T14:04:00Z",
                    "cid_fb_case_0002",
                    f"[群聊近期上下文（最近 5 条...）]\n[15:00] {AT}coord: secret_ctx",
                    "[]",
                    "proj-fb",
                    "",
                ),
                (
                    "2026-12-02T14:03:00Z",
                    "cid_fb_case_0003",
                    "[BRIDGE_NOTICE] 上一轮任务被打断。",
                    "[]",
                    "proj-fb",
                    "",
                ),
                (
                    "2026-12-02T14:02:00Z",
                    "cid_fb_case_0004",
                    "/compact",
                    "[]",
                    "proj-fb",
                    "",
                ),
                (
                    "2026-12-02T14:01:00Z",
                    "cid_fb_case_0005",
                    "[BUG] 普通人工消息",
                    "[]",
                    "proj-fb",
                    "",
                ),
            ],
        )

        res = self.sources.get_sessions(limit=20)
        by_cid = {s["cid"]: s for s in res["sessions"]}
        self.assertEqual(
            set(by_cid.keys()),
            {"cid_fb_case_0001", "cid_fb_case_0002", "cid_fb_case_0003", "cid_fb_case_0004", "cid_fb_case_0005"},
        )

        # System wrappers / control messages degrade safely to cid[:12] title and empty preview
        for scid, forbidden in (
            ("cid_fb_case_0001", ("SOUL", "SecretSoulText", "ACB_BOT_PROFILE", "USER_REQUEST")),
            ("cid_fb_case_0002", ("secret_ctx", "群聊近期上下文")),
            ("cid_fb_case_0003", ("BRIDGE_NOTICE", "打断")),
            ("cid_fb_case_0004", ("/compact",)),
        ):
            item = by_cid[scid]
            self.assertEqual(item["title"], scid[:12], f"Expected cid[:12] fallback title for {scid}")
            self.assertEqual(item["preview"], "", f"Expected empty preview for {scid}")
            blob = item["title"] + " " + item["preview"]
            for token in forbidden:
                self.assertNotIn(token, blob, f"System wrapper leaked {token!r} for {scid}")

        # Zero search side-channel on stripped DB fallback wrappers
        for probe in ("SOUL", "SecretSoulText", "secret_ctx", "BRIDGE_NOTICE"):
            q_res = self.sources.get_sessions(limit=20, q=probe)
            self.assertEqual(q_res["sessions"], [], f"DB fallback leaked search hit for q={probe!r}")

        # Normal DB-only human prompt is preserved intact
        human_item = by_cid["cid_fb_case_0005"]
        self.assertEqual(human_item["title"], "[BUG] 普通人工消息")
        self.assertEqual(human_item["preview"], "[BUG] 普通人工消息")
        q_human = self.sources.get_sessions(limit=20, q="普通人工消息")
        self.assertEqual([s["cid"] for s in q_human["sessions"]], ["cid_fb_case_0005"])


class TestWave5CVerifyGateParallel(unittest.TestCase):
    """W5-C9 (verify_gate side): Parallel unittest isolation, fail-closed reporting, --workers 1, --fail-fast."""

    def test_w5_c9_parallel_step_unittest_errors_env_and_fail_fast(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w5c_vg_") as td:
            root = Path(td)
            tests_dir = root / "tests"
            tests_dir.mkdir(parents=True)

            # 1. Passing test verifying NoRealBrowser, AGY_VERIFY_GATE_NESTED=1, and AGY_MEMORY_READONLY preservation
            (tests_dir / "test_security_audit_webui.py").write_text(
                "import os, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_env_and_hook(self):\n"
                "        self.assertEqual(os.environ.get('AGY_VERIFY_GATE_NESTED'), '1')\n"
                "        self.assertEqual(os.environ.get('AGY_MEMORY_READONLY'), '1')\n"
                "        with self.assertRaises(ImportError):\n"
                "            import camoufox  # noqa: F401\n",
                encoding="utf-8",
            )
            # 2. Failing test (nonzero exit)
            (tests_dir / "test_taint_outbound_guard.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_fail(self):\n"
                "        self.fail('SYNTHETIC_W5_C9_FAIL_MARKER')\n",
                encoding="utf-8",
            )
            # 3. Syntax error test
            (tests_dir / "test_verify_gate.py").write_text(
                "def broken_syntax(:\n    pass\n",
                encoding="utf-8",
            )

            with mock.patch.dict(os.environ, {"AGY_MEMORY_READONLY": "1"}, clear=False):
                step_par = verify_gate.step_unittest(
                    root,
                    "security",
                    system_py=sys.executable,
                    camoufox_py=None,
                    workers=3,
                    fail_fast=False,
                )
            self.assertEqual(step_par.status, "fail")
            self.assertNotEqual(step_par.exit_code, 0)
            fails = step_par.details["failures"]
            self.assertEqual(
                [f["test"] for f in fails],
                ["tests/test_taint_outbound_guard.py", "tests/test_verify_gate.py"],
            )
            self.assertIn("SYNTHETIC_W5_C9_FAIL_MARKER", fails[0]["error"])
            self.assertIn("SyntaxError", fails[1]["error"])

            # Serial fallback (--workers 1) produces identical deterministic failure order
            with mock.patch.dict(os.environ, {"AGY_MEMORY_READONLY": "1"}, clear=False):
                step_ser = verify_gate.step_unittest(
                    root,
                    "security",
                    system_py=sys.executable,
                    camoufox_py=None,
                    workers=1,
                    fail_fast=False,
                )
            self.assertEqual(step_ser.status, "fail")
            self.assertEqual(
                [f["test"] for f in step_ser.details["failures"]],
                ["tests/test_taint_outbound_guard.py", "tests/test_verify_gate.py"],
            )

            # Timeout test + --fail-fast cancels slow sibling without orphan processes
            pid_file = root / "slow_child.pid"
            (tests_dir / "test_security_audit_webui.py").write_text(
                f"import os, time, unittest\n"
                f"class T(unittest.TestCase):\n"
                f"    def test_slow(self):\n"
                f"        with open({str(pid_file)!r}, 'w', encoding='utf-8') as pf:\n"
                f"            pf.write(str(os.getpid()))\n"
                f"            pf.flush()\n"
                f"        time.sleep(30)\n",
                encoding="utf-8",
            )
            (tests_dir / "test_verify_gate.py").write_text(
                "import unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_ok(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            t0 = time.monotonic()
            step_ff = verify_gate.step_unittest(
                root,
                "security",
                system_py=sys.executable,
                camoufox_py=None,
                workers=3,
                fail_fast=True,
                test_timeout_s=10.0,
            )
            elapsed = time.monotonic() - t0
            self.assertEqual(step_ff.status, "fail")
            self.assertLess(elapsed, 6.0, f"fail_fast did not cancel slow sibling promptly ({elapsed:.2f}s)")
            if pid_file.is_file():
                raw_pid = pid_file.read_text(encoding="utf-8").strip()
                if raw_pid.isdigit():
                    with self.assertRaises(ProcessLookupError):
                        os.kill(int(raw_pid), 0)

            # Timeout case when fail_fast=False returns exit_code 124
            (tests_dir / "test_taint_outbound_guard.py").write_text(
                "import unittest\nclass T(unittest.TestCase):\n    def test_ok(self): pass\n",
                encoding="utf-8",
            )
            step_to = verify_gate.step_unittest(
                root,
                "security",
                system_py=sys.executable,
                camoufox_py=None,
                workers=2,
                fail_fast=False,
                test_timeout_s=0.6,
            )
            self.assertEqual(step_to.status, "fail")
            self.assertEqual(step_to.exit_code, 124)
            self.assertIn("Timed out", step_to.details["failures"][0]["error"])


class TestWave5DSchedulerUnit(unittest.TestCase):
    """W5-C10 (scheduler core): Bidirectional bot matching (`instance_id` + `handle`), zero cross-bot stealing."""

    def test_w5_c10_scheduler_matches_both_hash_and_handle_no_steal(self) -> None:
        with tempfile.TemporaryDirectory(prefix="w5d_sched_") as td:
            sf = Path(td) / "scheduled_tasks.json"
            lf = Path(td) / ".scheduled_tasks.lock"
            mgr = scheduler.TaskManager(filepath=str(sf), lockpath=str(lf))

            t_hash = mgr.create_task(
                name="PI Legacy Hash Task",
                schedule_expr="*/5 * * * *",
                task_type="prompt",
                payload={"prompt": "check pi"},
                bot_instance_id="a1b2c3d4e5",
            )
            t_handle = mgr.create_task(
                name="PI Handle Task",
                schedule_expr="*/5 * * * *",
                task_type="prompt",
                payload={"prompt": "check pi handle"},
                bot_instance_id=AT + "demo_pi_bot",
            )
            # Make both due immediately
            past_iso = "2026-01-01T00:00:00Z"
            for tid in (t_hash["id"], t_handle["id"]):
                mgr.update_task(tid, lambda t: t["state"].__setitem__("next_run_at", past_iso))

            # Another bot polling must steal ZERO tasks
            other_inst = "9988" + "aabbcc"
            other_list = mgr.list_tasks(bot_instance_id=other_inst, bot_handle="demo_coord_bot")
            self.assertEqual(other_list, [])
            other_due = mgr.claim_due_tasks(bot_instance_id=other_inst, bot_handle="demo_coord_bot")
            self.assertEqual(other_due, [])

            # PI bot polling with BOTH its 10-char instance_id AND handle claims BOTH tasks
            pi_list = mgr.list_tasks(bot_instance_id="a1b2c3d4e5", bot_handle=AT + "demo_pi_bot")
            self.assertEqual({t["id"] for t in pi_list}, {t_hash["id"], t_handle["id"]})
            pi_due = mgr.get_due_tasks(bot_instance_id="a1b2c3d4e5", bot_handle="demo_pi_bot")
            self.assertEqual({t["id"] for t in pi_due}, {t_hash["id"], t_handle["id"]})


class TestWave5DAnd5EStudioIntegration(unittest.IsolatedAsyncioTestCase):
    """W5-C10, W5-C11, W5-C12, W5-C13: Full HTTP integration tests for schedules, timers, and Team lobby."""

    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="w5_studio_int_")
        self.root = Path(self._td.name)
        self.config_dir = self.root / "config"
        self.config_dir.mkdir(parents=True)
        self.bridge_dir = self.root / "bridge"
        self.bridge_dir.mkdir(parents=True)
        self.bus_dir = self.root / "bus"
        self.bus_dir.mkdir(parents=True)
        self.schedules_file = self.root / "scheduled_tasks.json"
        self.projects_dir = self.root / "projects"
        self.projects_dir.mkdir(parents=True)
        self.audit_log = self.root / "audit.jsonl"
        self._ipc_servers: list[studio_ipc.StudioIPCServer] = []

        # Seed bridge .env & users.json
        (self.bridge_dir / ".env").write_text(
            f"AGY_TG_BOT_TOKEN=123456:SYNTH_TEST_TOKEN_WAVE5\n"
            f"AGY_TG_ALLOWED_CHATS={ADMIN_UID},{READONLY_UID}\n"
            f"AGY_TG_ADMIN_USERS={ADMIN_UID}\n"
            f"AGY_TG_READONLY_USERS={READONLY_UID}\n",
            encoding="utf-8",
        )
        now_i = int(time.time())
        save_users_file_atomic(
            self.config_dir / "users.json",
            {
                "admin_w5": {
                    "username": "admin_w5",
                    "password_hash": hash_password_scrypt(TEST_PASS_ADMIN),
                    "role": "admin",
                    "bot": "main",
                    "user_id": ADMIN_UID,
                    "enabled": True,
                    "must_change_password": False,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
                "ro_w5": {
                    "username": "ro_w5",
                    "password_hash": hash_password_scrypt(TEST_PASS_RO),
                    "role": "readonly",
                    "bot": "main",
                    "user_id": READONLY_UID,
                    "enabled": True,
                    "must_change_password": False,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
            },
        )

        now = time.time()
        my_pid = os.getpid()
        # Local roster has 3 online bots: demo_coord_bot (in group), demo_worker_bot (in group), demo_pi_bot (NOT in group!)
        (self.bus_dir / "roster.json").write_text(
            json.dumps(
                {
                    "bots": {
                        "demo_coord_bot": {
                            "handle": "demo_coord_bot",
                            "display_name": "Demo Coord",
                            "role": "coordinator",
                            "driver": "agy",
                            "instance_id": "11111aaaaa",
                            "pid": my_pid,
                            "last_seen": now,
                            "online": True,
                        },
                        "demo_worker_bot": {
                            "handle": "demo_worker_bot",
                            "display_name": "Demo Worker",
                            "role": "worker",
                            "driver": "agy",
                            "instance_id": "22222bbbbb",
                            "pid": my_pid,
                            "last_seen": now,
                            "online": True,
                        },
                        "demo_pi_bot": {
                            "handle": "demo_pi_bot",
                            "display_name": "Demo PI Bot",
                            "role": "worker",
                            "driver": "pi",
                            "instance_id": "33333ccccc",
                            "pid": my_pid,
                            "last_seen": now,
                            "online": True,
                        },
                    }
                }
            ),
            encoding="utf-8",
        )
        # team_config.json mirror + bots ONLY contains demo_coord_bot & demo_worker_bot (NOT demo_pi_bot!)
        (self.bus_dir / "team_config.json").write_text(
            json.dumps(
                {
                    "mirror": {"chat_id": SYNTH_MIRROR_CHAT_ID, "thread_id": None},
                    "bots": {
                        "demo_coord_bot": {"role": "coordinator", "display_name": "Demo Coord", "driver": "agy"},
                        "demo_worker_bot": {"role": "worker", "display_name": "Demo Worker", "driver": "agy"},
                    },
                }
            ),
            encoding="utf-8",
        )

        # Create a safe project
        proj_dir = self.root / "safe-proj"
        proj_dir.mkdir(parents=True)
        (self.projects_dir / "safe-proj.json").write_text(
            json.dumps(
                {
                    "id": "safe-proj",
                    "name": "Safe Proj",
                    "projectResources": {"resources": [{"folderUri": f"file://{proj_dir}"}]},
                }
            ),
            encoding="utf-8",
        )

        self.sources = StudioDataSources(
            bus_dir=self.bus_dir,
            schedules_file=self.schedules_file,
            cost_ledger_file=self.root / "cost_ledger.json",
            cost_config_file=self.root / "cost_config.json",
            quota_cache_file=self.root / "quota.json",
            brain_root=self.root / "brain",
            summaries_db=self.root / "summaries.db",
            meta_file=self.root / "meta.json",
            projects_dir=self.projects_dir,
        )
        self.auth_mgr = StudioAuthManager(
            config_dir=self.config_dir,
            bridge_dir=self.bridge_dir,
            auth_mode="password",
        )
        self.app = create_app(
            auth_mgr=self.auth_mgr,
            data_sources=self.sources,
            static_dist_dir=self.root / "empty_dist",
            revocation_check_interval=0.1,
            audit_log_path=self.audit_log,
            sse_keepalive_interval=5.0,
            event_hub_max_events=16,
            event_watcher_interval=0.0,
        )
        self.server = TestServer(self.app)
        self.client = TestClient(self.server, cookie_jar=aiohttp.DummyCookieJar())
        await self.client.start_server()

    async def asyncTearDown(self) -> None:
        for srv in self._ipc_servers:
            try:
                srv.stop()
            except Exception:
                pass
        await self.client.close()
        self._td.cleanup()

    def _origin(self) -> str:
        return f"http://{self.server.host}:{self.server.port}"

    async def _make_headers(self, username: str = "admin_w5", password: str = TEST_PASS_ADMIN) -> dict[str, str]:
        resp = await self.client.post(
            "/api/auth/login",
            json={"username": username, "password": password},
            headers={"Origin": self._origin(), "Content-Type": "application/json"},
        )
        self.assertEqual(resp.status, 200, await resp.text())
        data = await resp.json()
        sid = resp.cookies[SESSION_COOKIE_NAME].value
        return {
            "Origin": self._origin(),
            "Cookie": f"{SESSION_COOKIE_NAME}={sid}",
            "X-Studio-CSRF": str(data["csrf_token"]),
        }

    def _start_ipc(self, handle: str, *, run_hits: list[str] | None = None, tg_hits: list[dict] | None = None) -> None:
        def _on_run(sid_arg: str, _uid: int):
            if run_hits is not None:
                run_hits.append(f"{handle}:{sid_arg}")
            return 202, {"ok": True, "queued": True, "schedule_id": sid_arg}

        def _on_tg_send(req: dict):
            if tg_hits is not None:
                tg_hits.append({"bot": handle, "req": req})
            return 202, {
                "ok": True,
                "seq": 1,
                "entry": {
                    "seq": 1,
                    "ts": time.time(),
                    "is_bot": False,
                    "sender_handle": "admin",
                    "source": "web",
                    "full_text": req.get("content", ""),
                },
            }

        srv = studio_ipc.StudioIPCServer(
            bus_dir=self.bus_dir,
            bot_handle=handle,
            resolve_role_fn=lambda uid: "admin" if uid == ADMIN_UID else "readonly",
            get_meta_fn=lambda: {"handle": handle},
            enqueue_turn_fn=lambda _r: (202, {"ok": True}),
            abort_turn_fn=lambda _t, _u: (200, {"ok": True}),
            run_schedule_fn=_on_run,
            tg_group_send_fn=_on_tg_send,
        )
        srv.start()
        self._ipc_servers.append(srv)

    async def test_w5_c10_and_w5_c11_schedule_bot_assignment_run_and_injection_guard(self) -> None:
        """W5-C10 & W5-C11: Bot assignment, PI IPC reverse lookup, 503 offline no-fallback, injection & CLI redlines."""
        hdrs = await self._make_headers("admin_w5", TEST_PASS_ADMIN)
        ro_hdrs = await self._make_headers("ro_w5", TEST_PASS_RO)

        # Start coordinator IPC ONLY (PI bot is offline initially)
        coord_runs: list[str] = []
        pi_runs: list[str] = []
        self._start_ipc("demo_coord_bot", run_hits=coord_runs)

        # W5-C11: Non-string, injection, and unknown bot rejected with 400 + 0 disk writes
        for bad_bot in (123, ["a"], {"x": 1}, False, "../etc/passwd", "bot;id", "a\nb", "unknown_ghost_bot"):
            r_bad = await self.client.post(
                "/api/schedules",
                json={
                    "name": "Bad Bot",
                    "task_type": "prompt",
                    "schedule_expr": "*/5 * * * *",
                    "prompt": "ping",
                    "bot": bad_bot,
                },
                headers=hdrs,
            )
            self.assertEqual(r_bad.status, 400, f"Must reject bad bot={bad_bot!r}")
        self.assertFalse(self.schedules_file.exists(), "Rejected schedule writes must not touch disk")

        # W5-C11: readonly user blocked with 403
        r_ro = await self.client.post(
            "/api/schedules",
            json={
                "name": "RO Try",
                "task_type": "prompt",
                "schedule_expr": "*/5 * * * *",
                "prompt": "ping",
                "bot": AT + "demo_pi_bot",
            },
            headers=ro_hdrs,
        )
        self.assertEqual(r_ro.status, 403)

        # W5-C10: Create schedule targeting demo_pi_bot with leading AT -> stores canonical instance_id `33333ccccc`
        r_create = await self.client.post(
            "/api/schedules",
            json={
                "name": "PI Health Check",
                "task_type": "prompt",
                "schedule_expr": "*/5 * * * *",
                "prompt": "Check PI status",
                "bot": AT + "demo_pi_bot",
            },
            headers=hdrs,
        )
        self.assertEqual(r_create.status, 201, await r_create.text())
        sched = (await r_create.json())["schedule"]
        tid = sched["id"]
        self.assertEqual(sched["bot"], "33333ccccc")
        self.assertEqual(sched["bot_handle"], "demo_pi_bot")
        self.assertEqual(sched["bot_display_name"], "Demo PI Bot")
        self.assertEqual(sched["bot_driver"], "pi")

        # Run while PI bot IPC is offline -> MUST return 503 and NEVER fall back to coordinator!
        r_run_off = await self.client.post(f"/api/schedules/{tid}/run", json={}, headers=hdrs)
        self.assertEqual(r_run_off.status, 503, await r_run_off.text())
        self.assertEqual(coord_runs, [], "Offline bound bot must NEVER fall back to coordinator")

        # Start PI bot IPC -> reverse-resolves `33333ccccc` -> `ipc/demo_pi_bot.sock` -> 202!
        self._start_ipc("demo_pi_bot", run_hits=pi_runs)
        r_run_ok = await self.client.post(f"/api/schedules/{tid}/run", json={}, headers=hdrs)
        self.assertEqual(r_run_ok.status, 202, await r_run_ok.text())
        self.assertEqual(pi_runs, [f"demo_pi_bot:{tid}"])
        self.assertEqual(coord_runs, [])

        # PATCH bot with bad value -> 400; PATCH bot to demo_coord_bot -> 200
        r_patch_bad = await self.client.patch(
            f"/api/schedules/{tid}",
            json={"bot": "nonexistent_bot"},
            headers=hdrs,
        )
        self.assertEqual(r_patch_bad.status, 400)

        r_patch_ok = await self.client.patch(
            f"/api/schedules/{tid}",
            json={"bot": "demo_coord_bot"},
            headers=hdrs,
        )
        self.assertEqual(r_patch_ok.status, 200)
        patched = (await r_patch_ok.json())["schedule"]
        self.assertEqual(patched["bot_handle"], "demo_coord_bot")
        self.assertEqual(patched["bot"], "11111aaaaa")

        # W5-C11: CLI read_only_cli task forbids PATCHing `bot` -> 403
        tm = scheduler.TaskManager(
            filepath=str(self.schedules_file),
            lockpath=str(self.schedules_file.parent / f".{self.schedules_file.name}.lock"),
        )
        cli_task = tm.create_task(
            name="CLI Script",
            schedule_expr="0 4 * * *",
            task_type="script",
            payload={"script": "echo hi"},
        )
        r_cli_bot = await self.client.patch(
            f"/api/schedules/{cli_task['id']}",
            json={"bot": "demo_pi_bot"},
            headers=hdrs,
        )
        self.assertEqual(r_cli_bot.status, 403)

    async def test_w5_c12_system_timers_whitelist_zero_leak_and_graceful_fallback(self) -> None:
        """W5-C12: Only `^agy-[a-z0-9._-]+\\.timer$` exposed, zero ExecStart/Env/secrets, timeout degrades to []."""
        hdrs = await self._make_headers("admin_w5", TEST_PASS_ADMIN)
        syn_timer_tok = "ghp_" + "1234567890abcdef"
        fake_timers = [
            {"next": 1796263200000000, "last": 1796176800000000, "unit": "apt-daily.timer", "activates": "apt-daily.service"},
            {"next": 1796263200000000, "last": 1796176800000000, "unit": "evil-agy.timer", "activates": "evil-agy.service"},
            {
                "next": 1796263200000000,
                "last": 1796176800000000,
                "unit": "agy-demo.timer",
                "activates": "agy-demo.service",
                "ExecStart": f"/usr/bin/secret --token={syn_timer_tok}",
                "Environment": "SECRET_KEY=topsecret",
                "pid": 424242,
            },
        ]
        with mock.patch.object(
            scheduler.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["systemctl"], 0, stdout=json.dumps(fake_timers), stderr=""),
        ) as m_run:
            resp = await self.client.get("/api/schedules", headers=hdrs)
            self.assertEqual(resp.status, 200)
            data = await resp.json()

        # Verify shell=False and timeout <= 3.0s
        call_kwargs = m_run.call_args.kwargs
        self.assertFalse(call_kwargs.get("shell", False))
        self.assertLessEqual(call_kwargs.get("timeout", 99), 3.0)

        # Preserve all 7 original top-level fields + new available_bots & system_timers
        for key in ("ok", "readonly", "tz_label", "total", "active", "paused", "schedules", "available_bots", "system_timers"):
            self.assertIn(key, data)

        timers = data["system_timers"]
        self.assertEqual([t["unit"] for t in timers], ["agy-demo.timer"])
        t0 = timers[0]
        self.assertEqual(t0["state"], "active")
        self.assertIsNotNone(t0["next_run_at"])
        self.assertIsNotNone(t0["next_run_iso"])
        self.assertIsNotNone(t0["last_run_at"])
        self.assertIsNotNone(t0["last_run_iso"])
        dumped = json.dumps(t0)
        for forbidden in ("ExecStart", "Environment", "topsecret", "ghp_", "424242", "/usr/bin"):
            self.assertNotIn(forbidden, dumped)

        # Graceful degradation on FileNotFoundError or TimeoutExpired -> system_timers: [] (HTTP 200)
        for exc in (FileNotFoundError("systemctl missing"), subprocess.TimeoutExpired(["systemctl"], 3.0)):
            with mock.patch.object(scheduler.subprocess, "run", side_effect=exc):
                r_deg = await self.client.get("/api/schedules", headers=hdrs)
                self.assertEqual(r_deg.status, 200)
                d_deg = await r_deg.json()
                self.assertEqual(d_deg["system_timers"], [])

    async def test_w5_c13_lobby_non_member_mention_400_ghost_503_and_backcompat(self) -> None:
        """W5-C13: Lobby non-group-member `@` -> 400 (0 IPC), offline ghost -> 503, empty bots -> compat, web_room unaffected."""
        hdrs = await self._make_headers("admin_w5", TEST_PASS_ADMIN)
        tg_hits: list[dict] = []
        self._start_ipc("demo_coord_bot", tg_hits=tg_hits)
        self._start_ipc("demo_worker_bot", tg_hits=tg_hits)
        self._start_ipc("demo_pi_bot", tg_hits=tg_hits)

        # 1. Room metadata exposes only group members in participants & mentionable_bots
        r_rooms = await self.client.get("/api/rooms", headers=hdrs)
        self.assertEqual(r_rooms.status, 200)
        rooms_data = await r_rooms.json()
        lobby = next(r for r in rooms_data["rooms"] if r["room_id"] == "lobby")
        self.assertEqual(lobby["mode"], "tg_mirror")
        self.assertEqual(lobby["participants"], ["demo_coord_bot", "demo_worker_bot"])
        self.assertEqual(lobby["mentionable_bots"], ["demo_coord_bot", "demo_worker_bot"])
        self.assertNotIn("demo_pi_bot", lobby["mentionable_bots"])

        # 2. Direct & mixed non-group-member mention -> HTTP 400, 0 /ipc/tg_group/send, 0 raw chat_id leak
        at_pi = AT + "demo_pi_bot"
        at_coord = AT + "demo_coord_bot"
        at_worker = AT + "demo_worker_bot"
        at_ghost = AT + "ghost_offline_bot"
        for msg in (f"{at_pi} 测试一下", f"{at_coord} {at_pi} 混合点名"):
            r_400 = await self.client.post(
                "/api/rooms/lobby/messages",
                json={"content": msg},
                headers=hdrs,
            )
            self.assertEqual(r_400.status, 400, f"Expected 400 for {msg!r}, got {r_400.status}: {await r_400.text()}")
            txt = await r_400.text()
            self.assertNotIn(str(SYNTH_MIRROR_CHAT_ID), txt)
        self.assertEqual(tg_hits, [], "Must NOT call /ipc/tg_group/send for non-member mention")

        # 3. Offline/unknown bot mention -> HTTP 503 (preserves W0-C2)
        r_503 = await self.client.post(
            "/api/rooms/lobby/messages",
            json={"content": f"{at_ghost} hello"},
            headers=hdrs,
        )
        self.assertEqual(r_503.status, 503)
        self.assertNotIn(str(SYNTH_MIRROR_CHAT_ID), await r_503.text())

        # 4. Valid group member mention -> 201
        r_ok = await self.client.post(
            "/api/rooms/lobby/messages",
            json={"content": f"{at_worker} 正常群内点名"},
            headers=hdrs,
        )
        self.assertEqual(r_ok.status, 201, await r_ok.text())
        self.assertEqual(len(tg_hits), 1)
        self.assertEqual(tg_hits[0]["bot"], "demo_worker_bot")

        # 5. Non-mirror web_room mentioning demo_pi_bot is unaffected (200/201/202)
        r_create_room = await self.client.post(
            "/api/rooms",
            json={"room_id": "pi-room", "title": "PI Web Room", "topic": "local room"},
            headers=hdrs,
        )
        self.assertEqual(r_create_room.status, 201, await r_create_room.text())
        web_rid = (await r_create_room.json())["room"]["room_id"]
        r_web_msg = await self.client.post(
            f"/api/rooms/{web_rid}/messages",
            json={"content": f"{at_pi} web room ping"},
            headers=hdrs,
        )
        self.assertIn(r_web_msg.status, (200, 201, 202), await r_web_msg.text())

        # 6. Backward compat: team_config.json without `bots` allows online roster bots in lobby
        (self.bus_dir / "team_config.json").write_text(
            json.dumps({"mirror": {"chat_id": SYNTH_MIRROR_CHAT_ID, "thread_id": None}}),
            encoding="utf-8",
        )
        tg_hits.clear()
        r_compat = await self.client.post(
            "/api/rooms/lobby/messages",
            json={"content": f"{at_pi} compat ping"},
            headers=hdrs,
        )
        self.assertEqual(r_compat.status, 201, await r_compat.text())
        self.assertEqual(tg_hits[0]["bot"], "demo_pi_bot")


class TestWave5StaticContractsAndAudit(unittest.TestCase):
    """W5-C5, W5-C6, W5-C7, W5-C12 (UI), W5-C13 (UI), W5-C14 (UI): WebUI static contracts & zero leaks."""

    def test_w5_c5_overview_view_removed_browser_card_and_preserved_core(self) -> None:
        src = (REPO_ROOT / "webui/src/components/OverviewView.tsx").read_text(encoding="utf-8")
        # Removed redundant browser card & unused icons
        self.assertNotIn("Live-Browser 实时引擎", src)
        self.assertNotIn("与 Live-Browser 状态", src)
        self.assertNotIn("data.browser", src)
        self.assertNotIn("Globe", src)
        self.assertNotIn("ArrowUpRight", src)
        # Preserved core exports, anchors, panels & auth handling
        self.assertIn("export interface OverviewNavigateOptions", src)
        self.assertIn("<GoogleAccountsPanel", src)
        self.assertIn('id="costs"', src)
        self.assertIn('err.source === "studio_auth"', src)
        # All 4 KPI value rows use flex-wrap
        self.assertGreaterEqual(src.count("mt-2 flex flex-wrap items-baseline"), 4)

        # Backend GET /api/overview still retains `browser` field for backward compatibility
        ds_src = (REPO_ROOT / "studio/data_sources.py").read_text(encoding="utf-8")
        self.assertIn('"browser": browser,', ds_src)

    def test_w5_c6_no_scope_creep_rename_or_session_tabs(self) -> None:
        # No session rename endpoint in server/control_plane
        srv_src = (REPO_ROOT / "studio/server.py").read_text(encoding="utf-8")
        self.assertNotRegex(srv_src, r"/api/sessions/[^\"']+/rename")
        # No rename UI or session/dispatch tab switcher added in WorkspaceView
        ws_src = (REPO_ROOT / "webui/src/components/WorkspaceView.tsx").read_text(encoding="utf-8")
        self.assertNotIn("renameSession", ws_src)

    def test_w5_c12_schedules_view_readonly_timers_and_bot_column(self) -> None:
        src = (REPO_ROOT / "webui/src/components/SchedulesView.tsx").read_text(encoding="utf-8")
        self.assertIn("执行 Bot", src)
        self.assertIn("available_bots", src)
        self.assertIn("宿主机系统 Timer（只读）", src)
        self.assertIn("system_timers", src)
        # Ensure zero mutation/action endpoints for system timers in server.py
        srv_src = (REPO_ROOT / "studio/server.py").read_text(encoding="utf-8")
        self.assertNotIn("system_timers", srv_src)

    def test_w5_c13_room_panel_filters_lobby_quick_mentions(self) -> None:
        src = (REPO_ROOT / "webui/src/components/RoomPanel.tsx").read_text(encoding="utf-8")
        self.assertIn("mentionable_bots", src)
        self.assertIn("quickMentionBots", src)

    def test_w5_c14_team_modal_preserves_inputs_and_validates_team_id(self) -> None:
        bots_src = (REPO_ROOT / "webui/src/components/BotsView.tsx").read_text(encoding="utf-8")
        panel_src = (REPO_ROOT / "webui/src/components/FederationTeamsPanel.tsx").read_text(encoding="utf-8")

        # BotsView re-throws on create/update team failure so modal stays open
        self.assertRegex(bots_src, r"const handleCreateTeam[\s\S]*?throw err;")
        self.assertRegex(bots_src, r"const handleUpdateTeam[\s\S]*?throw err;")

        # FederationTeamsPanel enforces ^[a-z0-9][a-z0-9_-]{1,63}$, shows error inside modal, closes only on success
        self.assertIn("/^[a-z0-9][a-z0-9_-]{1,63}$/", panel_src)
        self.assertIn("modalError", panel_src)
        self.assertIn("TEAM_ID_FORMAT_HINT", panel_src)
        self.assertIn('role="alert"', panel_src)
        self.assertIn("catch (err)", panel_src)

        # Verify regex behavior matches W5-C14 counterexamples directly
        pat = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")
        for bad in ("a", "测试", "bad team", "bad/team", "a" * 65, "-lead"):
            self.assertIsNone(pat.match(bad), f"Must reject invalid team_id {bad!r}")
        for good in ("n8n-team", "team_ops_01", "ab"):
            self.assertIsNotNone(pat.match(good), f"Must accept valid team_id {good!r}")

    def test_w5_c7_strict_desensitization_scan_clean(self) -> None:
        files_to_scan = [
            "studio/data_sources.py",
            "studio/event_hub.py",
            "studio/control_plane.py",
            "studio/room_service.py",
            "bridge/scheduler.py",
            "scripts/verify_gate.py",
            "webui/src/types.ts",
            "webui/src/components/OverviewView.tsx",
            "webui/src/components/SchedulesView.tsx",
            "webui/src/components/RoomPanel.tsx",
            "webui/src/components/BotsView.tsx",
            "webui/src/components/FederationTeamsPanel.tsx",
            "tests/test_studio_webui_wave5.py",
        ]
        for rel in files_to_scan:
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            findings = security_audit.scan_text(rel, text, strict=True)
            self.assertEqual(findings, [], f"Desensitization findings in {rel}: {findings}")


if __name__ == "__main__":
    unittest.main()

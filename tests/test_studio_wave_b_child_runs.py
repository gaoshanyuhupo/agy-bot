#!/usr/bin/env python3
"""Wave B (Prod-Release) Studio tests: child_runs aggregation, redaction, auth & symlink guards (SC7-SC8)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from aiohttp import web
from aiohttp.test_utils import AioHTTPTestCase

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "bridge") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "bridge"))

from studio.chat_service import StudioChatService  # noqa: E402
from studio.data_sources import StudioDataSources  # noqa: E402

GROUP_CHAT_ID = -20100
PARENT_CID = "parent-main-0001"
SWITCHED_CID = "parent-proj-a-01"
ACTIVE_CID = "parent-proj-b-02"
WORKER_RUNNING_CID = "worker-run-00001"
WORKER_DONE_CID = "worker-done-0002"
WORKER_SELFLOOP_CID = "worker-self-0003"
SYNTH_GHP = "gh" + "p_" + "A" * 36
SYNTH_BEARER = "Bea" + "rer " + "tok_" + "B" * 28


def _create_summaries_db(db_path: Path, rows: list[tuple[str, str, str, str, str, str, str, str]]) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS conversation_summaries ("
            "last_modified_time TEXT, "
            "conversation_id TEXT PRIMARY KEY, "
            "preview TEXT, "
            "workspace_uris TEXT, "
            "project_id TEXT, "
            "agent_name TEXT, "
            "source TEXT DEFAULT '', "
            "group_id TEXT DEFAULT '')"
        )
        conn.executemany(
            "INSERT INTO conversation_summaries "
            "(last_modified_time, conversation_id, preview, workspace_uris, project_id, agent_name, source, group_id) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            rows,
        )
        conn.commit()
    finally:
        conn.close()


def _write_transcript(brain_root: Path, cid: str, text: str = "hello world") -> Path:
    logs_dir = brain_root / cid / ".system_generated" / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    target = logs_dir / "transcript.jsonl"
    rec = {"type": "USER_INPUT", "content": text, "timestamp": "2026-12-20T10:00:00Z"}
    target.write_text(json.dumps(rec) + "\n", encoding="utf-8")
    return target


class TestStudioWaveBChildRuns(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="wave_b_studio_")
        self.root = Path(self._td.name)
        self.bus_dir = self.root / "bus"
        self.jobs_dir = self.bus_dir / "jobs"
        self.jobs_dir.mkdir(parents=True)
        self.brain_root = self.root / "brain"
        self.brain_root.mkdir(parents=True)
        self.summaries_db = self.root / "conversation_summaries.db"
        self.meta_file = self.root / "conversation_metadata.json"
        self.projects_dir = self.root / "projects"
        self.projects_dir.mkdir(parents=True)
        self.state_file = self.root / "bridge-state.json"

        self.ws_a = self.root / "ws-a"
        self.ws_b = self.root / "ws-b"
        self.ws_a.mkdir()
        self.ws_b.mkdir()
        for pid, folder in (("projA", self.ws_a), ("projB", self.ws_b)):
            (self.projects_dir / f"{pid}.json").write_text(
                json.dumps({
                    "id": pid,
                    "name": pid,
                    "projectResources": {"resources": [{"folderUri": f"file://{folder}"}]},
                }),
                encoding="utf-8",
            )
        (self.bus_dir / "team_config.json").write_text(
            json.dumps({
                "bots": {"alpha_coord": {"role": "coordinator"}, "beta_worker": {"role": "worker"}},
                "mirror": {"chat_id": GROUP_CHAT_ID},
            }),
            encoding="utf-8",
        )
        self.meta_file.write_text(json.dumps({"conversations": {}}), encoding="utf-8")

        self.ds = StudioDataSources(
            bus_dir=self.bus_dir,
            brain_root=self.brain_root,
            summaries_db=self.summaries_db,
            meta_file=self.meta_file,
            projects_dir=self.projects_dir,
            state_files=[self.state_file],
            title_cache_file=self.root / "titles.json",
        )

    def tearDown(self) -> None:
        self._td.cleanup()

    def _write_job(self, jid: str, doc: dict) -> Path:
        p = self.jobs_dir / f"{jid}.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        return p

    def test_sc7_worker_cids_excluded_and_child_runs_sanitized_bounded(self) -> None:
        """SC7: worker_cid excluded from top-level & total; child_runs allowlisted, redacted, bounded <=20."""
        _create_summaries_db(
            self.summaries_db,
            [
                ("2026-12-20T12:00:00Z", PARENT_CID, "parent task", json.dumps([f"file://{self.ws_a}"]), "projA", "", "tg", str(GROUP_CHAT_ID)),
                ("2026-12-20T11:59:00Z", WORKER_RUNNING_CID, "worker run", json.dumps([f"file://{self.ws_a}"]), "projA", "", "bus", ""),
                ("2026-12-20T11:58:00Z", WORKER_DONE_CID, "worker done", json.dumps([f"file://{self.ws_a}"]), "projA", "", "bus", ""),
            ],
        )
        _write_transcript(self.brain_root, PARENT_CID, "main human question")
        _write_transcript(self.brain_root, WORKER_RUNNING_CID, "internal worker prompt")
        _write_transcript(self.brain_root, WORKER_DONE_CID, "internal worker done")

        # Write 25 child jobs (including running, secret-bearing label/prompt/result, self-loop, symlink)
        self._write_job("job-run-01", {
            "job_id": "job-run-01",
            "parent_cid": PARENT_CID,
            "worker_cid": WORKER_RUNNING_CID,
            "target_bot": "beta_worker",
            "status": "running",
            "project": "projA",
            "label": f"Check {SYNTH_GHP} and {SYNTH_BEARER}",
            "prompt": f"SECRET_PROMPT_{SYNTH_GHP}",
            "result_text": f"SECRET_RESULT_{SYNTH_BEARER}",
            "error": "RAW_ERR_DETAILS",
            "created_at": 1700000500.0,
            "started_at": 1700000501.0,
            "tainted": True,
        })
        self._write_job("job-done-02", {
            "job_id": "job-done-02",
            "parent_cid": PARENT_CID,
            "worker_cid": WORKER_DONE_CID,
            "target_bot": "beta_worker",
            "status": "done",
            "project": "projA",
            "label": "normal label",
            "created_at": 1700000490.0,
            "finished_at": 1700000495.0,
        })
        for i in range(23):
            self._write_job(f"job-extra-{i:02d}", {
                "job_id": f"job-extra-{i:02d}",
                "parent_cid": PARENT_CID,
                "worker_cid": "",
                "target_bot": "beta_worker",
                "status": "weird_status" if i == 0 else "done",
                "project": "projA",
                "label": f"extra-{i:02d}",
                "created_at": 1700000100.0 + i,
            })
        # Self-loop must be dropped
        self._write_job("job-self-loop", {
            "job_id": "job-self-loop",
            "parent_cid": WORKER_SELFLOOP_CID,
            "worker_cid": WORKER_SELFLOOP_CID,
            "target_bot": "beta_worker",
            "status": "done",
            "label": "self loop",
            "created_at": 1700000999.0,
        })
        # Symlink job JSON must be ignored
        outside_job = self.root / "outside_job.json"
        outside_job.write_text(json.dumps({
            "job_id": "job-symlink",
            "parent_cid": PARENT_CID,
            "worker_cid": "worker-sym-99999",
            "target_bot": "beta_worker",
            "status": "done",
            "label": "SYMLINK_LEAK",
            "created_at": 1700000999.0,
        }), encoding="utf-8")
        (self.jobs_dir / "job-symlink.json").symlink_to(outside_job)

        res = self.ds.get_sessions(limit=20, project_id="projA", per_project_limit=5)
        self.assertEqual(res["total"], 1)
        cids = [s["cid"] for s in res["sessions"]]
        self.assertEqual(cids, [PARENT_CID])
        self.assertTrue(self.ds.is_session_excluded(WORKER_RUNNING_CID))
        self.assertTrue(self.ds.is_session_excluded(WORKER_DONE_CID))
        self.assertTrue(self.ds.is_session_excluded(WORKER_SELFLOOP_CID))

        parent_item = res["sessions"][0]
        self.assertEqual(parent_item["child_count"], 25)
        child_runs = parent_item["child_runs"]
        self.assertEqual(len(child_runs), 20)
        # Sorted DESC by updated_at
        self.assertEqual(child_runs[0]["job_id"], "job-run-01")
        self.assertEqual(child_runs[0]["status"], "running")
        self.assertTrue(child_runs[0]["tainted"])
        # Strictly allowlisted keys only; no prompt/result_text/error
        allowed_keys = {"job_id", "bot", "worker_cid", "label", "status", "project_id", "updated_at", "tainted"}
        for cr in child_runs:
            self.assertEqual(set(cr.keys()), allowed_keys)
        # Secrets redacted from label
        self.assertNotIn(SYNTH_GHP, child_runs[0]["label"])
        self.assertNotIn(SYNTH_BEARER, child_runs[0]["label"])
        self.assertNotIn("SYMLINK_LEAK", json.dumps(child_runs))

    def test_sc7_switched_out_project_conversations_keep_project_and_source_badge(self) -> None:
        """SC7: Switched-out CIDs in project_conversations retain project & TG group badge."""
        self.state_file.write_text(
            json.dumps({
                "scopes": {
                    str(GROUP_CHAT_ID): {
                        "conversation_id": ACTIVE_CID,
                        "project": "projB",
                        "project_conversations": {
                            "projA": SWITCHED_CID,
                            "projB": ACTIVE_CID,
                        },
                    }
                }
            }),
            encoding="utf-8",
        )
        _create_summaries_db(
            self.summaries_db,
            [
                ("2026-12-20T12:00:00Z", SWITCHED_CID, "switched A", "", "", "", "", ""),
                ("2026-12-20T12:01:00Z", ACTIVE_CID, "active B", "", "", "", "", ""),
            ],
        )
        _write_transcript(self.brain_root, SWITCHED_CID, "work on projA")
        _write_transcript(self.brain_root, ACTIVE_CID, "work on projB")

        res_a = self.ds.get_sessions(limit=20, project_id="projA")
        self.assertEqual([s["cid"] for s in res_a["sessions"]], [SWITCHED_CID])
        self.assertEqual(res_a["sessions"][0]["project_id"], "projA")
        self.assertEqual(res_a["sessions"][0]["source"], "tg")
        self.assertEqual(res_a["sessions"][0]["source_kind"], "tg_dev_group")

        res_b = self.ds.get_sessions(limit=20, project_id="projB")
        self.assertEqual([s["cid"] for s in res_b["sessions"]], [ACTIVE_CID])
        self.assertEqual(res_b["sessions"][0]["project_id"], "projB")

    def test_sc7_get_session_messages_rejects_symlink_transcript(self) -> None:
        """SC7: get_session_messages uses step-by-step lstat + O_NOFOLLOW rejecting symlinked transcript."""
        _create_summaries_db(
            self.summaries_db,
            [("2026-12-20T12:00:00Z", PARENT_CID, "msg test", "", "projA", "", "tg", str(GROUP_CHAT_ID))],
        )
        secret_file = self.root / "outside_secret.jsonl"
        secret_file.write_text(json.dumps({"type": "USER_INPUT", "content": "SECRET"}) + "\n", encoding="utf-8")
        logs_dir = self.brain_root / PARENT_CID / ".system_generated" / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        (logs_dir / "transcript.jsonl").symlink_to(secret_file)

        sc, payload = self.ds.get_session_messages(PARENT_CID, limit=10)
        self.assertEqual(sc, 404)
        self.assertFalse(payload["ok"])

        # Normal file succeeds
        (logs_dir / "transcript.jsonl").unlink()
        _write_transcript(self.brain_root, PARENT_CID, "safe message")
        sc_ok, payload_ok = self.ds.get_session_messages(PARENT_CID, limit=10)
        self.assertEqual(sc_ok, 200)
        self.assertTrue(payload_ok["ok"])
        self.assertEqual(len(payload_ok["messages"]), 1)

    def test_sc8_webui_no_dangerous_html_and_protected_files_clean(self) -> None:
        """SC8: WorkspaceView uses pure React text rendering and protected files have zero diff."""
        wv = (REPO_ROOT / "webui" / "src" / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")
        self.assertNotIn("dangerouslySetInnerHTML", wv)
        self.assertIn("resolveChildRunStatusMeta", wv)
        self.assertIn("formatChildRunLabel", wv)
        self.assertIn("session-child-runs-toggle", wv)

        proc = subprocess.run(
            [
                "git",
                "diff",
                "--",
                ".agents/skills/google-profile/scripts/google_browser.py",
                ".agents/skills/live-browser/scripts/static/index.html",
                "webui/index.html",
                "webui/demo.html",
            ],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(proc.stdout.strip(), "")


class _FakeAuthMgr:
    def __init__(self, mode: str, config_dir: Path) -> None:
        self.mode = mode
        self.config_dir = config_dir

    def add_revoke_listener(self, cb) -> None:
        return None

    async def authenticate_request(self, request: web.Request):
        if self.mode == "unauth":
            return False, None, "未登录", 401
        if self.mode == "readonly":
            return True, {"user_id": 2002, "role": "readonly"}, "", 200
        return True, {"user_id": 1001, "role": "admin"}, "", 200


class TestStudioWaveBAuthBoundary(AioHTTPTestCase):
    async def get_application(self) -> web.Application:
        self._td = tempfile.TemporaryDirectory(prefix="wave_b_auth_")
        root = Path(self._td.name)
        bus_dir = root / "bus"
        bus_dir.mkdir(parents=True)
        brain_root = root / "brain"
        brain_root.mkdir(parents=True)
        summaries_db = root / "conversation_summaries.db"
        meta_file = root / "conversation_metadata.json"
        meta_file.write_text(json.dumps({"conversations": {}}), encoding="utf-8")
        _create_summaries_db(
            summaries_db,
            [("2026-12-20T12:00:00Z", PARENT_CID, "auth test", "", "", "", "", "")],
        )
        _write_transcript(brain_root, PARENT_CID, "hi")
        self.ds = StudioDataSources(
            bus_dir=bus_dir,
            brain_root=brain_root,
            summaries_db=summaries_db,
            meta_file=meta_file,
            projects_dir=root / "projects",
            state_files=[],
            title_cache_file=root / "titles.json",
        )
        self.auth_mgr = _FakeAuthMgr("unauth", root)
        svc = StudioChatService(auth_mgr=self.auth_mgr, data_sources=self.ds)
        app = web.Application()
        app.router.add_get("/api/sessions", svc.handle_get_sessions)
        app.router.add_get("/api/sessions/{cid}/messages", svc.handle_get_session_messages)
        app.router.add_get("/api/sessions/{cid}/active-turn", svc.handle_get_session_active_turn)
        return app

    async def tearDownAsync(self) -> None:
        await super().tearDownAsync()
        self._td.cleanup()

    async def test_sc7_sessions_endpoints_enforce_401_and_403_readonly(self) -> None:
        """SC7: Unauthenticated -> 401 on all session routes; readonly -> 403 on active-turn."""
        self.auth_mgr.mode = "unauth"
        for path in (
            "/api/sessions",
            f"/api/sessions/{PARENT_CID}/messages",
            f"/api/sessions/{PARENT_CID}/active-turn",
        ):
            resp = await self.client.get(path)
            self.assertEqual(resp.status, 401, path)

        self.auth_mgr.mode = "readonly"
        resp_list = await self.client.get("/api/sessions")
        self.assertEqual(resp_list.status, 200)
        resp_msg = await self.client.get(f"/api/sessions/{PARENT_CID}/messages")
        self.assertEqual(resp_msg.status, 200)
        resp_active = await self.client.get(f"/api/sessions/{PARENT_CID}/active-turn")
        self.assertEqual(resp_active.status, 403)


if __name__ == "__main__":
    unittest.main()

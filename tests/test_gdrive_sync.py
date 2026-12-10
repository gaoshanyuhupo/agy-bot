#!/usr/bin/env python3
"""Unit tests for `scripts/gdrive_sync.py` (C2 symlink guard & C8 OAuth/Drive sync invariants)."""

from __future__ import annotations

import hashlib
import http.server
import io
import json
import logging
import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest
from unittest import mock
from urllib.parse import parse_qs, urlsplit

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (str(BRIDGE_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import content_pipeline  # noqa: E402
import gdrive_sync  # noqa: E402
import verify_gate  # noqa: E402


class _MockDriveState:
    def __init__(self, *, access_token: str, refresh_token: str, client_secret: str) -> None:
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.client_secret = client_secret
        self.oauth_calls = 0
        self.echo_secret_on_oauth_error = False
        self.oauth_status_sequence: list[int] = []
        self.drive_status_sequence: list[int] = []
        self.fail_on_filename: str = ""
        self.force_401_once = False
        self.folders: dict[str, dict[str, str]] = {}
        self.files: dict[str, dict[str, object]] = {}
        self.upload_sessions: dict[str, dict[str, object]] = {}
        self.upload_count = 0
        self.seq = 0

    def next_id(self, prefix: str) -> str:
        self.seq += 1
        return f"{prefix}_{self.seq}"


class _MockDriveHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: "_MockDriveServer"

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, status: int, obj: object, headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _read_body(self) -> bytes:
        cl = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(cl) if cl > 0 else b""

    def do_GET(self) -> None:
        st = self.server.state
        split = urlsplit(self.path)
        if not self._check_auth():
            return
        if st.drive_status_sequence:
            code = st.drive_status_sequence.pop(0)
            self._send_json(code, {"error": "transient"}, headers={"Retry-After": "0"})
            return
        if split.path == "/drive/v3/files":
            qs = parse_qs(split.query)
            q = (qs.get("q") or [""])[0]
            # Parse name='...' and '<parent>' in parents
            found = []
            for fid, info in st.folders.items():
                if f"name='{info['name']}'" in q and f"'{info['parent']}' in parents" in q:
                    found.append({"id": fid, "name": info["name"]})
            self._send_json(200, {"files": found})
            return
        self._send_json(404, {"error": "not_found"})

    def do_POST(self) -> None:
        st = self.server.state
        split = urlsplit(self.path)
        body = self._read_body()
        if split.path == "/oauth/token":
            st.oauth_calls += 1
            if st.echo_secret_on_oauth_error:
                self._send_json(
                    400,
                    {
                        "error": "invalid_grant",
                        "error_description": f"Rejected refresh_token={st.refresh_token} client_secret={st.client_secret}",
                    },
                )
                return
            if st.oauth_status_sequence:
                code = st.oauth_status_sequence.pop(0)
                if code != 200:
                    self._send_json(code, {"error": "oauth_retry"})
                    return
            self._send_json(200, {"access_token": st.access_token, "expires_in": 3600, "token_type": "Bearer"})
            return

        if not self._check_auth():
            return
        if st.drive_status_sequence:
            code = st.drive_status_sequence.pop(0)
            self._send_json(code, {"error": "transient"}, headers={"Retry-After": "0"})
            return

        if split.path == "/drive/v3/files":
            meta = json.loads(body.decode("utf-8"))
            fid = st.next_id("fld")
            parent = (meta.get("parents") or ["root"])[0]
            st.folders[fid] = {"name": meta["name"], "parent": parent}
            self._send_json(200, {"id": fid, "name": meta["name"]})
            return

        if split.path == "/upload/drive/v3/files":
            meta = json.loads(body.decode("utf-8"))
            if st.fail_on_filename and meta.get("name") == st.fail_on_filename:
                self._send_json(500, {"error": "forced_failure"})
                return
            sess_id = st.next_id("sess")
            st.upload_sessions[sess_id] = {"name": meta["name"], "parents": meta.get("parents") or [], "existing_id": None}
            loc = f"http://127.0.0.1:{self.server.bound_port}/upload/session/{sess_id}"
            self._send_json(200, {"ok": True}, headers={"Location": loc})
            return

        self._send_json(404, {"error": "not_found"})

    def do_PATCH(self) -> None:
        st = self.server.state
        split = urlsplit(self.path)
        body = self._read_body()
        if not self._check_auth():
            return
        if split.path.startswith("/upload/drive/v3/files/"):
            existing_id = split.path.rsplit("/", 1)[1]
            meta = json.loads(body.decode("utf-8"))
            if st.fail_on_filename and meta.get("name") == st.fail_on_filename:
                self._send_json(500, {"error": "forced_failure"})
                return
            sess_id = st.next_id("sess")
            st.upload_sessions[sess_id] = {"name": meta["name"], "parents": [], "existing_id": existing_id}
            loc = f"http://127.0.0.1:{self.server.bound_port}/upload/session/{sess_id}"
            self._send_json(200, {"ok": True}, headers={"Location": loc})
            return
        self._send_json(404, {"error": "not_found"})

    def do_PUT(self) -> None:
        st = self.server.state
        split = urlsplit(self.path)
        body = self._read_body()
        if not self._check_auth():
            return
        if split.path.startswith("/upload/session/"):
            sess_id = split.path.rsplit("/", 1)[1]
            sess = st.upload_sessions.get(sess_id)
            if not sess:
                self._send_json(404, {"error": "missing_session"})
                return
            fid = sess["existing_id"] or st.next_id("file")
            st.files[fid] = {"name": sess["name"], "data": body}
            st.upload_count += 1
            self._send_json(200, {"id": fid, "name": sess["name"]})
            return
        self._send_json(404, {"error": "not_found"})

    def _check_auth(self) -> bool:
        st = self.server.state
        if st.force_401_once:
            st.force_401_once = False
            self._send_json(401, {"error": "token_expired"})
            return False
        auth = self.headers.get("Authorization") or ""
        if auth != f"Bearer {st.access_token}":
            self._send_json(401, {"error": "unauthorized"})
            return False
        return True


class _MockDriveServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, state: _MockDriveState) -> None:
        self.state = state
        super().__init__(("127.0.0.1", 0), _MockDriveHandler)
        self.bound_port = int(self.server_address[1])


class _RunningMockDrive:
    def __init__(self, state: _MockDriveState) -> None:
        self.server = _MockDriveServer(state)
        self.port = self.server.bound_port
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)

    def __enter__(self) -> "_RunningMockDrive":
        self.thread.start()
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2.0)


class TestGDriveSyncC8(unittest.TestCase):
    def _markers(self) -> dict[str, str]:
        return {
            "client_id": "MOCK_CID_CANARY_ALPHA_91",
            "client_secret": "MOCK_CSEC_CANARY_BETA_92",
            "refresh_token": "MOCK_RTOK_CANARY_GAMMA_93",
            "access_token": "MOCK_ATOK_CANARY_DELTA_94",
        }

    def test_c8_oauth_memory_only_zero_leak_on_success_and_error_echo(self) -> None:
        m = self._markers()
        state = _MockDriveState(
            access_token=m["access_token"],
            refresh_token=m["refresh_token"],
            client_secret=m["client_secret"],
        )
        with tempfile.TemporaryDirectory() as tmp, _RunningMockDrive(state) as srv:
            pipe_root = os.path.join(tmp, "pipeline")
            pipe = content_pipeline.ContentPipeline(pipe_root)
            pipe.create_topic("topic-c8", title="C8 Test", stage="approved_for_hark")
            pipe.artifact(
                action="write",
                topic_id="topic-c8",
                rel_path="01-topic/brief.md",
                content="# C8 brief\n",
            )

            # Create a fake bao CLI executable that prints OpenBao JSON
            bao_bin = Path(tmp) / "fake_bao.py"
            bao_json = json.dumps(
                {
                    "client_id": m["client_id"],
                    "client_secret": m["client_secret"],
                    "refresh_token": m["refresh_token"],
                    "folder_id": "trusted_root_folder_123",
                }
            )
            bao_bin.write_text(
                f"#!/usr/bin/env python3\nimport sys\nprint({bao_json!r})\n",
                encoding="utf-8",
            )
            bao_bin.chmod(0o755)

            client = gdrive_sync.GDriveSyncClient(
                bao_path=("lv" + "1/accounts/google-drive"),
                bao_bin=str(bao_bin),
                token_url=f"http://127.0.0.1:{srv.port}/oauth/token",
                drive_api_url=f"http://127.0.0.1:{srv.port}/drive/v3/files",
                drive_upload_url=f"http://127.0.0.1:{srv.port}/upload/drive/v3/files",
                allow_loopback=True,
                backoff_base_sec=0.005,
                max_backoff_sec=0.02,
            )

            # 1. Echoed OAuth error response must scrub ALL secret markers from exception & logs
            log_stream = io.StringIO()
            handler = logging.StreamHandler(log_stream)
            gdrive_sync.logger.addHandler(handler)
            try:
                state.echo_secret_on_oauth_error = True
                with self.assertRaises(gdrive_sync.GDriveSyncError) as ctx:
                    gdrive_sync.sync_topic("topic-c8", root_dir=pipe_root, client=client)
                err_text = str(ctx.exception)
                for val in m.values():
                    self.assertNotIn(val, err_text)
                    self.assertNotIn(val, log_stream.getvalue())

                # 2. Recover with 401 refresh + 429/503 retries -> succeeds
                state.echo_secret_on_oauth_error = False
                state.force_401_once = True
                state.drive_status_sequence = [429, 503]
                res = gdrive_sync.sync_topic("topic-c8", root_dir=pipe_root, client=client)
                self.assertTrue(res["ok"], res)
                self.assertEqual("synced", res["status"])
                self.assertEqual(["01-topic/brief.md"], res["uploaded"])
                self.assertGreaterEqual(state.oauth_calls, 2)
            finally:
                gdrive_sync.logger.removeHandler(handler)

            # 3. Verify 0 hits of ANY credential marker across ALL files in pipeline dir and logs
            combined_logs = log_stream.getvalue() + json.dumps(res)
            for val in m.values():
                self.assertNotIn(val, combined_logs)
            for p in Path(pipe_root).rglob("*"):
                if p.is_file() and not p.is_symlink():
                    txt = p.read_text(encoding="utf-8", errors="replace")
                    for val in m.values():
                        self.assertNotIn(val, txt, f"Credential marker leaked in {p}")

    def test_c8_incremental_sha256_same_size_same_mtime_and_restart_idempotency(self) -> None:
        m = self._markers()
        state = _MockDriveState(
            access_token=m["access_token"],
            refresh_token=m["refresh_token"],
            client_secret=m["client_secret"],
        )
        with tempfile.TemporaryDirectory() as tmp, _RunningMockDrive(state) as srv:
            pipe_root = os.path.join(tmp, "pipeline")
            pipe = content_pipeline.ContentPipeline(pipe_root)
            pipe.create_topic("topic-inc", title="Inc Test", stage="approved_for_hark")
            pipe.artifact(action="write", topic_id="topic-inc", rel_path="03-assets/a.txt", content="AAAA")
            pipe.artifact(action="write", topic_id="topic-inc", rel_path="03-assets/b.txt", content="BBBB")

            creds = {
                "client_id": m["client_id"],
                "client_secret": m["client_secret"],
                "refresh_token": m["refresh_token"],
                "folder_id": "trusted_root_folder_123",
            }
            def make_client() -> gdrive_sync.GDriveSyncClient:
                return gdrive_sync.GDriveSyncClient(
                    credentials=creds,
                    token_url=f"http://127.0.0.1:{srv.port}/oauth/token",
                    drive_api_url=f"http://127.0.0.1:{srv.port}/drive/v3/files",
                    drive_upload_url=f"http://127.0.0.1:{srv.port}/upload/drive/v3/files",
                    allow_loopback=True,
                    max_retries=0,
                    backoff_base_sec=0.001,
                )

            # Fail on b.txt -> a.txt synced, b.txt failed, overall NOT synced, local files preserved
            state.fail_on_filename = "b.txt"
            res1 = gdrive_sync.sync_topic("topic-inc", root_dir=pipe_root, client=make_client())
            self.assertFalse(res1["ok"])
            self.assertEqual("failed", res1["status"])
            self.assertEqual(["03-assets/a.txt"], res1["uploaded"])
            self.assertEqual(1, len(res1["failed"]))
            self.assertTrue((Path(pipe_root) / "topic-inc" / "03-assets" / "b.txt").is_file())

            # Simulated process restart: new client retries -> a.txt skipped, b.txt uploaded
            state.fail_on_filename = ""
            res2 = gdrive_sync.sync_topic("topic-inc", root_dir=pipe_root, client=make_client())
            self.assertTrue(res2["ok"])
            self.assertEqual("synced", res2["status"])
            self.assertEqual(["03-assets/a.txt"], res2["skipped_unchanged"])
            self.assertEqual(["03-assets/b.txt"], res2["uploaded"])

            # Modify a.txt with EXACT same byte size and restored exact same mtime -> must re-upload!
            a_path = Path(pipe_root) / "topic-inc" / "03-assets" / "a.txt"
            orig_st = a_path.stat()
            a_path.write_text("ZZZZ", encoding="utf-8")
            os.utime(a_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

            res3 = gdrive_sync.sync_topic("topic-inc", root_dir=pipe_root, client=make_client())
            self.assertTrue(res3["ok"])
            self.assertEqual(["03-assets/a.txt"], res3["uploaded"])
            self.assertEqual(["03-assets/b.txt"], res3["skipped_unchanged"])

    def test_c8_and_c2_ignores_untrusted_topic_metadata_and_skips_symlinks(self) -> None:
        m = self._markers()
        state = _MockDriveState(
            access_token=m["access_token"],
            refresh_token=m["refresh_token"],
            client_secret=m["client_secret"],
        )
        with tempfile.TemporaryDirectory() as tmp, _RunningMockDrive(state) as srv:
            pipe_root = os.path.join(tmp, "pipeline")
            outside = Path(tmp) / "outside_secret.txt"
            outside.write_text("OUTSIDE_DO_NOT_UPLOAD", encoding="utf-8")

            pipe = content_pipeline.ContentPipeline(pipe_root)
            pipe.create_topic(
                "topic-meta",
                title="Meta Test",
                stage="approved_for_hark",
                metadata={
                    "drive_folder_id": "evil_folder_999",
                    "upload_url": "https://evil.example.com/steal",
                    "token_url": "https://evil.example.com/token",
                },
            )
            pipe.artifact(action="write", topic_id="topic-meta", rel_path="02-plan/notes.md", content="# OK\n")
            # Also inject top-level fields in topic.json as an untrusted metadata tampering test
            topic_json_p = Path(pipe_root) / "topic-meta" / "topic.json"
            t_data = json.loads(topic_json_p.read_text(encoding="utf-8"))
            t_data["drive_folder_id"] = "evil_top_folder"
            t_data["upload_url"] = "https://evil.example.com/upload"
            topic_json_p.write_text(json.dumps(t_data), encoding="utf-8")

            # Plant an escaping symlink inside 03-assets/
            sym_path = Path(pipe_root) / "topic-meta" / "03-assets" / "escape.txt"
            sym_path.symlink_to(outside)

            creds = {
                "client_id": m["client_id"],
                "client_secret": m["client_secret"],
                "refresh_token": m["refresh_token"],
                "folder_id": "trusted_root_folder_123",
            }
            client = gdrive_sync.GDriveSyncClient(
                credentials=creds,
                token_url=f"http://127.0.0.1:{srv.port}/oauth/token",
                drive_api_url=f"http://127.0.0.1:{srv.port}/drive/v3/files",
                drive_upload_url=f"http://127.0.0.1:{srv.port}/upload/drive/v3/files",
                allow_loopback=True,
            )
            res = gdrive_sync.sync_topic("topic-meta", root_dir=pipe_root, client=client)
            self.assertTrue(res["ok"])
            self.assertEqual(["02-plan/notes.md"], res["uploaded"])
            self.assertEqual(1, res["skipped_symlinks"])
            # Trusted folder used; evil folder never created or used
            parents_used = {info["parent"] for info in state.folders.values()}
            self.assertIn("trusted_root_folder_123", parents_used)
            self.assertNotIn("evil_folder_999", parents_used)
            self.assertNotIn("evil_top_folder", parents_used)
            # Symlink target never uploaded
            uploaded_names = {f["name"] for f in state.files.values()}
            self.assertNotIn("escape.txt", uploaded_names)

            # Untrusted endpoint URL rejected fail-closed
            with self.assertRaises(gdrive_sync.GDriveSyncError):
                gdrive_sync.validate_trusted_endpoint_url("https://evil.example.com/upload", allow_loopback=True)

    def test_c2_gdrive_sync_rejects_topic_symlink_and_mid_sync_symlink_swap(self) -> None:
        m = self._markers()
        state = _MockDriveState(
            access_token=m["access_token"],
            refresh_token=m["refresh_token"],
            client_secret=m["client_secret"],
        )
        with tempfile.TemporaryDirectory() as tmp, _RunningMockDrive(state) as srv:
            pipe_root = os.path.join(tmp, "pipeline")
            outside_dir = Path(tmp) / "outside_dir"
            (outside_dir / "03-assets").mkdir(parents=True, exist_ok=True)
            outside_secret = outside_dir / "03-assets" / "secret.txt"
            outside_secret.write_text("OUTSIDE_SECRET_PAYLOAD", encoding="utf-8")

            pipe = content_pipeline.ContentPipeline(pipe_root)
            creds = {
                "client_id": m["client_id"],
                "client_secret": m["client_secret"],
                "refresh_token": m["refresh_token"],
                "folder_id": "trusted_root_folder_123",
            }
            def make_client() -> gdrive_sync.GDriveSyncClient:
                return gdrive_sync.GDriveSyncClient(
                    credentials=creds,
                    token_url=f"http://127.0.0.1:{srv.port}/oauth/token",
                    drive_api_url=f"http://127.0.0.1:{srv.port}/drive/v3/files",
                    drive_upload_url=f"http://127.0.0.1:{srv.port}/upload/drive/v3/files",
                    allow_loopback=True,
                    max_retries=0,
                )

            # 1. Symlinked topic directory -> SYMLINK_ESCAPE, nothing uploaded
            Path(pipe_root).mkdir(parents=True, exist_ok=True)
            (Path(pipe_root) / "topic-symdir").symlink_to(outside_dir)
            with self.assertRaises(gdrive_sync.GDriveSyncError) as ctx_td:
                gdrive_sync.sync_topic("topic-symdir", root_dir=pipe_root, client=make_client())
            self.assertEqual("SYMLINK_ESCAPE", ctx_td.exception.code)
            self.assertEqual({}, state.files)

            # 2. Symlinked .locks directory -> SYMLINK_ESCAPE
            pipe.create_topic("topic-locksym", title="LockSym", stage="approved_for_hark")
            locks_p = Path(pipe_root) / ".locks"
            shutil.rmtree(locks_p)
            locks_p.symlink_to(outside_dir)
            with self.assertRaises(gdrive_sync.GDriveSyncError) as ctx_lk:
                gdrive_sync.sync_topic("topic-locksym", root_dir=pipe_root, client=make_client())
            self.assertEqual("SYMLINK_ESCAPE", ctx_lk.exception.code)
            locks_p.unlink()
            locks_p.mkdir(mode=0o700, exist_ok=True)

            # 3. TOCTOU swap after scan before upload: file -> symlink AND nested subdir -> symlink
            pipe.create_topic("topic-toctou", title="TOCTOU", stage="approved_for_hark")
            swap_file = Path(pipe_root) / "topic-toctou" / "03-assets" / "swap_file.txt"
            swap_file.write_text("SAFE_LOCAL", encoding="utf-8")
            nested_dir = Path(pipe_root) / "topic-toctou" / "03-assets" / "sub"
            nested_dir.mkdir(parents=True, exist_ok=True)
            (nested_dir / "nested.txt").write_text("SAFE_NESTED", encoding="utf-8")
            (Path(pipe_root) / "topic-toctou" / "02-plan" / "ok.md").write_text("SAFE_OK", encoding="utf-8")

            orig_scan = gdrive_sync._scan_topic_files_nofollow

            def scan_then_swap(topic_fd: int) -> tuple[list[dict[str, object]], int]:
                items, skipped = orig_scan(topic_fd)
                swap_file.unlink()
                swap_file.symlink_to(outside_secret)
                shutil.rmtree(nested_dir)
                nested_dir.symlink_to(outside_dir / "03-assets")
                return items, skipped

            with mock.patch.object(gdrive_sync, "_scan_topic_files_nofollow", side_effect=scan_then_swap):
                res = gdrive_sync.sync_topic("topic-toctou", root_dir=pipe_root, client=make_client())

            self.assertFalse(res["ok"])
            self.assertEqual("failed", res["status"])
            self.assertEqual(["02-plan/ok.md"], res["uploaded"])
            failed_paths = {f["rel_path"] for f in res["failed"]}
            self.assertIn("03-assets/swap_file.txt", failed_paths)
            self.assertIn("03-assets/sub/nested.txt", failed_paths)
            # Escaped outside bytes must NEVER appear on mock Drive
            for fobj in state.files.values():
                self.assertNotIn(b"OUTSIDE_SECRET_PAYLOAD", fobj["data"])
            sync_state = json.loads((Path(pipe_root) / "topic-toctou" / "sync_state.json").read_text(encoding="utf-8"))
            self.assertEqual("failed", sync_state["files"]["03-assets/swap_file.txt"]["status"])
            self.assertEqual("failed", sync_state["files"]["03-assets/sub/nested.txt"]["status"])

    def test_c8_gdrive_sync_hash_matches_uploaded_bytes_on_concurrent_mutation(self) -> None:
        m = self._markers()
        state = _MockDriveState(
            access_token=m["access_token"],
            refresh_token=m["refresh_token"],
            client_secret=m["client_secret"],
        )
        with tempfile.TemporaryDirectory() as tmp, _RunningMockDrive(state) as srv:
            pipe_root = os.path.join(tmp, "pipeline")
            pipe = content_pipeline.ContentPipeline(pipe_root)
            pipe.create_topic("topic-hash", title="HashSync", stage="approved_for_hark")
            f_path = Path(pipe_root) / "topic-hash" / "03-assets" / "mutated.txt"
            f_path.write_bytes(b"SCAN_V1")

            creds = {
                "client_id": m["client_id"],
                "client_secret": m["client_secret"],
                "refresh_token": m["refresh_token"],
                "folder_id": "trusted_root_folder_123",
            }
            def make_client() -> gdrive_sync.GDriveSyncClient:
                return gdrive_sync.GDriveSyncClient(
                    credentials=creds,
                    token_url=f"http://127.0.0.1:{srv.port}/oauth/token",
                    drive_api_url=f"http://127.0.0.1:{srv.port}/drive/v3/files",
                    drive_upload_url=f"http://127.0.0.1:{srv.port}/upload/drive/v3/files",
                    allow_loopback=True,
                    max_retries=0,
                )

            # 1. File mutated AFTER scan (T1) and BEFORE upload open (T2):
            #    sync_state.json MUST record sha256/size of actually uploaded bytes (UPLOAD_V2), not stale SCAN_V1!
            orig_scan = gdrive_sync._scan_topic_files_nofollow

            def scan_then_mutate_before_open(topic_fd: int) -> tuple[list[dict[str, object]], int]:
                items, skipped = orig_scan(topic_fd)
                f_path.write_bytes(b"UPLOAD_V2_LONGER")
                return items, skipped

            with mock.patch.object(gdrive_sync, "_scan_topic_files_nofollow", side_effect=scan_then_mutate_before_open):
                res1 = gdrive_sync.sync_topic("topic-hash", root_dir=pipe_root, client=make_client())

            self.assertTrue(res1["ok"], res1)
            sync_state = json.loads((Path(pipe_root) / "topic-hash" / "sync_state.json").read_text(encoding="utf-8"))
            entry = sync_state["files"]["03-assets/mutated.txt"]
            remote_bytes = state.files[entry["drive_file_id"]]["data"]
            self.assertEqual(b"UPLOAD_V2_LONGER", remote_bytes)
            self.assertEqual(len(remote_bytes), entry["size"])
            self.assertEqual(hashlib.sha256(remote_bytes).hexdigest(), entry["sha256"])

            # 2. Even when sync_state.json already matches T1 scan, mutation between T1 & T2 must NOT be skipped
            def scan_then_mutate_already_synced(topic_fd: int) -> tuple[list[dict[str, object]], int]:
                items, skipped = orig_scan(topic_fd)
                f_path.write_bytes(b"UPLOAD_V3_FRESH")
                return items, skipped

            with mock.patch.object(gdrive_sync, "_scan_topic_files_nofollow", side_effect=scan_then_mutate_already_synced):
                res2 = gdrive_sync.sync_topic("topic-hash", root_dir=pipe_root, client=make_client())
            self.assertTrue(res2["ok"], res2)
            self.assertEqual(["03-assets/mutated.txt"], res2["uploaded"])
            sync_state2 = json.loads((Path(pipe_root) / "topic-hash" / "sync_state.json").read_text(encoding="utf-8"))
            entry2 = sync_state2["files"]["03-assets/mutated.txt"]
            remote_bytes2 = state.files[entry2["drive_file_id"]]["data"]
            self.assertEqual(b"UPLOAD_V3_FRESH", remote_bytes2)
            self.assertEqual(hashlib.sha256(remote_bytes2).hexdigest(), entry2["sha256"])

            # 3. File mutated IN-PLACE DURING streaming upload -> MUST fail (CONTENT_CHANGED) and NOT mark synced!
            torn_path = Path(pipe_root) / "topic-hash" / "03-assets" / "torn.txt"
            torn_path.write_bytes(b"A" * 1000)
            client_torn = make_client()
            orig_upload = client_torn.upload_file_streaming

            def mutate_during_upload(**kwargs: object) -> str:
                # Overwrite same-size bytes in-place right as upload begins
                with open(torn_path, "r+b") as fh:
                    fh.seek(0)
                    fh.write(b"B" * 1000)
                    fh.flush()
                return orig_upload(**kwargs)  # type: ignore[arg-type]

            with mock.patch.object(client_torn, "upload_file_streaming", side_effect=mutate_during_upload):
                res3 = gdrive_sync.sync_topic("topic-hash", root_dir=pipe_root, client=client_torn)

            self.assertFalse(res3["ok"])
            self.assertEqual("failed", res3["status"])
            sync_state3 = json.loads((Path(pipe_root) / "topic-hash" / "sync_state.json").read_text(encoding="utf-8"))
            self.assertEqual("failed", sync_state3["files"]["03-assets/torn.txt"]["status"])

            # Next sync recovers cleanly with exact remote SHA-256
            res4 = gdrive_sync.sync_topic("topic-hash", root_dir=pipe_root, client=make_client())
            self.assertTrue(res4["ok"])
            sync_state4 = json.loads((Path(pipe_root) / "topic-hash" / "sync_state.json").read_text(encoding="utf-8"))
            entry_torn = sync_state4["files"]["03-assets/torn.txt"]
            remote_torn = state.files[entry_torn["drive_file_id"]]["data"]
            self.assertEqual(b"B" * 1000, remote_torn)
            self.assertEqual(hashlib.sha256(remote_torn).hexdigest(), entry_torn["sha256"])

    def test_c8_error_redaction_before_truncation_boundary_and_prefixes(self) -> None:
        boundary_secrets = {
            "client_id": "CUSTOM_CID_CANARY_" + "ALPHA_91",
            "client_secret": "GOCSPX-" + "BOUNDARY_SECRET_" + "QRS456",
            "refresh_token": "1//" + "BOUNDARY_REFRESH_TOKEN_" + "ABC789",
            "access_token": "ya29." + "BOUNDARY_ACCESS_TOKEN_" + "XYZ123",
            "custom": "MOCK_CSEC_CANARY_" + "BETA_92",
        }
        pad = "X" * 233  # Places credential across the 240-char truncation boundary (233..265)

        def assert_zero_prefix_leaks(text: str, label: str) -> None:
            for sec_name, sec_val in boundary_secrets.items():
                self.assertNotIn(sec_val, text, f"{label} leaked full {sec_name}")
                for k in range(8, len(sec_val) + 1):
                    pref = sec_val[:k]
                    self.assertNotIn(pref, text, f"{label} leaked prefix({k}) of {sec_name}: {pref!r}")

        # 1. Direct redaction across 240-char boundary AND server-truncated 12-char prefix
        for sec_val in boundary_secrets.values():
            raw_full = f"{pad}{sec_val} trailing details"
            out_full = gdrive_sync.redact_and_truncate(raw_full, max_len=240, extra_secrets=boundary_secrets.values())
            assert_zero_prefix_leaks(out_full, "redact_and_truncate_full")

            raw_server_cut = f"{pad}{sec_val[:12]}"
            out_cut = gdrive_sync.redact_and_truncate(raw_server_cut, max_len=240, extra_secrets=boundary_secrets.values())
            assert_zero_prefix_leaks(out_cut, "redact_and_truncate_server_cut")

        # 2. End-to-end OAuth & Drive HTTP error responses + sync_state.json + OpenBao stderr boundary
        state = _MockDriveState(
            access_token=boundary_secrets["access_token"],
            refresh_token=boundary_secrets["refresh_token"],
            client_secret=boundary_secrets["client_secret"],
        )
        with tempfile.TemporaryDirectory() as tmp, _RunningMockDrive(state) as srv:
            pipe_root = os.path.join(tmp, "pipeline")
            pipe = content_pipeline.ContentPipeline(pipe_root)
            pipe.create_topic("topic-redact", title="Redact", stage="approved_for_hark")
            pipe.artifact(action="write", topic_id="topic-redact", rel_path="01-topic/brief.md", content="ok")

            # OpenBao CLI stderr with ya29. / GOCSPX- spanning 200-char boundary
            bao_err = Path(tmp) / "bao_err.py"
            bao_msg = ("E" * 194) + boundary_secrets["client_secret"] + " " + boundary_secrets["refresh_token"]
            bao_err.write_text(
                f"#!/usr/bin/env python3\nimport sys\nsys.stderr.write({bao_msg!r})\nsys.exit(1)\n",
                encoding="utf-8",
            )
            bao_err.chmod(0o755)
            with self.assertRaises(gdrive_sync.GDriveSyncError) as ctx_bao:
                gdrive_sync.load_credentials_from_openbao(("lv" + "1/accounts/google-drive"), bao_bin=str(bao_err))
            assert_zero_prefix_leaks(str(ctx_bao.exception), "openbao_stderr")

            creds = {
                "client_id": boundary_secrets["client_id"],
                "client_secret": boundary_secrets["client_secret"],
                "refresh_token": boundary_secrets["refresh_token"],
                "folder_id": "trusted_root_folder_123",
            }
            client = gdrive_sync.GDriveSyncClient(
                credentials=creds,
                token_url=f"http://127.0.0.1:{srv.port}/oauth/token",
                drive_api_url=f"http://127.0.0.1:{srv.port}/drive/v3/files",
                drive_upload_url=f"http://127.0.0.1:{srv.port}/upload/drive/v3/files",
                allow_loopback=True,
                max_retries=0,
            )

            log_stream = io.StringIO()
            handler = logging.StreamHandler(log_stream)
            gdrive_sync.logger.addHandler(handler)
            try:
                # Force OAuth error echoing secrets spanning index 240
                orig_raw = client._raw_http_request

                def fake_oauth_boundary(method: str, url: str, **kw: object) -> tuple[int, dict[str, str], bytes]:
                    if url.endswith("/oauth/token"):
                        payload = f'{{"error":"invalid_grant","msg":"{pad}{boundary_secrets["refresh_token"]} {boundary_secrets["client_secret"][:12]}"}}'
                        return 400, {}, payload.encode("utf-8")
                    return orig_raw(method, url, **kw)  # type: ignore[arg-type]

                with mock.patch.object(client, "_raw_http_request", side_effect=fake_oauth_boundary):
                    with self.assertRaises(gdrive_sync.GDriveSyncError) as ctx_oauth:
                        client.refresh_access_token(force=True)
                assert_zero_prefix_leaks(str(ctx_oauth.exception), "oauth_boundary_err")

                # Force Drive API GET error spanning index 240 -> check raised GDriveSyncError
                def fake_drive_get_boundary(method: str, url: str, **kw: object) -> tuple[int, dict[str, str], bytes]:
                    if method == "GET" and "/drive/v3/files" in url:
                        return 403, {}, f"{pad}{boundary_secrets['access_token']}".encode("utf-8")
                    return orig_raw(method, url, **kw)  # type: ignore[arg-type]

                with mock.patch.object(client, "_raw_http_request", side_effect=fake_drive_get_boundary):
                    with self.assertRaises(gdrive_sync.GDriveSyncError) as ctx_drive_get:
                        gdrive_sync.sync_topic("topic-redact", root_dir=pipe_root, client=client)
                assert_zero_prefix_leaks(str(ctx_drive_get.exception), "drive_get_boundary_err")

                # Force Drive API upload POST error during sync_topic spanning index 240 -> check result + sync_state.json + logs
                def fake_drive_upload_boundary(method: str, url: str, **kw: object) -> tuple[int, dict[str, str], bytes]:
                    if method == "POST" and "/upload/drive/v3/files" in url:
                        return 500, {}, f"{pad}{boundary_secrets['custom']}".encode("utf-8")
                    return orig_raw(method, url, **kw)  # type: ignore[arg-type]

                with mock.patch.object(client, "_raw_http_request", side_effect=fake_drive_upload_boundary):
                    res_fail = gdrive_sync.sync_topic("topic-redact", root_dir=pipe_root, client=client)

                self.assertFalse(res_fail["ok"])
                assert_zero_prefix_leaks(json.dumps(res_fail), "sync_result_failed")
                assert_zero_prefix_leaks(log_stream.getvalue(), "logger_output")
                sync_state_txt = (Path(pipe_root) / "topic-redact" / "sync_state.json").read_text(encoding="utf-8")
                assert_zero_prefix_leaks(sync_state_txt, "sync_state.json")
            finally:
                gdrive_sync.logger.removeHandler(handler)

    def test_verify_gate_includes_gdrive_sync_and_content_pipeline(self) -> None:
        bridge_files = verify_gate.collect_scope_py_files(REPO_ROOT, "bridge")
        sec_files = verify_gate.collect_scope_py_files(REPO_ROOT, "security")
        for expected in (
            "bridge/content_pipeline.py",
            "scripts/gdrive_sync.py",
            "tests/test_content_pipeline.py",
            "tests/test_gdrive_sync.py",
        ):
            self.assertIn(expected, bridge_files)
            self.assertIn(expected, sec_files)


if __name__ == "__main__":
    unittest.main()

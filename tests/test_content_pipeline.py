#!/usr/bin/env python3
"""Comprehensive security & contract tests for `bridge/content_pipeline.py` and `bridge/federation_hub.py` (C1..C7)."""

from __future__ import annotations

import concurrent.futures
import contextlib
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import bot_bus  # noqa: E402
import content_pipeline  # noqa: E402
import federation_hub as hub  # noqa: E402
import federation_registry as fed  # noqa: E402

_SCRUB_ENV_KEYS = (
    "AGY_UNTRUSTED_SESSION",
    "AGY_MEMORY_READONLY",
    "AGY_TRUST_LEVEL",
    "AGY_MAX_RUNTIME_MODE",
    "AGY_RBAC_ROLE",
    "AGY_BOT_TEAM_ID",
    "AGY_AGENT_ORIGIN",
    "AGY_BOT_BUS_ROLE",
    "AGY_FEDERATION_TOKEN",
    "AGY_CONTENT_PIPELINE_DIR",
)


def _clean_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    base = {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV_KEYS}
    if extra:
        base.update(extra)
    return base


def _valid_storyboard() -> Dict[str, Any]:
    return {
        "title": "Test Video Storyboard",
        "scenes": [
            {
                "id": "s1",
                "narration": "Opening hook narration.",
                "visual_prompt": "Cinematic sunrise over city skyline.",
                "asset_source": "muse",
            },
            {
                "id": "s2",
                "narration": "Core technical walkthrough.",
                "visual_prompt": "Clean dashboard UI zoom.",
                "asset_source": "web",
            },
        ],
        "yt_metadata": {
            "title": "Demo Episode 1",
            "description": "Automated content pipeline demo.",
            "tags": ["ai", "automation"],
        },
    }


class _RunningHub:
    def __init__(self, **kwargs: Any):
        kwargs.setdefault("host", "127.0.0.1")
        kwargs.setdefault("port", 0)
        self.server = hub.FederationHubServer(**kwargs)
        self.port = self.server.bound_port
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.02},
            daemon=True,
        )

    def __enter__(self) -> "_RunningHub":
        self.thread.start()
        return self

    def __exit__(self, *args: Any) -> None:
        self.server.close_hub()
        self.thread.join(timeout=3.0)

    def request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        body: Any = None,
        raw_bytes: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
        conn: Optional[http.client.HTTPConnection] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        own_conn = conn is None
        c = conn or http.client.HTTPConnection("127.0.0.1", self.port, timeout=10.0)
        try:
            hdrs: Dict[str, str] = {"Host": f"127.0.0.1:{self.port}"}
            if token is not None:
                hdrs["Authorization"] = f"Bearer {token}"
            payload = raw_bytes
            if body is not None and payload is None:
                payload = json.dumps(body).encode("utf-8")
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            c.request(method, path, body=payload, headers=hdrs)
            resp = c.getresponse()
            data = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return int(resp.status), resp_hdrs, data
        finally:
            if own_conn:
                c.close()

    def mcp(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        token: Optional[str] = None,
        conn: Optional[http.client.HTTPConnection] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        st, _h, raw = self.request(
            "POST",
            "/hub/mcp",
            token=token,
            body={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}},
            conn=conn,
        )
        return st, json.loads(raw.decode("utf-8"))

    def mcp_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        token: Optional[str] = None,
        conn: Optional[http.client.HTTPConnection] = None,
    ) -> Tuple[int, Dict[str, Any]]:
        return self.mcp(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            token=token,
            conn=conn,
        )


def _seed_agents(bus_dir: str) -> Dict[str, str]:
    owner = fed.make_owner_auth("owner", env=_clean_env())
    fed.register_agent(
        "coord_main",
        kind="agy_local",
        trust_level="local_admin",
        capabilities={"coordinator_peer": True, "host_server_invoke": True, "can_dispatch": True},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "hark_mcp",
        kind="mcp_inbound_only",
        trust_level="remote_untrusted",
        capabilities={
            "coordinator_peer": False,
            "host_server_invoke": False,
            "can_dispatch": False,
            "can_receive": False,
            "content_pipeline": True,
            "allowed_chats": [-1001234567890],
        },
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "peer_trusted",
        kind="hermes_remote",
        endpoint_url="https://peer.example.com",
        trust_level="remote_trusted",
        capabilities={"coordinator_peer": False, "host_server_invoke": False, "can_dispatch": False},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "guest_ro",
        kind="mcp_inbound_only",
        trust_level="readonly_guest",
        capabilities={"coordinator_peer": True, "can_dispatch": True},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "disabled_bot",
        kind="mcp_inbound_only",
        trust_level="remote_trusted",
        enabled=True,
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "revoked_bot",
        kind="mcp_inbound_only",
        trust_level="remote_trusted",
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    tokens = {
        "coord": fed.mint_agent_token("coord_main", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "hark": fed.mint_agent_token("hark_mcp", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "hark_peek": fed.mint_agent_token("hark_mcp", scope="peek", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "peer": fed.mint_agent_token("peer_trusted", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "guest": fed.mint_agent_token("guest_ro", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "disabled": fed.mint_agent_token("disabled_bot", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "revoked": fed.mint_agent_token("revoked_bot", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
    }
    fed.update_agent("disabled_bot", enabled=False, owner_auth=owner, bus_dir=bus_dir, env=_clean_env())
    fed.revoke_agent("revoked_bot", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())
    return tokens


class TestContentPipelineC1ToC7(unittest.TestCase):
    def test_c1_auth_roles_revocation_keepalive_and_hark_no_host(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)
            sync_calls: List[str] = []

            def fake_sync(tid: str, root: str) -> Dict[str, Any]:
                sync_calls.append(tid)
                return {"ok": True, "status": "synced"}

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir, gdrive_sync_fn=fake_sync) as rh:
                rh.server.pipeline.create_topic("topic-c1", title="C1", stage="approved_for_hark")
                rh.server.pipeline.artifact(action="write", topic_id="topic-c1", rel_path="03-assets/seed.md", content="ok")

                all_tools = [
                    ("pipeline_list", {}),
                    ("pipeline_get", {"topic_id": "topic-c1"}),
                    ("pipeline_claim", {"topic_id": "topic-c1"}),
                    (
                        "pipeline_submit_plan",
                        {
                            "topic_id": "topic-c1",
                            "lease_id": "fake",
                            "web_plan_md": "# plan",
                            "yt_storyboard_json": _valid_storyboard(),
                        },
                    ),
                    ("pipeline_artifact", {"action": "read", "topic_id": "topic-c1", "rel_path": "03-assets/seed.md"}),
                ]

                # 1. Invalid / missing / peek / revoked / disabled -> 401 across 5 MCP tools + PUT/GET
                for label, bad_tok in (
                    ("none", None),
                    ("wrong", "agy_fed_wrongtoken1234567890"),
                    ("peek", tokens["hark_peek"]),
                    ("disabled", tokens["disabled"]),
                    ("revoked", tokens["revoked"]),
                ):
                    for tname, targs in all_tools:
                        st, _ = rh.mcp_tool(tname, targs, token=bad_tok)
                        self.assertEqual(401, st, f"{label} on {tname}")
                    st_put, _, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-c1/03-assets/bad.md",
                        token=bad_tok,
                        raw_bytes=b"bad",
                        headers={"Content-Length": "3"},
                    )
                    self.assertEqual(401, st_put, f"{label} PUT")
                    st_get, _, _ = rh.request("GET", "/api/v1/pipeline/assets/topic-c1/03-assets/seed.md", token=bad_tok)
                    self.assertEqual(401, st_get, f"{label} GET")

                # 2. readonly_guest -> invisible in tools/list, 403 (-32003) on direct tools/call & PUT/GET
                st_tl, body_tl = rh.mcp("tools/list", token=tokens["guest"])
                self.assertEqual(200, st_tl)
                guest_tool_names = {t["name"] for t in body_tl["result"]["tools"]}
                for tname, _ in all_tools:
                    self.assertNotIn(tname, guest_tool_names)
                for tname, targs in all_tools:
                    st_tc, body_tc = rh.mcp_tool(tname, targs, token=tokens["guest"])
                    self.assertEqual(403, st_tc)
                    self.assertEqual(-32003, body_tc["error"]["code"])
                st_gput, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-c1/03-assets/guest.md",
                    token=tokens["guest"],
                    raw_bytes=b"guest",
                    headers={"Content-Length": "5"},
                )
                self.assertEqual(403, st_gput)
                st_gget, _, _ = rh.request("GET", "/api/v1/pipeline/assets/topic-c1/03-assets/seed.md", token=tokens["guest"])
                self.assertEqual(403, st_gget)
                self.assertFalse((Path(pipe_dir) / "topic-c1" / "03-assets" / "bad.md").exists())
                self.assertFalse((Path(pipe_dir) / "topic-c1" / "03-assets" / "guest.md").exists())
                self.assertEqual([], sync_calls)

                # 3. hark_mcp gets all 5 pipeline_* tools while keeping host_server_invoke=False and 0 host_* tools
                st_me, _, raw_me = rh.request("GET", "/hub/v1/me", token=tokens["hark"])
                self.assertEqual(200, st_me)
                me_data = json.loads(raw_me.decode("utf-8"))
                self.assertFalse(me_data["host_server_eligible"])
                self.assertTrue(me_data["content_pipeline_eligible"])
                self.assertFalse(me_data["agent"]["capabilities"]["host_server_invoke"])

                st_htl, body_htl = rh.mcp("tools/list", token=tokens["hark"])
                self.assertEqual(200, st_htl)
                hark_tools = {t["name"] for t in body_htl["result"]["tools"]}
                self.assertTrue({t[0] for t in all_tools}.issubset(hark_tools))
                for host_tool in ("host_exec", "host_files", "host_services", "host_invoke_agent"):
                    self.assertNotIn(host_tool, hark_tools)
                    st_hf, body_hf = rh.mcp_tool(host_tool, {}, token=tokens["hark"])
                    self.assertEqual(403, st_hf)
                    self.assertEqual(-32003, body_hf["error"]["code"])

                # 4. Keep-alive connection immediately rejects with 401 after revocation
                conn = http.client.HTTPConnection("127.0.0.1", rh.port, timeout=5.0)
                try:
                    st_ka1, _ = rh.mcp_tool("pipeline_list", {}, token=tokens["peer"], conn=conn)
                    self.assertEqual(200, st_ka1)
                    st_ka_get1, _, _ = rh.request(
                        "GET", "/api/v1/pipeline/assets/topic-c1/03-assets/seed.md", token=tokens["peer"], conn=conn
                    )
                    self.assertEqual(200, st_ka_get1)

                    owner = fed.make_owner_auth("owner", env=_clean_env())
                    fed.revoke_agent("peer_trusted", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())

                    st_ka2, _ = rh.mcp_tool("pipeline_list", {}, token=tokens["peer"], conn=conn)
                    self.assertEqual(401, st_ka2)
                    st_ka_get2, _, _ = rh.request(
                        "GET", "/api/v1/pipeline/assets/topic-c1/03-assets/seed.md", token=tokens["peer"], conn=conn
                    )
                    self.assertEqual(401, st_ka_get2)
                finally:
                    conn.close()

    def test_c2_path_traversal_prefix_bypass_and_control_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                rh.server.pipeline.create_topic("topic-c2", title="C2", stage="approved_for_hark")

                for bad_tid in ("../etc", "topic/sub", "UPPER", "a", "a\\b", "a\x00b", "topic%2e%2e"):
                    st, _ = rh.mcp_tool("pipeline_get", {"topic_id": bad_tid}, token=tokens["hark"])
                    self.assertIn(st, (400, 403), bad_tid)

                bad_paths = (
                    "../secret.txt",
                    "/etc/passwd",
                    "03-assets/../../secret.txt",
                    "03-assets/%2e%2e/secret.txt",
                    "03-assets/%252e%252e/secret.txt",
                    "03-assets\\evil.txt",
                    "03-assets/a\x00b.txt",
                    "03-assets-evil/bypass.txt",
                    "02-plan_bypass/notes.md",
                    "topic.json",
                    "03-assets/topic.json",
                    "03-assets/sync_state.json",
                    "03-assets/assets_manifest.json",
                    "03-assets/.hidden",
                    "03-assets/temp.tmp",
                    "03-assets/file.lock",
                )
                for bp in bad_paths:
                    st_w, _ = rh.mcp_tool(
                        "pipeline_artifact",
                        {"action": "write", "topic_id": "topic-c2", "rel_path": bp, "content": "x"},
                        token=tokens["hark"],
                    )
                    self.assertIn(st_w, (400, 403), f"write {bp}")
                    st_r, _ = rh.mcp_tool(
                        "pipeline_artifact",
                        {"action": "read", "topic_id": "topic-c2", "rel_path": bp},
                        token=tokens["hark"],
                    )
                    self.assertIn(st_r, (400, 403), f"read {bp}")

                # HTTP URL-encoded & double-encoded traversal
                for url_p in (
                    "/api/v1/pipeline/assets/topic-c2/03-assets/%2e%2e/topic.json",
                    "/api/v1/pipeline/assets/topic-c2/03-assets/%252e%252e/topic.json",
                    "/api/v1/pipeline/assets/topic-c2/topic.json",
                    "/api/v1/pipeline/assets/topic-c2/03-assets-evil/x.md",
                    "/api/v1/pipeline/assets/%2e%2e/x/03-assets/x.md",
                ):
                    st_get, _, _ = rh.request("GET", url_p, token=tokens["hark"])
                    self.assertIn(st_get, (400, 403), url_p)
                    st_put, _, _ = rh.request(
                        "PUT", url_p, token=tokens["hark"], raw_bytes=b"abc", headers={"Content-Length": "3"}
                    )
                    self.assertIn(st_put, (400, 403), url_p)

    def test_c2_symlink_escape_and_toctou_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            outside = Path(tmp) / "outside.txt"
            outside.write_text("OUTSIDE_SECRET", encoding="utf-8")
            outside_dir = Path(tmp) / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "leak.md").write_text("LEAK", encoding="utf-8")

            tokens = _seed_agents(bus_dir)
            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                rh.server.pipeline.create_topic("topic-sym", title="Sym", stage="approved_for_hark")
                assets_dir = Path(pipe_dir) / "topic-sym" / "03-assets"
                (assets_dir / "sym_file.md").symlink_to(outside)
                (assets_dir / "sym_dir").symlink_to(outside_dir)

                # Symlink file & dir blocked on read/write/PUT/GET and omitted in list
                st_r, _ = rh.mcp_tool(
                    "pipeline_artifact",
                    {"action": "read", "topic_id": "topic-sym", "rel_path": "03-assets/sym_file.md"},
                    token=tokens["hark"],
                )
                self.assertEqual(403, st_r)
                st_r2, _ = rh.mcp_tool(
                    "pipeline_artifact",
                    {"action": "read", "topic_id": "topic-sym", "rel_path": "03-assets/sym_dir/leak.md"},
                    token=tokens["hark"],
                )
                self.assertEqual(403, st_r2)
                st_w, _ = rh.mcp_tool(
                    "pipeline_artifact",
                    {"action": "write", "topic_id": "topic-sym", "rel_path": "03-assets/sym_file.md", "content": "pwn"},
                    token=tokens["hark"],
                )
                self.assertEqual(403, st_w)
                self.assertEqual("OUTSIDE_SECRET", outside.read_text(encoding="utf-8"))

                st_get, _, _ = rh.request("GET", "/api/v1/pipeline/assets/topic-sym/03-assets/sym_file.md", token=tokens["hark"])
                self.assertEqual(403, st_get)
                st_put, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-sym/03-assets/sym_dir/pwn.md",
                    token=tokens["hark"],
                    raw_bytes=b"pwn",
                    headers={"Content-Length": "3"},
                )
                self.assertEqual(403, st_put)
                self.assertFalse((outside_dir / "pwn.md").exists())

                st_l, body_l = rh.mcp_tool(
                    "pipeline_artifact",
                    {"action": "list", "topic_id": "topic-sym"},
                    token=tokens["hark"],
                )
                self.assertEqual(200, st_l)
                self.assertEqual([], body_l["result"]["structuredContent"]["entries"])

                # TOCTOU simulation: directory swapped to symlink before open_dir_nofollow
                real_sub = assets_dir / "toctou_sub"
                real_sub.mkdir()
                orig_open_dir = content_pipeline._open_dir_nofollow

                def swap_on_toctou(parent_fd: Optional[int], name: str, *, create: bool = False) -> int:
                    if name == "toctou_sub" and real_sub.is_dir() and not real_sub.is_symlink():
                        real_sub.rmdir()
                        real_sub.symlink_to(outside_dir)
                    return orig_open_dir(parent_fd, name, create=create)

                with mock.patch.object(content_pipeline, "_open_dir_nofollow", side_effect=swap_on_toctou):
                    st_t, _ = rh.mcp_tool(
                        "pipeline_artifact",
                        {"action": "write", "topic_id": "topic-sym", "rel_path": "03-assets/toctou_sub/x.md", "content": "x"},
                        token=tokens["hark"],
                    )
                    self.assertEqual(403, st_t)
                self.assertFalse((outside_dir / "x.md").exists())

    def test_c3_concurrent_multiprocess_claim_cas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pipe = content_pipeline.ContentPipeline(tmp)
            pipe.create_topic("topic-mp", title="MP CAS", stage="approved_for_hark")

            worker_code = (
                "import json, sys, time\n"
                f"sys.path.insert(0, {str(BRIDGE_DIR)!r})\n"
                "import content_pipeline\n"
                "pipe = content_pipeline.ContentPipeline(sys.argv[1])\n"
                "actor = sys.argv[2]\n"
                "target_t = float(sys.argv[3])\n"
                "while time.time() < target_t:\n"
                "    time.sleep(0.002)\n"
                "try:\n"
                "    res = pipe.claim_topic('topic-mp', actor_id=actor)\n"
                "    print(json.dumps({'status': 200, 'res': res}))\n"
                "except content_pipeline.PipelineError as exc:\n"
                "    print(json.dumps({'status': exc.http_status, 'code': exc.error_code}))\n"
            )
            start_at = time.time() + 0.25
            p1 = subprocess.Popen(
                [sys.executable, "-c", worker_code, tmp, "actor_a", str(start_at)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            p2 = subprocess.Popen(
                [sys.executable, "-c", worker_code, tmp, "actor_b", str(start_at)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            o1, e1 = p1.communicate(timeout=10)
            o2, e2 = p2.communicate(timeout=10)
            self.assertEqual(0, p1.returncode, e1)
            self.assertEqual(0, p2.returncode, e2)
            r1 = json.loads(o1.strip())
            r2 = json.loads(o2.strip())
            statuses = sorted([r1["status"], r2["status"]])
            self.assertEqual([200, 409], statuses, (r1, r2))

    def test_c3_lease_bounds_expiry_reclaim_and_stale_submit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)
            fake_now = [1_700_000_000.0]

            with mock.patch.object(content_pipeline.time, "time", side_effect=lambda: fake_now[0]):
                with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                    rh.server.pipeline.create_topic("topic-c3", title="C3", stage="approved_for_hark")

                    # Invalid lease_sec values -> 400
                    for bad_lease in (0, -10, True, False, 59, 86401, "1800"):
                        st_bl, _ = rh.mcp_tool(
                            "pipeline_claim",
                            {"topic_id": "topic-c3", "lease_sec": bad_lease},
                            token=tokens["hark"],
                        )
                        self.assertEqual(400, st_bl, repr(bad_lease))

                    # Wrong expected_stage -> 409
                    st_es, _ = rh.mcp_tool(
                        "pipeline_claim",
                        {"topic_id": "topic-c3", "expected_stage": "candidate"},
                        token=tokens["hark"],
                    )
                    self.assertEqual(409, st_es)

                    # Remote MCP cannot grant approved_for_hark / approved_for_publish / published -> 403
                    for forbidden_stage in ("approved_for_hark", "approved_for_publish", "published"):
                        st_fs, _ = rh.mcp_tool(
                            "pipeline_claim",
                            {"topic_id": "topic-c3", "expected_stage": "approved_for_hark", "target_stage": forbidden_stage},
                            token=tokens["hark"],
                        )
                        self.assertEqual(403, st_fs, forbidden_stage)

                    # Artifact write cannot bypass state machine or overwrite canonical plan files
                    st_art_plan, _ = rh.mcp_tool(
                        "pipeline_artifact",
                        {"action": "write", "topic_id": "topic-c3", "rel_path": "02-plan/web-plan.md", "content": "bypass"},
                        token=tokens["hark"],
                    )
                    self.assertEqual(403, st_art_plan)

                    # Actor A (hark) claims for 120s
                    st_a, b_a = rh.mcp_tool(
                        "pipeline_claim",
                        {"topic_id": "topic-c3", "lease_sec": 120},
                        token=tokens["hark"],
                    )
                    self.assertEqual(200, st_a)
                    lease_a = b_a["result"]["structuredContent"]["lease_id"]
                    self.assertEqual(1, b_a["result"]["structuredContent"]["lease_gen"])

                    # While active, B (peer) cannot claim -> 409
                    st_b_early, _ = rh.mcp_tool("pipeline_claim", {"topic_id": "topic-c3"}, token=tokens["peer"])
                    self.assertEqual(409, st_b_early)

                    # Advance past expiry -> B reclaims expired lease (gen=2)
                    fake_now[0] += 121.0
                    st_b, b_b = rh.mcp_tool("pipeline_claim", {"topic_id": "topic-c3", "lease_sec": 300}, token=tokens["peer"])
                    self.assertEqual(200, st_b)
                    lease_b = b_b["result"]["structuredContent"]["lease_id"]
                    self.assertEqual(2, b_b["result"]["structuredContent"]["lease_gen"])
                    self.assertNotEqual(lease_a, lease_b)

                    # Stale A submits with old lease_id -> 409, does not advance or overwrite
                    st_stale, _ = rh.mcp_tool(
                        "pipeline_submit_plan",
                        {
                            "topic_id": "topic-c3",
                            "lease_id": lease_a,
                            "web_plan_md": "# Stale Plan",
                            "yt_storyboard_json": _valid_storyboard(),
                        },
                        token=tokens["hark"],
                    )
                    self.assertEqual(409, st_stale)

                    # Valid B submits -> 200
                    st_ok, b_ok = rh.mcp_tool(
                        "pipeline_submit_plan",
                        {
                            "topic_id": "topic-c3",
                            "lease_id": lease_b,
                            "web_plan_md": "# Fresh Plan B",
                            "yt_storyboard_json": _valid_storyboard(),
                        },
                        token=tokens["peer"],
                    )
                    self.assertEqual(200, st_ok)
                    self.assertEqual("planned", b_ok["result"]["structuredContent"]["stage"])
                    plan_txt = (Path(pipe_dir) / "topic-c3" / "02-plan" / "web-plan.md").read_text(encoding="utf-8")
                    self.assertEqual("# Fresh Plan B", plan_txt)

    def test_c4_plan_schema_validation_and_duplicate_submit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)
            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                rh.server.pipeline.create_topic("topic-c4s", title="C4S", stage="approved_for_hark")
                _, c_res = rh.mcp_tool("pipeline_claim", {"topic_id": "topic-c4s"}, token=tokens["hark"])
                lease_id = c_res["result"]["structuredContent"]["lease_id"]

                bad_storyboards: List[Any] = [
                    "{not valid json",
                    {},
                    {"title": "", "scenes": _valid_storyboard()["scenes"], "yt_metadata": _valid_storyboard()["yt_metadata"]},
                    {"title": "T", "scenes": [], "yt_metadata": _valid_storyboard()["yt_metadata"]},
                    {"title": "T", "scenes": [{"id": "1", "narration": "n", "visual_prompt": "v", "asset_source": "invalid"}], "yt_metadata": _valid_storyboard()["yt_metadata"]},
                    {"title": "T", "scenes": [{"id": "1", "narration": "n"}], "yt_metadata": _valid_storyboard()["yt_metadata"]},
                    {"title": "T", "scenes": _valid_storyboard()["scenes"], "yt_metadata": {"title": "t", "description": "d", "tags": "not-list"}},
                ]
                for idx, bad_sb in enumerate(bad_storyboards):
                    st_bad, _ = rh.mcp_tool(
                        "pipeline_submit_plan",
                        {"topic_id": "topic-c4s", "lease_id": lease_id, "web_plan_md": "# Plan", "yt_storyboard_json": bad_sb},
                        token=tokens["hark"],
                    )
                    self.assertEqual(400, st_bad, f"case {idx}")
                    self.assertEqual("planning_in_progress", rh.server.pipeline.get_topic("topic-c4s")["topic"]["stage"])

                # Oversized web_plan_md -> 413
                st_big, _ = rh.mcp_tool(
                    "pipeline_submit_plan",
                    {
                        "topic_id": "topic-c4s",
                        "lease_id": lease_id,
                        "web_plan_md": "x" * (content_pipeline.MAX_TEXT_ARTIFACT_BYTES + 1),
                        "yt_storyboard_json": _valid_storyboard(),
                    },
                    token=tokens["hark"],
                )
                self.assertEqual(413, st_big)
                self.assertEqual("planning_in_progress", rh.server.pipeline.get_topic("topic-c4s")["topic"]["stage"])

                # Valid submit -> 200, then duplicate submit -> 409
                st_ok, _ = rh.mcp_tool(
                    "pipeline_submit_plan",
                    {"topic_id": "topic-c4s", "lease_id": lease_id, "web_plan_md": "# Valid", "yt_storyboard_json": _valid_storyboard()},
                    token=tokens["hark"],
                )
                self.assertEqual(200, st_ok)
                st_dup, _ = rh.mcp_tool(
                    "pipeline_submit_plan",
                    {"topic_id": "topic-c4s", "lease_id": lease_id, "web_plan_md": "# Duplicate", "yt_storyboard_json": _valid_storyboard()},
                    token=tokens["hark"],
                )
                self.assertEqual(409, st_dup)
                self.assertEqual("# Valid", (Path(pipe_dir) / "topic-c4s" / "02-plan" / "web-plan.md").read_text(encoding="utf-8"))

    def test_c4_crash_safe_atomic_commit_no_half_state(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pipe = content_pipeline.ContentPipeline(tmp)
            pipe.create_topic("topic-crash", title="Crash", stage="approved_for_hark")
            claim = pipe.claim_topic("topic-crash", actor_id="hark_mcp")
            lease_id = claim["lease_id"]

            def crash_after_first() -> None:
                raise RuntimeError("simulated crash before second plan file write")

            with self.assertRaises(RuntimeError):
                pipe.submit_plan(
                    "topic-crash",
                    actor_id="hark_mcp",
                    lease_id=lease_id,
                    web_plan_md="# Plan 1",
                    yt_storyboard_json=_valid_storyboard(),
                    before_second_write_hook=crash_after_first,
                )

            # Stage remains planning_in_progress, no half-committed files or leftover temps
            t_state = pipe.get_topic("topic-crash")["topic"]
            self.assertEqual("planning_in_progress", t_state["stage"])
            plan_dir = Path(tmp) / "topic-crash" / "02-plan"
            self.assertEqual([], list(plan_dir.iterdir()))

            # Also simulate failure after file replacement before topic.json commit
            def crash_before_topic_json() -> None:
                raise SystemExit(1)

            with self.assertRaises(SystemExit):
                pipe.submit_plan(
                    "topic-crash",
                    actor_id="hark_mcp",
                    lease_id=lease_id,
                    web_plan_md="# Plan 1",
                    yt_storyboard_json=_valid_storyboard(),
                    before_topic_commit_hook=crash_before_topic_json,
                )
            t_state2 = pipe.get_topic("topic-crash")["topic"]
            self.assertEqual("planning_in_progress", t_state2["stage"])

            # Recovery submit succeeds cleanly
            ok_res = pipe.submit_plan(
                "topic-crash",
                actor_id="hark_mcp",
                lease_id=lease_id,
                web_plan_md="# Plan Final",
                yt_storyboard_json=_valid_storyboard(),
            )
            self.assertEqual("planned", ok_res["stage"])

    def test_c4_notify_chat_id_auth_and_independent_retry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)
            allowed_chat = -1001234567890
            unauthorized_chat = int("-100" + "9" * 10)
            sync_calls: List[str] = []

            def fake_sync(tid: str, root: str) -> Dict[str, Any]:
                sync_calls.append(tid)
                if len(sync_calls) == 1:
                    raise RuntimeError("transient drive failure")
                return {"ok": True, "status": "synced"}

            with hub._with_bot_bus_dir(bus_dir):
                bot_bus.update_bot_config("coord_main", role="coordinator", specialty="coord")
                bot_bus.set_team_mirror(allowed_chat)
                bot_bus.heartbeat_bot(
                    {"handle": "coord_main", "pid": os.getpid(), "role": "coordinator", "allowed_chats": [allowed_chat]}
                )

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir, gdrive_sync_fn=fake_sync) as rh:
                rh.server.pipeline.create_topic("topic-n", title="Notify", stage="approved_for_hark")
                _, c_res = rh.mcp_tool("pipeline_claim", {"topic_id": "topic-n"}, token=tokens["hark"])
                lease_id = c_res["result"]["structuredContent"]["lease_id"]

                # 1. Unauthorized or malformed notify_chat_id -> 403/400, 0 messages sent, not planned
                for bad_cid, exp_st in ((unauthorized_chat, 403), (12345, 400), (True, 400)):
                    st_n, _ = rh.mcp_tool(
                        "pipeline_submit_plan",
                        {
                            "topic_id": "topic-n",
                            "lease_id": lease_id,
                            "web_plan_md": "# Plan",
                            "yt_storyboard_json": _valid_storyboard(),
                            "notify_chat_id": bad_cid,
                        },
                        token=tokens["hark"],
                    )
                    self.assertEqual(exp_st, st_n)
                    self.assertEqual("planning_in_progress", rh.server.pipeline.get_topic("topic-n")["topic"]["stage"])
                    with hub._with_bot_bus_dir(bus_dir):
                        self.assertEqual([], bot_bus.pop_inbox_packets("coord_main"))

                # 2. Authorized chat where enqueue_broadcast fails -> plan commits, notify explicitly reports failure
                with mock.patch.object(bot_bus, "enqueue_broadcast", side_effect=OSError("bus temporarily locked")):
                    st_ok, b_ok = rh.mcp_tool(
                        "pipeline_submit_plan",
                        {
                            "topic_id": "topic-n",
                            "lease_id": lease_id,
                            "web_plan_md": "# Plan OK",
                            "yt_storyboard_json": _valid_storyboard(),
                            "notify_chat_id": allowed_chat,
                        },
                        token=tokens["hark"],
                    )
                self.assertEqual(200, st_ok)
                rh.server.wait_for_sync_tasks(timeout=3.0)
                sc = b_ok["result"]["structuredContent"]
                self.assertTrue(sc["plan_committed"])
                self.assertEqual("planned", sc["stage"])
                self.assertFalse(sc["notify"]["ok"])
                self.assertEqual("failed", sc["notify"]["status"])
                self.assertTrue(sc["notify"]["retryable"])
                # Background sync failed on first attempt -> recorded as failed
                topic_after_fail = rh.server.pipeline.get_topic("topic-n")["topic"]
                self.assertEqual("failed", topic_after_fail["side_effects"]["sync"]["status"])

                # 3. Independent retry succeeds for BOTH notify and sync
                st_ret, _, raw_ret = rh.request(
                    "POST",
                    "/api/v1/pipeline/topics/topic-n/retry",
                    token=tokens["hark"],
                    body={"sync": True, "notify": True},
                )
                self.assertEqual(200, st_ret, raw_ret)
                rh.server.wait_for_sync_tasks(timeout=3.0)
                ret_data = json.loads(raw_ret.decode("utf-8"))
                self.assertTrue(ret_data["notify"]["ok"])
                self.assertEqual("sent", ret_data["notify"]["status"])
                topic_after_retry = rh.server.pipeline.get_topic("topic-n")["topic"]
                self.assertEqual("synced", topic_after_retry["side_effects"]["sync"]["status"])
                with hub._with_bot_bus_dir(bus_dir):
                    pkts = bot_bus.pop_inbox_packets("coord_main")
                    self.assertEqual(1, len(pkts))
                    self.assertEqual(allowed_chat, pkts[0]["chat_id"])

    def test_c5_text_artifact_boundaries_encoding_limit_and_quota(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pipe = content_pipeline.ContentPipeline(tmp, max_topic_bytes=1_200_000, min_free_bytes=1024)
            pipe.create_topic("topic-c5", title="C5", stage="approved_for_hark")

            # Exact 524,288 bytes with multi-byte UTF-8 ("汉" = 3 bytes)
            exact_text = ("汉" * 1000) + ("a" * (content_pipeline.MAX_TEXT_ARTIFACT_BYTES - 3000))
            self.assertEqual(content_pipeline.MAX_TEXT_ARTIFACT_BYTES, len(exact_text.encode("utf-8")))
            res_ok = pipe.artifact(action="write", topic_id="topic-c5", rel_path="04-web/exact.txt", content=exact_text)
            self.assertEqual(content_pipeline.MAX_TEXT_ARTIFACT_BYTES, res_ok["bytes_written"])
            res_read = pipe.artifact(action="read", topic_id="topic-c5", rel_path="04-web/exact.txt")
            self.assertEqual(exact_text, res_read["content"])

            # 524,289 bytes -> 413, existing file NOT truncated!
            with self.assertRaises(content_pipeline.PipelineError) as ctx_over:
                pipe.artifact(action="write", topic_id="topic-c5", rel_path="04-web/exact.txt", content=exact_text + "b")
            self.assertEqual(413, ctx_over.exception.http_status)
            self.assertEqual(exact_text, pipe.artifact(action="read", topic_id="topic-c5", rel_path="04-web/exact.txt")["content"])

            # Binary / invalid UTF-8 bytes on read -> 400; oversized file on disk -> 413 without full read
            bad_utf8 = Path(tmp) / "topic-c5" / "04-web" / "bad.bin"
            bad_utf8.write_bytes(b"\xff\xfe\x00\x01")
            with self.assertRaises(content_pipeline.PipelineError) as ctx_bin:
                pipe.artifact(action="read", topic_id="topic-c5", rel_path="04-web/bad.bin")
            self.assertEqual(400, ctx_bin.exception.http_status)

            big_file = Path(tmp) / "topic-c5" / "04-web" / "huge.txt"
            big_file.write_bytes(b"z" * (content_pipeline.MAX_TEXT_ARTIFACT_BYTES + 1))
            with self.assertRaises(content_pipeline.PipelineError) as ctx_big_r:
                pipe.artifact(action="read", topic_id="topic-c5", rel_path="04-web/huge.txt")
            self.assertEqual(413, ctx_big_r.exception.http_status)

            # List limit validation & hard cap 500
            for bad_lim in (-1, 0, True, False):
                with self.assertRaises(content_pipeline.PipelineError) as ctx_lim:
                    pipe.artifact(action="list", topic_id="topic-c5", limit=bad_lim)
                self.assertEqual(400, ctx_lim.exception.http_status)

            many_dir = Path(tmp) / "topic-c5" / "05-qa"
            for i in range(505):
                (many_dir / f"f_{i:03d}.txt").write_text("ok", encoding="utf-8")
            list_res = pipe.artifact(action="list", topic_id="topic-c5", rel_path="05-qa", limit=9999)
            self.assertEqual(500, len(list_res["entries"]))
            self.assertEqual(500, list_res["limit"])
            self.assertTrue(list_res["truncated"])

            # Topic storage quota -> 413
            with self.assertRaises(content_pipeline.PipelineError) as ctx_q:
                pipe.artifact(action="write", topic_id="topic-c5", rel_path="04-web/quota_hit.txt", content="x" * 300_000)
            self.assertEqual(413, ctx_q.exception.http_status)

            # Low disk space (fstatvfs mock) -> 507
            fake_stv = mock.Mock(f_bavail=1, f_frsize=512)
            with mock.patch.object(content_pipeline.os, "fstatvfs", return_value=fake_stv):
                with self.assertRaises(content_pipeline.PipelineError) as ctx_df:
                    pipe.artifact(action="write", topic_id="topic-c5", rel_path="04-web/diskfull.txt", content="x" * 2048)
                self.assertEqual(507, ctx_df.exception.http_status)

    def test_c6_streaming_upload_boundaries_framing_disconnect_and_concurrency(self) -> None:
        self.assertEqual(536_870_912, content_pipeline.MAX_STREAM_ASSET_BYTES)
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)

            # 1. Verify default 512 MiB ceiling rejects 536,870,913 immediately without buffering
            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh_default:
                rh_default.server.pipeline.create_topic("topic-c6d", title="C6D", stage="approved_for_hark")
                s = socket.create_connection(("127.0.0.1", rh_default.port), timeout=5.0)
                try:
                    over_limit = 536_870_912 + 1
                    req_hdr = (
                        f"PUT /api/v1/pipeline/assets/topic-c6d/03-assets/big.mp4 HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:{rh_default.port}\r\n"
                        f"Authorization: Bearer {tokens['hark']}\r\n"
                        f"Content-Length: {over_limit}\r\n\r\n"
                    ).encode("ascii")
                    s.sendall(req_hdr)
                    resp_raw = s.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("413", resp_raw.splitlines()[0])
                finally:
                    s.close()

                # And prepare_stream_upload accepts exact 536,870,912 when quota allows
                fake_auth = fed.resolve_actor_authority("hark_mcp", bus_dir=bus_dir, auth_token=tokens["hark"], env=_clean_env())
                prep_512 = rh_default.server.pipeline.prepare_stream_upload(
                    "topic-c6d", "04-video/exact512.mp4", auth=fake_auth, content_length=536_870_912
                )
                rh_default.server.pipeline.abort_stream_upload(prep_512["parent_fd"], prep_512["tmp_name"], prep_512["tmp_fd"])

            # 2. Full streaming chunk & HTTP framing tests with 200,000-byte ceiling (> 64 KiB chunk size)
            with _RunningHub(
                bus_dir=bus_dir,
                pipeline_dir=pipe_dir,
                max_asset_bytes=200_000,
                stream_idle_timeout_sec=0.25,
            ) as rh:
                rh.server.pipeline.create_topic("topic-c6", title="C6", stage="approved_for_hark")

                # Disallowed subdir -> 403; disallowed extension -> 415
                for bad_sub in ("01-topic/a.md", "02-plan/a.md", "04-web/a.md", "05-qa/a.md", "06-release/a.md"):
                    st_sub, _, _ = rh.request(
                        "PUT",
                        f"/api/v1/pipeline/assets/topic-c6/{bad_sub}",
                        token=tokens["hark"],
                        raw_bytes=b"hi",
                        headers={"Content-Length": "2"},
                    )
                    self.assertEqual(403, st_sub, bad_sub)
                for bad_ext in ("03-assets/a.exe", "03-assets/a.sh", "03-assets/a.html", "03-assets/noext"):
                    st_ext, _, _ = rh.request(
                        "PUT",
                        f"/api/v1/pipeline/assets/topic-c6/{bad_ext}",
                        token=tokens["hark"],
                        raw_bytes=b"hi",
                        headers={"Content-Length": "2"},
                    )
                    self.assertEqual(415, st_ext, bad_ext)

                # Exact multi-chunk boundary: 200,000 passes, 200,001 -> 413 & preserves old file
                payload_ok = os.urandom(200_000)
                st_ok, _, raw_ok = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-c6/04-video/render.mp4",
                    token=tokens["hark"],
                    raw_bytes=payload_ok,
                    headers={"Content-Length": str(len(payload_ok))},
                )
                self.assertEqual(200, st_ok, raw_ok)
                ok_json = json.loads(raw_ok.decode("utf-8"))
                self.assertEqual(hashlib.sha256(payload_ok).hexdigest(), ok_json["sha256"])

                st_over, hdrs_over, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-c6/04-video/render.mp4",
                    token=tokens["hark"],
                    raw_bytes=b"x" * 200_001,
                    headers={"Content-Length": "200001"},
                )
                self.assertEqual(413, st_over)
                self.assertEqual("close", hdrs_over.get("connection", "").lower())
                self.assertEqual(payload_ok, (Path(pipe_dir) / "topic-c6" / "04-video" / "render.mp4").read_bytes())

                # Framing errors: missing CL (411), malformed/duplicate CL (400), CL+TE (400), TE alone (400)
                framing_cases = [
                    ("missing_cl", [f"Host: 127.0.0.1:{rh.port}", f"Authorization: Bearer {tokens['hark']}"], ("411",)),
                    ("bad_cl", [f"Host: 127.0.0.1:{rh.port}", f"Authorization: Bearer {tokens['hark']}", "Content-Length: -5"], ("400",)),
                    ("plus_cl", [f"Host: 127.0.0.1:{rh.port}", f"Authorization: Bearer {tokens['hark']}", "Content-Length: +5"], ("400",)),
                    (
                        "dup_cl",
                        [f"Host: 127.0.0.1:{rh.port}", f"Authorization: Bearer {tokens['hark']}", "Content-Length: 5", "Content-Length: 6"],
                        ("400",),
                    ),
                    (
                        "cl_and_te",
                        [
                            f"Host: 127.0.0.1:{rh.port}",
                            f"Authorization: Bearer {tokens['hark']}",
                            "Content-Length: 5",
                            "Transfer-Encoding: chunked",
                        ],
                        ("400",),
                    ),
                    (
                        "te_only",
                        [f"Host: 127.0.0.1:{rh.port}", f"Authorization: Bearer {tokens['hark']}", "Transfer-Encoding: chunked"],
                        ("400",),
                    ),
                ]
                for cname, hdr_lines, expected_codes in framing_cases:
                    s = socket.create_connection(("127.0.0.1", rh.port), timeout=5.0)
                    try:
                        req_str = (
                            "PUT /api/v1/pipeline/assets/topic-c6/03-assets/frame.png HTTP/1.1\r\n"
                            + "\r\n".join(hdr_lines)
                            + "\r\n\r\n"
                        ).encode("ascii")
                        s.sendall(req_str)
                        resp_txt = s.recv(4096).decode("utf-8", errors="replace")
                        self.assertTrue(any(c in resp_txt.splitlines()[0] for c in expected_codes), (cname, resp_txt))
                        self.assertIn("connection: close", resp_txt.lower(), cname)
                    finally:
                        s.close()

                # Mid-stream disconnect -> 400, no .tmp left, old file preserved
                s_disc = socket.create_connection(("127.0.0.1", rh.port), timeout=5.0)
                try:
                    s_disc.sendall(
                        (
                            f"PUT /api/v1/pipeline/assets/topic-c6/04-video/render.mp4 HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{rh.port}\r\n"
                            f"Authorization: Bearer {tokens['hark']}\r\n"
                            f"Content-Length: 50000\r\n\r\n"
                        ).encode("ascii")
                        + b"partial-data"
                    )
                    s_disc.shutdown(socket.SHUT_WR)
                    disc_resp = s_disc.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("400", disc_resp.splitlines()[0])
                finally:
                    s_disc.close()
                self.assertEqual(payload_ok, (Path(pipe_dir) / "topic-c6" / "04-video" / "render.mp4").read_bytes())
                self.assertEqual([], [p.name for p in (Path(pipe_dir) / "topic-c6" / "04-video").glob("*.tmp")])

                # Slow upload timeout -> 408, no .tmp left, old file preserved
                s_slow = socket.create_connection(("127.0.0.1", rh.port), timeout=5.0)
                try:
                    s_slow.sendall(
                        (
                            f"PUT /api/v1/pipeline/assets/topic-c6/04-video/render.mp4 HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{rh.port}\r\n"
                            f"Authorization: Bearer {tokens['hark']}\r\n"
                            f"Content-Length: 50000\r\n\r\n"
                        ).encode("ascii")
                        + b"slow"
                    )
                    slow_resp = s_slow.recv(4096).decode("utf-8", errors="replace")
                    self.assertIn("408", slow_resp.splitlines()[0])
                finally:
                    s_slow.close()
                self.assertEqual(payload_ok, (Path(pipe_dir) / "topic-c6" / "04-video" / "render.mp4").read_bytes())

                # Concurrent overwrites to same path -> manifest sha256 & size MUST match final disk file
                def put_variant(i: int) -> int:
                    blob = (f"variant-{i}-".encode("ascii")) * (1000 + i * 37)
                    st_v, _, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-c6/03-assets/concurrent.bin.json",
                        token=tokens["hark"],
                        raw_bytes=blob,
                        headers={"Content-Length": str(len(blob))},
                    )
                    return st_v

                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    statuses = list(pool.map(put_variant, range(12)))
                self.assertTrue(all(s == 200 for s in statuses), statuses)
                final_bytes = (Path(pipe_dir) / "topic-c6" / "03-assets" / "concurrent.bin.json").read_bytes()
                manifest = json.loads((Path(pipe_dir) / "topic-c6" / "assets_manifest.json").read_text(encoding="utf-8"))
                entry = manifest["assets"]["03-assets/concurrent.bin.json"]
                self.assertEqual(len(final_bytes), entry["size"])
                self.assertEqual(hashlib.sha256(final_bytes).hexdigest(), entry["sha256"])

    def test_c7_download_visibility_headers_and_concurrent_replace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                # 1. Topic restricted to allowed_agents=["coord_main"] -> peer_trusted / hark_mcp get 403 consistently
                rh.server.pipeline.create_topic(
                    "topic-priv",
                    title="Restricted",
                    stage="approved_for_hark",
                    allowed_agents=["coord_main"],
                )
                rh.server.pipeline.artifact(action="write", topic_id="topic-priv", rel_path="03-assets/doc.md", content="# Secret")

                st_l, b_l = rh.mcp_tool("pipeline_list", {}, token=tokens["hark"])
                self.assertEqual(200, st_l)
                self.assertEqual([], b_l["result"]["structuredContent"]["topics"])
                self.assertEqual(403, rh.mcp_tool("pipeline_get", {"topic_id": "topic-priv"}, token=tokens["hark"])[0])
                self.assertEqual(
                    403,
                    rh.mcp_tool("pipeline_artifact", {"action": "read", "topic_id": "topic-priv", "rel_path": "03-assets/doc.md"}, token=tokens["hark"])[0],
                )
                self.assertEqual(403, rh.request("GET", "/api/v1/pipeline/assets/topic-priv/03-assets/doc.md", token=tokens["hark"])[0])
                self.assertEqual(
                    403,
                    rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-priv/03-assets/doc.md",
                        token=tokens["hark"],
                        raw_bytes=b"x",
                        headers={"Content-Length": "1"},
                    )[0],
                )

                # 2. Shared topic download hardening headers + no host path leaks
                rh.server.pipeline.create_topic("topic-pub", title="Shared", stage="approved_for_hark")
                xss_md = b"<script>alert(1)</script>\n"
                st_up, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-pub/03-assets/note.md",
                    token=tokens["hark"],
                    raw_bytes=xss_md,
                    headers={"Content-Length": str(len(xss_md))},
                )
                self.assertEqual(200, st_up)

                st_dl, hdrs_dl, body_dl = rh.request(
                    "GET", "/api/v1/pipeline/assets/topic-pub/03-assets/note.md", token=tokens["peer"]
                )
                self.assertEqual(200, st_dl)
                self.assertEqual(xss_md, body_dl)
                self.assertEqual("application/octet-stream", hdrs_dl.get("content-type"))
                self.assertEqual("nosniff", hdrs_dl.get("x-content-type-options"))
                self.assertEqual("no-store", hdrs_dl.get("cache-control"))
                self.assertIn("attachment", hdrs_dl.get("content-disposition", ""))
                self.assertIn("sandbox", hdrs_dl.get("content-security-policy", ""))

                # Missing / temp / control files -> 404/403 with zero host absolute paths
                for bad_dl in (
                    "/api/v1/pipeline/assets/topic-pub/03-assets/missing.md",
                    "/api/v1/pipeline/assets/topic-pub/03-assets/x.tmp",
                    "/api/v1/pipeline/assets/topic-pub/topic.json",
                    "/api/v1/pipeline/assets/topic-pub/assets_manifest.json",
                    "/api/v1/pipeline/assets/topic-pub/sync_state.json",
                ):
                    st_m, _, raw_m = rh.request("GET", bad_dl, token=tokens["hark"])
                    self.assertIn(st_m, (403, 404), bad_dl)
                    self.assertNotIn(tmp, raw_m.decode("utf-8", errors="replace"))

                # 3. Atomic PUT replacement on disk after fd is opened does not corrupt in-flight download
                big_v1 = b"V1" * 100_000
                big_v2 = b"V2" * 100_000
                target_p = Path(pipe_dir) / "topic-pub" / "03-assets" / "swap.mp4"
                target_p.write_bytes(big_v1)
                dl_info = rh.server.pipeline.open_stream_download(
                    "topic-pub",
                    "03-assets/swap.mp4",
                    auth=fed.resolve_actor_authority("hark_mcp", bus_dir=bus_dir, auth_token=tokens["hark"], env=_clean_env()),
                )
                try:
                    st_rep, _, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-pub/03-assets/swap.mp4",
                        token=tokens["hark"],
                        raw_bytes=big_v2,
                        headers={"Content-Length": str(len(big_v2))},
                    )
                    self.assertEqual(200, st_rep)
                    chunks = []
                    rem = dl_info["size"]
                    while rem > 0:
                        c = os.read(dl_info["fd"], min(65536, rem))
                        if not c:
                            break
                        chunks.append(c)
                        rem -= len(c)
                    self.assertEqual(big_v1, b"".join(chunks))
                finally:
                    os.close(dl_info["fd"])

    def test_cli_subcommands_create_approve_list_get_set_stage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc1 = content_pipeline.main(["--root-dir", tmp, "create-topic", "topic-cli", "--title", "CLI"])
                rc2 = content_pipeline.main(["--root-dir", tmp, "approve-for-hark", "topic-cli"])
            self.assertEqual(0, rc1)
            self.assertEqual(0, rc2)
            pipe = content_pipeline.ContentPipeline(tmp)
            self.assertEqual("approved_for_hark", pipe.get_topic("topic-cli")["topic"]["stage"])

    def test_c1_streaming_put_and_get_midstream_revocation_aborts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            owner = fed.make_owner_auth("owner", env=_clean_env())
            _seed_agents(bus_dir)
            tok_put_mid = fed.mint_agent_token("hark_mcp", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"]
            tok_put_commit = fed.mint_agent_token("peer_trusted", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"]

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                rh.server.pipeline.create_topic("topic-rev", title="RevokeStream", stage="approved_for_hark")
                orig_bytes = b"ORIGINAL_COMMITTED_ASSET"
                st_init, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-rev/03-assets/target.mp4",
                    token=tok_put_mid,
                    raw_bytes=orig_bytes,
                    headers={"Content-Length": str(len(orig_bytes))},
                )
                self.assertEqual(200, st_init)
                orig_sha = hashlib.sha256(orig_bytes).hexdigest()

                # 1. Mid-stream PUT revocation: send chunk 1, wait until .tmp appears, revoke agent, send chunk 2 -> 401 + close + cleanup
                total_len = 131072
                s_put = socket.create_connection(("127.0.0.1", rh.port), timeout=5.0)
                try:
                    s_put.sendall(
                        (
                            f"PUT /api/v1/pipeline/assets/topic-rev/03-assets/target.mp4 HTTP/1.1\r\n"
                            f"Host: 127.0.0.1:{rh.port}\r\n"
                            f"Authorization: Bearer {tok_put_mid}\r\n"
                            f"Content-Length: {total_len}\r\n\r\n"
                        ).encode("ascii")
                        + (b"A" * 65536)
                    )
                    assets_dir = Path(pipe_dir) / "topic-rev" / "03-assets"
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline:
                        if list(assets_dir.glob(".*.tmp")):
                            break
                        time.sleep(0.01)
                    self.assertTrue(list(assets_dir.glob(".*.tmp")), "expected temp upload file before revocation")

                    fed.revoke_agent("hark_mcp", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())
                    try:
                        s_put.sendall(b"B" * 65536)
                    except OSError:
                        pass
                    resp_raw = b""
                    while True:
                        part = s_put.recv(4096)
                        if not part:
                            break
                        resp_raw += part
                    resp_txt = resp_raw.decode("utf-8", errors="replace")
                    self.assertIn("401", resp_txt.splitlines()[0])
                    self.assertIn("connection: close", resp_txt.lower())
                finally:
                    s_put.close()

                self.assertEqual([], [p.name for p in (Path(pipe_dir) / "topic-rev" / "03-assets").glob("*.tmp")])
                self.assertEqual(orig_bytes, (Path(pipe_dir) / "topic-rev" / "03-assets" / "target.mp4").read_bytes())
                manifest = json.loads((Path(pipe_dir) / "topic-rev" / "assets_manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(orig_sha, manifest["assets"]["03-assets/target.mp4"]["sha256"])

                # 2. Pre-commit PUT revocation right inside commit_stream_upload boundary -> 401 + cleanup
                orig_commit = rh.server.pipeline.commit_stream_upload

                def revoke_then_commit(**kwargs: Any) -> Dict[str, Any]:
                    fed.revoke_agent("peer_trusted", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())
                    return orig_commit(**kwargs)

                with mock.patch.object(rh.server.pipeline, "commit_stream_upload", side_effect=revoke_then_commit):
                    st_pc, hdrs_pc, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-rev/03-assets/target.mp4",
                        token=tok_put_commit,
                        raw_bytes=b"SHOULD_NOT_COMMIT",
                        headers={"Content-Length": "17"},
                    )
                self.assertEqual(401, st_pc)
                self.assertEqual("close", hdrs_pc.get("connection", "").lower())
                self.assertEqual([], [p.name for p in (Path(pipe_dir) / "topic-rev" / "03-assets").glob("*.tmp")])
                self.assertEqual(orig_bytes, (Path(pipe_dir) / "topic-rev" / "03-assets" / "target.mp4").read_bytes())
                manifest2 = json.loads((Path(pipe_dir) / "topic-rev" / "assets_manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(orig_sha, manifest2["assets"]["03-assets/target.mp4"]["sha256"])

                # 3. Mid-stream GET revocation: abort transfer after chunk 1 and close connection
                fed.register_agent(
                    "dl_bot",
                    kind="mcp_inbound_only",
                    trust_level="remote_trusted",
                    owner_auth=owner,
                    bus_dir=bus_dir,
                    env=_clean_env(),
                )
                tok_dl = fed.mint_agent_token("dl_bot", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"]
                big_asset = b"Z" * 262144  # 4 chunks of 64 KiB
                (Path(pipe_dir) / "topic-rev" / "03-assets" / "bigdl.mp4").write_bytes(big_asset)

                reval_calls = 0
                orig_verify = fed.verify_agent_token

                def verify_and_revoke_on_second_get(raw_tok: Any, **kw: Any) -> Any:
                    nonlocal reval_calls
                    if raw_tok == tok_dl:
                        reval_calls += 1
                        # Calls 1-2: _authenticate (verify + resolve_actor_authority)
                        # Calls 3-4: chunk 0 revalidation
                        # Call 5: chunk 1 revalidation (after chunk 0 sent) -> revoke mid-stream!
                        if reval_calls == 5:
                            fed.revoke_agent("dl_bot", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())
                    return orig_verify(raw_tok, **kw)

                with mock.patch.object(fed, "verify_agent_token", side_effect=verify_and_revoke_on_second_get):
                    conn = http.client.HTTPConnection("127.0.0.1", rh.port, timeout=5.0)
                    try:
                        conn.request(
                            "GET",
                            "/api/v1/pipeline/assets/topic-rev/03-assets/bigdl.mp4",
                            headers={"Host": f"127.0.0.1:{rh.port}", "Authorization": f"Bearer {tok_dl}"},
                        )
                        resp = conn.getresponse()
                        self.assertEqual(200, resp.status)
                        with self.assertRaises(http.client.IncompleteRead) as ctx_inc:
                            resp.read()
                        self.assertLess(len(ctx_inc.exception.partial), len(big_asset))
                        self.assertEqual(65536, len(ctx_inc.exception.partial))
                        self.assertTrue(resp.isclosed())
                    finally:
                        conn.close()

    def test_c3_claim_topic_stage_transition_allowlist_blocks_bypass(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)
            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                for stg in content_pipeline.STAGES:
                    if stg == "planned":
                        rh.server.pipeline.create_topic("t-planned", title="planned", stage="approved_for_hark")
                        c_res = rh.server.pipeline.claim_topic("t-planned", actor_id="hark_mcp")
                        rh.server.pipeline.submit_plan(
                            "t-planned",
                            actor_id="hark_mcp",
                            lease_id=c_res["lease_id"],
                            web_plan_md="# Plan",
                            yt_storyboard_json=_valid_storyboard(),
                        )
                    else:
                        rh.server.pipeline.create_topic(f"t-{stg}", title=stg, stage=stg)

                # Bypass attempt from candidate -> planning_in_progress / producing must be rejected (403)
                for tgt in ("planning_in_progress", "producing"):
                    st_cand, body_cand = rh.mcp_tool(
                        "pipeline_claim",
                        {"topic_id": "t-candidate", "expected_stage": "candidate", "target_stage": tgt},
                        token=tokens["hark"],
                    )
                    self.assertEqual(403, st_cand, (tgt, body_cand))
                    self.assertEqual("candidate", rh.server.pipeline.get_topic("t-candidate")["topic"]["stage"])

                # Skipping planning (approved_for_hark -> producing) and backwards/post-prod claims must be rejected (403)
                illegal_same_expected = [
                    ("approved_for_hark", "producing"),
                    ("planned", "planning_in_progress"),
                    ("qa", "planning_in_progress"),
                    ("qa", "producing"),
                    ("awaiting_publish_approval", "producing"),
                    ("approved_for_publish", "producing"),
                    ("published", "producing"),
                ]
                for src, tgt in illegal_same_expected:
                    st_ill, body_ill = rh.mcp_tool(
                        "pipeline_claim",
                        {"topic_id": f"t-{src}", "expected_stage": src, "target_stage": tgt},
                        token=tokens["hark"],
                    )
                    self.assertEqual(403, st_ill, (src, tgt, body_ill))
                    self.assertEqual(src, rh.server.pipeline.get_topic(f"t-{src}")["topic"]["stage"])

                # Non-claim target stages (valid STAGES) -> 403 STAGE_FORBIDDEN
                for non_claim in (
                    "candidate",
                    "approved_for_hark",
                    "planned",
                    "qa",
                    "awaiting_publish_approval",
                    "approved_for_publish",
                    "published",
                ):
                    st_nc, _ = rh.mcp_tool(
                        "pipeline_claim",
                        {"topic_id": "t-approved_for_hark", "expected_stage": "approved_for_hark", "target_stage": non_claim},
                        token=tokens["hark"],
                    )
                    self.assertEqual(403, st_nc, non_claim)

                # Unknown/external stage names -> 400 INVALID_STAGE
                for unk in ("proposed", "qa_passed", "ready_for_publish", "in_production"):
                    st_u, _ = rh.mcp_tool(
                        "pipeline_claim",
                        {"topic_id": "t-approved_for_hark", "expected_stage": "approved_for_hark", "target_stage": unk},
                        token=tokens["hark"],
                    )
                    self.assertEqual(400, st_u, unk)

                # Legitimate transitions succeed: approved_for_hark -> planning_in_progress, planned -> producing
                st_ok1, b_ok1 = rh.mcp_tool(
                    "pipeline_claim",
                    {"topic_id": "t-approved_for_hark", "expected_stage": "approved_for_hark", "target_stage": "planning_in_progress"},
                    token=tokens["hark"],
                )
                self.assertEqual(200, st_ok1, b_ok1)
                self.assertEqual("planning_in_progress", b_ok1["result"]["structuredContent"]["stage"])

                st_ok2, b_ok2 = rh.mcp_tool(
                    "pipeline_claim",
                    {"topic_id": "t-planned", "expected_stage": "planned", "target_stage": "producing"},
                    token=tokens["hark"],
                )
                self.assertEqual(200, st_ok2, b_ok2)
                self.assertEqual("producing", b_ok2["result"]["structuredContent"]["stage"])

    def test_c5_c6_concurrent_streaming_upload_quota_enforced(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ,
            _clean_env({"AGY_BOT_BUS_DIR": tmp, "AGY_CONTENT_PIPELINE_MAX_TOPIC_BYTES": "100000"}),
            clear=True,
        ):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            tokens = _seed_agents(bus_dir)

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir, max_asset_bytes=200_000) as rh:
                rh.server.pipeline.max_topic_bytes = 100_000
                rh.server.pipeline.min_free_bytes = 0
                rh.server.pipeline.create_topic("topic-q", title="Quota", stage="approved_for_hark")

                # 1. Two concurrent 70 KB PUTs (each < 100 KB, sum = 140 KB > 100 KB): at most 1 succeeds
                barrier = threading.Barrier(2)

                def do_put(name: str, byte_ch: bytes) -> int:
                    payload = byte_ch * 70_000
                    barrier.wait(timeout=5.0)
                    st, _, _ = rh.request(
                        "PUT",
                        f"/api/v1/pipeline/assets/topic-q/03-assets/{name}",
                        token=tokens["hark"],
                        raw_bytes=payload,
                        headers={"Content-Length": str(len(payload))},
                    )
                    return st

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    f1 = pool.submit(do_put, "a.mp4", b"A")
                    f2 = pool.submit(do_put, "b.mp4", b"B")
                    statuses = sorted([f1.result(), f2.result()])

                self.assertEqual([200, 413], statuses)
                assets_dir = Path(pipe_dir) / "topic-q" / "03-assets"
                self.assertEqual([], [p.name for p in assets_dir.glob(".*.tmp")])
                root_fd, topic_fd = rh.server.pipeline._open_topic_dirfd("topic-q", create=False)
                try:
                    used = rh.server.pipeline._compute_topic_usage_bytes_unlocked(topic_fd)
                finally:
                    os.close(topic_fd)
                    os.close(root_fd)
                self.assertEqual(70_000, used)
                self.assertLessEqual(used, 100_000)

                # 2. Commit-time quota re-check catches reservation expiry / bypassed prepare race and preserves old file
                rh.server.pipeline.create_topic("topic-q2", title="Quota2", stage="approved_for_hark")
                old_data = b"O" * 50_000
                st_seed, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-q2/03-assets/keep.mp4",
                    token=tokens["hark"],
                    raw_bytes=old_data,
                    headers={"Content-Length": str(len(old_data))},
                )
                self.assertEqual(200, st_seed)
                old_sha = hashlib.sha256(old_data).hexdigest()

                fake_auth = fed.resolve_actor_authority("hark_mcp", bus_dir=bus_dir, auth_token=tokens["hark"], env=_clean_env())
                prep_a = rh.server.pipeline.prepare_stream_upload(
                    "topic-q2", "03-assets/over1.mp4", auth=fake_auth, content_length=40_000
                )
                os.write(prep_a["tmp_fd"], b"1" * 40_000)
                os.close(prep_a["tmp_fd"])

                # Simulate reservation expiry + concurrent growth on disk (or another write filling 30 KB)
                res_file = Path(pipe_dir) / "topic-q2" / content_pipeline.STREAM_RESERVATIONS_FILE
                res_file.unlink()
                rh.server.pipeline.artifact(
                    action="write",
                    topic_id="topic-q2",
                    rel_path="04-web/notes.md",
                    content="N" * 30_000,
                    auth=fake_auth,
                )

                # Now 50k + 30k = 80k used; committing 40k -> 120k > 100k MUST fail with 413 & clean .tmp
                with self.assertRaises(content_pipeline.PipelineError) as ctx_q:
                    rh.server.pipeline.commit_stream_upload(
                        topic_id=prep_a["topic_id"],
                        rel_path=prep_a["rel_path"],
                        parts=prep_a["parts"],
                        leaf=prep_a["leaf"],
                        parent_fd=prep_a["parent_fd"],
                        tmp_name=prep_a["tmp_name"],
                        size=40_000,
                        sha256_hex=hashlib.sha256(b"1" * 40_000).hexdigest(),
                        actor_id="hark_mcp",
                        auth=fake_auth,
                    )
                os.close(prep_a["parent_fd"])
                self.assertEqual(413, ctx_q.exception.http_status)
                self.assertEqual("TOPIC_QUOTA_EXCEEDED", ctx_q.exception.error_code)
                self.assertEqual([], [p.name for p in (Path(pipe_dir) / "topic-q2" / "03-assets").glob(".*.tmp")])
                self.assertFalse((Path(pipe_dir) / "topic-q2" / "03-assets" / "over1.mp4").exists())
                self.assertEqual(old_data, (Path(pipe_dir) / "topic-q2" / "03-assets" / "keep.mp4").read_bytes())
                manifest_q2 = json.loads((Path(pipe_dir) / "topic-q2" / "assets_manifest.json").read_text(encoding="utf-8"))
                self.assertEqual(old_sha, manifest_q2["assets"]["03-assets/keep.mp4"]["sha256"])
                self.assertNotIn("03-assets/over1.mp4", manifest_q2["assets"])

    def test_c1_in_commit_budget_window_token_revocation_aborts(self) -> None:
        """Negative Case A: token revoked inside commit_stream_upload right before budget check returns -> 401 + cleanup."""
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            owner = fed.make_owner_auth("owner", env=_clean_env())
            _seed_agents(bus_dir)
            tok_hark = fed.mint_agent_token("hark_mcp", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"]

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                rh.server.pipeline.create_topic("topic-poc-win", title="BudgetWin", stage="approved_for_hark")
                orig_bytes = b"ORIGINAL_COMMITTED_V1"
                st_init, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-poc-win/03-assets/target.mp4",
                    token=tok_hark,
                    raw_bytes=orig_bytes,
                    headers={"Content-Length": str(len(orig_bytes))},
                )
                self.assertEqual(200, st_init)
                orig_sha = hashlib.sha256(orig_bytes).hexdigest()
                manifest_before = json.loads(
                    (Path(pipe_dir) / "topic-poc-win" / "assets_manifest.json").read_text(encoding="utf-8")
                )

                orig_budget = rh.server.pipeline._check_storage_budget_unlocked

                def budget_then_revoke(*args: Any, **kwargs: Any) -> Any:
                    res = orig_budget(*args, **kwargs)
                    if kwargs.get("include_reservations", True) is False:
                        revoked_n = fed.revoke_agent_token(
                            "hark_mcp",
                            owner_auth=owner,
                            bus_dir=bus_dir,
                            env=_clean_env(),
                        )
                        self.assertGreaterEqual(revoked_n, 1)
                    return res

                with mock.patch.object(rh.server.pipeline, "_check_storage_budget_unlocked", side_effect=budget_then_revoke):
                    st_put, hdrs_put, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-poc-win/03-assets/target.mp4",
                        token=tok_hark,
                        raw_bytes=b"POISONED_REPLACEMENT",
                        headers={"Content-Length": "20"},
                    )

                self.assertEqual(401, st_put)
                self.assertEqual("close", hdrs_put.get("connection", "").lower())
                assets_dir = Path(pipe_dir) / "topic-poc-win" / "03-assets"
                self.assertEqual([], [p.name for p in assets_dir.glob("*.tmp")])
                self.assertEqual([], [p.name for p in assets_dir.glob(".*.tmp")])
                self.assertEqual(orig_bytes, (assets_dir / "target.mp4").read_bytes())
                manifest_after = json.loads(
                    (Path(pipe_dir) / "topic-poc-win" / "assets_manifest.json").read_text(encoding="utf-8")
                )
                self.assertEqual(orig_sha, manifest_after["assets"]["03-assets/target.mp4"]["sha256"])
                self.assertEqual(manifest_before["updated_at"], manifest_after["updated_at"])

    def test_c1_commit_guard_serializes_concurrent_token_revocation(self) -> None:
        """Negative Case B: real flock commit_guard strictly serializes commit critical section with revoke_agent_token."""
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            bus_dir = os.path.join(tmp, "bus")
            pipe_dir = os.path.join(tmp, "pipe")
            owner = fed.make_owner_auth("owner", env=_clean_env())
            _seed_agents(bus_dir)

            with _RunningHub(bus_dir=bus_dir, pipeline_dir=pipe_dir) as rh:
                # Order 1: Commit enters commit_guard first; concurrent revoke_agent_token must block until os.replace finishes.
                rh.server.pipeline.create_topic("topic-serial-1", title="Serial1", stage="approved_for_hark")
                tok_s1 = fed.mint_agent_token("hark_mcp", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"]

                in_commit_cs = threading.Event()
                revoker_started = threading.Event()
                revoker_done = threading.Event()
                timings: Dict[str, Any] = {}
                orig_replace = content_pipeline.os.replace

                def gated_replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
                    if str(dst) == "target1.mp4" and str(src).endswith(".tmp"):
                        in_commit_cs.set()
                        self.assertTrue(revoker_started.wait(timeout=3.0), "revoker did not start in time")
                        time.sleep(0.15)
                        timings["revoker_finished_while_holding_guard"] = revoker_done.is_set()
                        res = orig_replace(src, dst, *args, **kwargs)
                        timings["replace_done_at"] = time.monotonic()
                        return res
                    return orig_replace(src, dst, *args, **kwargs)

                def revoker_worker_1() -> None:
                    self.assertTrue(in_commit_cs.wait(timeout=3.0))
                    revoker_started.set()
                    timings["revoked_count"] = fed.revoke_agent_token(
                        "hark_mcp",
                        owner_auth=owner,
                        bus_dir=bus_dir,
                        env=_clean_env(),
                    )
                    timings["revoke_done_at"] = time.monotonic()
                    revoker_done.set()

                t_rev1 = threading.Thread(target=revoker_worker_1, daemon=True)
                t_rev1.start()
                payload1 = b"COMMIT_BEFORE_REVOKE_SERIALIZED"
                with mock.patch.object(content_pipeline.os, "replace", side_effect=gated_replace):
                    st1, _, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-serial-1/03-assets/target1.mp4",
                        token=tok_s1,
                        raw_bytes=payload1,
                        headers={"Content-Length": str(len(payload1))},
                    )
                t_rev1.join(timeout=3.0)
                self.assertFalse(t_rev1.is_alive())
                self.assertEqual(200, st1)
                self.assertGreaterEqual(timings.get("revoked_count", 0), 1)
                self.assertFalse(timings.get("revoker_finished_while_holding_guard"))
                self.assertGreaterEqual(timings["revoke_done_at"], timings["replace_done_at"])
                self.assertEqual(payload1, (Path(pipe_dir) / "topic-serial-1" / "03-assets" / "target1.mp4").read_bytes())

                # Subsequent request with revoked token fails immediately with 401
                st1_after, _, _ = rh.request(
                    "PUT",
                    "/api/v1/pipeline/assets/topic-serial-1/03-assets/target1.mp4",
                    token=tok_s1,
                    raw_bytes=b"AFTER_REVOKE",
                    headers={"Content-Length": "12"},
                )
                self.assertEqual(401, st1_after)

                # Order 2: Revoker holds exclusive federation.lock during revoke_agent_token;
                # commit blocks outside commit_guard, then observes revoked token -> 401, zero os.replace.
                rh.server.pipeline.create_topic("topic-serial-2", title="Serial2", stage="approved_for_hark")
                tok_s2 = fed.mint_agent_token("peer_trusted", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"]

                before_guard = threading.Event()
                revoker_in_lock = threading.Event()
                commit_entered_guard = threading.Event()
                order2_obs: Dict[str, Any] = {"replace_called": False}

                orig_budget = rh.server.pipeline._check_storage_budget_unlocked
                orig_guard = fed.registry_commit_guard
                orig_atomic_write = fed._atomic_write_json

                def pause_before_guard(*args: Any, **kwargs: Any) -> Any:
                    res = orig_budget(*args, **kwargs)
                    if kwargs.get("include_reservations", True) is False:
                        before_guard.set()
                        self.assertTrue(revoker_in_lock.wait(timeout=3.0), "revoker did not acquire registry lock")
                    return res

                @contextlib.contextmanager
                def observed_guard(bdir: Optional[str] = None, *, shared: bool = True):
                    with orig_guard(bdir, shared=shared):
                        commit_entered_guard.set()
                        yield

                def slow_atomic_write(path: str, payload: Any) -> None:
                    if os.path.basename(path) == "agents.json":
                        revoker_in_lock.set()
                        time.sleep(0.15)
                        order2_obs["commit_entered_during_revoke_lock"] = commit_entered_guard.is_set()
                    return orig_atomic_write(path, payload)

                def forbid_replace(src: Any, dst: Any, *args: Any, **kwargs: Any) -> Any:
                    if str(dst) == "target2.mp4":
                        order2_obs["replace_called"] = True
                    return orig_replace(src, dst, *args, **kwargs)

                def revoker_worker_2() -> None:
                    self.assertTrue(before_guard.wait(timeout=3.0))
                    with mock.patch.object(fed, "_atomic_write_json", side_effect=slow_atomic_write):
                        order2_obs["revoked_count"] = fed.revoke_agent_token(
                            "peer_trusted",
                            owner_auth=owner,
                            bus_dir=bus_dir,
                            env=_clean_env(),
                        )

                t_rev2 = threading.Thread(target=revoker_worker_2, daemon=True)
                t_rev2.start()
                with (
                    mock.patch.object(rh.server.pipeline, "_check_storage_budget_unlocked", side_effect=pause_before_guard),
                    mock.patch.object(fed, "registry_commit_guard", side_effect=observed_guard),
                    mock.patch.object(content_pipeline.os, "replace", side_effect=forbid_replace),
                ):
                    st2, hdrs2, _ = rh.request(
                        "PUT",
                        "/api/v1/pipeline/assets/topic-serial-2/03-assets/target2.mp4",
                        token=tok_s2,
                        raw_bytes=b"MUST_NOT_REPLACE",
                        headers={"Content-Length": "16"},
                    )
                t_rev2.join(timeout=3.0)
                self.assertFalse(t_rev2.is_alive())
                self.assertGreaterEqual(order2_obs.get("revoked_count", 0), 1)
                self.assertFalse(order2_obs.get("commit_entered_during_revoke_lock"))
                self.assertFalse(order2_obs.get("replace_called"))
                self.assertEqual(401, st2)
                self.assertEqual("close", hdrs2.get("connection", "").lower())
                assets_dir2 = Path(pipe_dir) / "topic-serial-2" / "03-assets"
                self.assertFalse((assets_dir2 / "target2.mp4").exists())
                self.assertEqual([], [p.name for p in assets_dir2.glob("*.tmp")])
                self.assertEqual([], [p.name for p in assets_dir2.glob(".*.tmp")])
                self.assertFalse((Path(pipe_dir) / "topic-serial-2" / "assets_manifest.json").exists())


if __name__ == "__main__":
    unittest.main()

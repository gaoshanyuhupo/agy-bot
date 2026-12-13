#!/usr/bin/env python3
"""Prod-Release contract tests (C1–C8) for ACB Federation Pull Worker Observability & Progress Tracking."""

from __future__ import annotations

import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (str(REPO_ROOT), str(BRIDGE_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import bot_bus  # noqa: E402
import bot_bus_mcp  # noqa: E402
import federation_hub as hub  # noqa: E402
import federation_registry as fed  # noqa: E402
if (SCRIPTS_DIR / "export_public.py").is_file():
    import export_public  # noqa: E402
else:
    export_public = None  # type: ignore[assignment]
from studio import federation_presence as studio_fed  # noqa: E402


def _clean_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    base = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if extra:
        base.update(extra)
    return base


class _RunningHub:
    def __init__(self, bus_dir: str, **kwargs: Any):
        self.bus_dir = bus_dir
        self.kwargs = kwargs
        self.server: Optional[hub.FederationHubServer] = None
        self.thread: Optional[threading.Thread] = None

    def __enter__(self) -> "_RunningHub":
        self.server = hub.FederationHubServer(
            host="127.0.0.1",
            port=0,
            bus_dir=self.bus_dir,
            start_dispatcher=False,
            **self.kwargs,
        )
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.server is not None:
            self.server.close_hub()
        if self.thread is not None:
            self.thread.join(timeout=3.0)

    def request_raw(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        raw_body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], Any]:
        assert self.server is not None
        conn = http.client.HTTPConnection("127.0.0.1", self.server.bound_port, timeout=10.0)
        try:
            hdrs: Dict[str, str] = {"Host": f"127.0.0.1:{self.server.bound_port}"}
            if token is not None:
                hdrs["Authorization"] = f"Bearer {token}"
            if raw_body is not None:
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=raw_body, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            try:
                parsed = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                parsed = raw.decode("utf-8", errors="replace")
            return resp.status, resp_hdrs, parsed
        finally:
            conn.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], Any]:
        raw_bytes: Optional[bytes] = None
        if body is not None:
            raw_bytes = json.dumps(body, ensure_ascii=False).encode("utf-8")
        return self.request_raw(method, path, token=token, raw_body=raw_bytes, headers=headers)


def _seed_pull_cluster(tmp: str) -> Dict[str, str]:
    owner = fed.make_owner_auth("owner_root")
    fed.register_agent(
        "coord_lead",
        kind="agy_local",
        driver="agy",
        transport="local_cli",
        trust_level="local_admin",
        capabilities={"can_dispatch": True, "can_receive": True, "coordinator_peer": True},
        owner_auth=owner,
        bus_dir=tmp,
    )
    fed.register_agent(
        "worker_a",
        kind="http_a2a",
        driver="pull_worker",
        transport="pull_worker",
        endpoint_url="https://worker-a.example.com",
        trust_level="remote_trusted",
        capabilities={"can_dispatch": False, "can_receive": True},
        owner_auth=owner,
        bus_dir=tmp,
    )
    fed.register_agent(
        "worker_b",
        kind="http_a2a",
        driver="pull_worker",
        transport="pull_worker",
        endpoint_url="https://worker-b.example.com",
        trust_level="remote_trusted",
        capabilities={"can_dispatch": False, "can_receive": True},
        owner_auth=owner,
        bus_dir=tmp,
    )
    fed.create_team(
        "team-alpha",
        leader_agent_id="coord_lead",
        members=["coord_lead", "worker_a", "worker_b"],
        owner_auth=owner,
        bus_dir=tmp,
    )
    tok_lead = fed.mint_agent_token("coord_lead", owner_auth=owner, bus_dir=tmp)["token"]
    tok_a_full = fed.mint_agent_token("worker_a", scope="full", owner_auth=owner, bus_dir=tmp)["token"]
    tok_a_peek = fed.mint_agent_token("worker_a", scope="peek", owner_auth=owner, bus_dir=tmp)["token"]
    tok_b_full = fed.mint_agent_token("worker_b", scope="full", owner_auth=owner, bus_dir=tmp)["token"]
    return {
        "tok_lead": tok_lead,
        "tok_a": tok_a_full,
        "tok_a_peek": tok_a_peek,
        "tok_b": tok_b_full,
    }


def _dispatch_and_claim_pull(
    rh: _RunningHub,
    bus_dir: str,
    *,
    tok_lead: str,
    tok_worker: str,
    target_bot: str = "worker_a",
    team_id: str = "team-alpha",
    prompt: str = "run remote task",
) -> str:
    st_d, _, body_d = rh.request(
        "POST",
        "/hub/v1/dispatch",
        token=tok_lead,
        body={"bot": target_bot, "prompt": prompt, "team_id": team_id, "wait": False},
    )
    assert st_d == 200, body_d
    jid = body_d["jobs"][0]["job_id"]
    disp = hub.ExternalWorkerDispatcher(bus_dir=bus_dir)
    stats = disp.poll_once()
    assert stats["bridged_pull"] == 1, stats
    st_c, _, body_c = rh.request("POST", f"/hub/v1/jobs/{jid}/claim", token=tok_worker, body={})
    assert st_c == 200, body_c
    return jid


class TestPullReceiptMetadata(unittest.TestCase):
    """Raw dispatch → dispatcher → persisted queue → authenticated worker API."""

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = temp.name
        patch = mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": self.root}), clear=True)
        patch.start()
        self.addCleanup(patch.stop)
        self.tokens = _seed_pull_cluster(self.root)
        self.owner = fed.make_owner_auth("owner_root")
        self.team_policy(allowed_chats=[-123])
        self.queue = fed.PullWorkerQueue(self.root)
        self.dispatcher = hub.ExternalWorkerDispatcher(bus_dir=self.root)

    def team_policy(self, **metadata):
        fed.update_team("team-alpha", metadata=metadata, owner_auth=self.owner, bus_dir=self.root)

    def dispatch(self, *, chat=-123, thread=42, label="验收", notify=True):
        spec = {"bot": "worker_a", "prompt": "not the label", "label": label}
        if notify is not None:
            spec["notify_group"] = notify
        with bot_bus.bind_bus_dir(self.root):
            result = bot_bus.dispatch_assignments(
                "coord_lead", [spec], team_id="team-alpha", auth_token=self.tokens["tok_lead"],
                origin_chat_id=chat, origin_thread_id=thread, default_notify_group=True,
            )
        return result["jobs"][0]

    def bridge(self, job):
        self.assertEqual(1, self.dispatcher.poll_once()["bridged_pull"])
        return json.loads(Path(self.queue._job_file(job["job_id"])).read_text())

    def check_metadata(self, record, label="验收", chat=None, thread=None):
        meta = record["metadata"]
        for key, value in (("label", label), ("reply_chat_id", chat), ("reply_thread_id", thread)):
            self.assertIs(type(meta[key]), type(value))
            self.assertEqual(value, meta[key])
        self.assertFalse(any(k.startswith("origin_") for k in meta))

    def request(self, rh, path, body=None):
        status, _, data = rh.request("GET" if body is None else "POST", "/hub/v1/" + path,
                                     token=self.tokens["tok_a"], body=body)
        self.assertEqual(200, status, data)
        return data

    def test_c1_c2_c4_raw_origin_and_opt_in(self):
        self.team_policy(allowed_chats=[-123, -1])
        for chat in (123456, 0, None, True, False, "-123", "-100123", -1.5):
            with self.subTest(chat=chat):
                self.check_metadata(self.bridge(self.dispatch(chat=chat)))
        for thread in (True, False, "42", 0, -1, 1.5, None):
            with self.subTest(thread=thread):
                self.check_metadata(self.bridge(self.dispatch(thread=thread)), chat=-123)
        for notify in (False, None, "true", 1):
            with self.subTest(notify=notify):
                self.check_metadata(self.bridge(self.dispatch(notify=notify, label="a\nb")), label="a b")

    def test_c2_mcp_group_default_is_local_only(self):
        context = {"AGY_BOT_HANDLE": "coord_lead", "AGY_BOT_CHAT_ID": "-123", "AGY_BOT_THREAD_ID": "42"}
        with bot_bus.bind_bus_dir(self.root), mock.patch.dict(os.environ, context, clear=False):
            for opt in ({}, {"notify_group": "true"}, {"notify_group": 1}, {"notify_group": True}):
                with self.subTest(opt=opt):
                    result = bot_bus_mcp._handle_team_dispatch({
                        "bot": "worker_a", "prompt": "check", "team_id": "team-alpha", "label": "验收", **opt,
                    })
                    job = json.loads(result["content"][0]["text"])["dispatched"][0]
                    enabled = opt.get("notify_group") is True
                    self.check_metadata(self.bridge(job), chat=-123 if enabled else None, thread=42 if enabled else None)

    def test_c3_team_ownership_and_allowlist_vetoes(self):
        for key in ("chat_id", "notify_chat_ids", "allowed_chats"):
            self.team_policy(**{key: -123 if key == "chat_id" else [-123]})
            self.check_metadata(self.bridge(self.dispatch()), chat=-123, thread=42)
            self.check_metadata(self.bridge(self.dispatch(chat=-777)))
        self.team_policy(allowed_chats=[-123], notify_chat_ids=[-777])
        self.check_metadata(self.bridge(self.dispatch()))
        self.team_policy()
        self.check_metadata(self.bridge(self.dispatch()))
        fed.update_agent("worker_a", capabilities={"allowed_chats": [-123]},
                         owner_auth=self.owner, bus_dir=self.root)
        self.check_metadata(self.bridge(self.dispatch()))  # Agent-only grant has no tenant.
        self.team_policy(chat_id=-123)
        self.check_metadata(self.bridge(self.dispatch()), chat=-123, thread=42)
        fed.update_agent("worker_a", metadata={"allowed_chats": [-777]},
                         owner_auth=self.owner, bus_dir=self.root)
        self.check_metadata(self.bridge(self.dispatch()))
        fed.update_agent("worker_a", metadata={}, capabilities={"allowed_chats": [-777]},
                         owner_auth=self.owner, bus_dir=self.root)
        self.check_metadata(self.bridge(self.dispatch()))

    def test_c3_bus_veto_or_unreadable_policy(self):
        for filename in ("roster.json", "team_config.json"):
            path = Path(self.root, filename)
            for bot in ("coord_lead", "worker_a"):
                with self.subTest(filename=filename, bot=bot):
                    job = self.dispatch()
                    path.write_text(json.dumps({"bots": {bot: {"allowed_chats": [-777]}}}))
                    self.check_metadata(self.bridge(job))
                    path.unlink()
            job = self.dispatch()
            path.write_text("{")
            self.check_metadata(self.bridge(job))
            path.unlink()

    def test_c3_foreign_team_and_scoped_mirror(self):
        fed.create_team("team-beta", members=["worker_a"], metadata={"chat_id": -777},
                        owner_auth=self.owner, bus_dir=self.root)
        self.team_policy(allowed_chats=[-777])
        self.check_metadata(self.bridge(self.dispatch(chat=-777)))
        self.team_policy()
        path = Path(self.root, "team_config.json")
        path.write_text(json.dumps({"mirror": {"chat_id": -123}}))
        self.check_metadata(self.bridge(self.dispatch()))  # Global mirror isn't this team's.
        for tid, enabled, expected in (("team-beta", True, None), ("team-alpha", False, None),
                                       ("team-alpha", True, -123)):
            binding = {"enabled": enabled, "chat_id": -123, "thread_id": 42, "binding_generation": 1, "acl": {}}
            path.write_text(json.dumps({"team_mirrors": {tid: binding}}))
            self.check_metadata(self.bridge(self.dispatch()), chat=expected, thread=42 if expected else None)
        for chat, thread in ((-123, 43), (-777, 42), (123456, 42)):
            self.check_metadata(self.bridge(self.dispatch(chat=chat, thread=thread)))

    def test_c5_raw_label_before_truncation(self):
        for label in (None, {"x": 1}, [1], 123, True):
            with self.subTest(label=label):
                self.check_metadata(self.bridge(self.dispatch(label=label, notify=False)), label="")
        controls = "\r\n\t\0\x01\x1f\x7f\x80\x85\x9f\u2028\u2029"
        self.check_metadata(self.bridge(self.dispatch(label="甲" + controls + "中🙂" * 100)),
                            label="甲 " + "中🙂" * 59, chat=-123, thread=42)

    def test_c1_c2_c4_c5_bridge_rechecks_stored_values(self):
        # Persisted jobs may not have passed through the current bus normalizers.
        for changes in ({"notify_group": 1}, {"notify_group": "true"}, {"notify_group": None},
                        {"origin_chat_id": "-123"}, {"origin_chat_id": 1}, {"origin_chat_id": False}):
            with self.subTest(changes=changes):
                job = self.dispatch()
                job.update(changes, label={"x": 1})
                if job["notify_group"] is None:
                    del job["notify_group"]
                with bot_bus.bind_bus_dir(self.root):
                    bot_bus._atomic_write_json(bot_bus._job_path(job["job_id"]), job)
                self.check_metadata(self.bridge(job), label="")

    def test_c6_disk_inbox_and_named_or_fifo_claim(self):
        with _RunningHub(self.root) as rh:
            for fifo in (False, True):
                job = self.dispatch()
                disk = self.bridge(job)
                inbox = self.request(rh, "agents/worker_a/inbox")["jobs"][0]
                path = "jobs/claim" if fifo else f"jobs/{job['job_id']}/claim"
                claimed = self.request(rh, path, {})["job"]
                for record in (disk, inbox, claimed):
                    self.assertEqual(job["job_id"], record["job_id"])
                    self.check_metadata(record, chat=-123, thread=42)

    def test_c6_direct_and_legacy_without_receipt_keys(self):
        with _RunningHub(self.root) as rh:
            for metadata in ({}, {"group_id": "old-group", "bridged_from_bot_bus": True}):
                job = self.queue.enqueue("worker_a", "old job", team_id="team-alpha", metadata=metadata,
                                         owner_auth=self.owner)
                jid = job["job_id"]
                path = Path(self.queue._job_file(jid))
                before = path.read_bytes()
                inbox = self.request(rh, "agents/worker_a/inbox")["jobs"][0]
                self.assertEqual(before, path.read_bytes())
                claimed = self.request(rh, f"jobs/{jid}/claim", {})["job"]
                self.request(rh, f"jobs/{jid}/progress", {"percent": 25})
                self.request(rh, f"jobs/{jid}/result", {"status": "done", "result_text": "ok"})
                final = self.queue.get(jid)
                self.assertEqual("done", final["status"])
                self.assertEqual(25, final["progress"])
                for record in (inbox, claimed, final):
                    self.assertEqual(metadata, record["metadata"])

    def test_c7_taint_and_summary_isolation(self):
        job = self.dispatch()
        job.update(untrusted=True, tainted=False, label="a\nb")
        with bot_bus.bind_bus_dir(self.root):
            bot_bus._atomic_write_json(bot_bus._job_path(job["job_id"]), job)
        disk = self.bridge(job)
        self.assertEqual({"bridged_from_bot_bus": True, "group_id": job["group_id"],
                          "trust_level": job["trust_level"], "tainted": True, "label": "a b",
                          "reply_chat_id": -123, "reply_thread_id": 42}, disk["metadata"])
        proxy = hub.FederationHubServer._pull_job_to_visibility_proxy(disk)
        self.assertEqual("a b", proxy["label"])
        summary = bot_bus_mcp._summarize_mcp_job_with_federation(proxy, bus_dir=self.root)
        with _RunningHub(self.root) as rh:
            peek = self.request(rh, "agents/worker_a/peek")
            self.request(rh, "agents/worker_a/inbox")
            self.request(rh, "jobs/claim", {})
            presence = json.loads(Path(rh.server.presence.presence_path).read_text())
            studio = studio_fed.project_workbench_presence({}, presence["worker_a"], now_ts=time.time())
            audit = Path(rh.server.audit.log_path).read_text()
        for data in (peek, presence, studio, audit, proxy, summary, bot_bus_mcp._pull_job_to_visibility_proxy(disk)):
            for name in ("reply_chat_id", "reply_thread_id", "metadata", "-123"):
                self.assertNotIn(name, json.dumps(data))

    def test_c7_enqueue_still_checks_metadata(self):
        job = self.dispatch()
        reject = fed.reject_plaintext_secrets

        def check(value, *, path):
            if path == "pull_job.metadata":
                raise ValueError("synthetic rejection")
            return reject(value, path=path)

        with mock.patch.object(fed, "reject_plaintext_secrets", side_effect=check) as guard:
            self.assertEqual(0, self.dispatcher.poll_once()["bridged_pull"])
        checked = [call.args[0] for call in guard.call_args_list if call.kwargs.get("path") == "pull_job.metadata"]
        self.assertEqual(["验收"], [meta["label"] for meta in checked])
        self.assertIsNone(self.queue.get(job["job_id"]))


class TestFederationObservabilityContracts(unittest.TestCase):
    """Comprehensive C1–C8 contract tests for Federation Pull Worker observability."""

    def test_c1_progress_auth_cross_agent_and_commit_revocation_barrier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            toks = _seed_pull_cluster(tmp)
            owner = fed.make_owner_auth("owner_root")
            with _RunningHub(bus_dir=tmp, presence_flush_interval_sec=0.0) as rh:
                jid = _dispatch_and_claim_pull(
                    rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"], target_bot="worker_a"
                )

                # Reset presence snapshot to isolate negative checks
                rh.server.presence._entries.clear()
                pres_path = Path(fed.federation_dir(tmp)) / "presence.json"
                if pres_path.exists():
                    pres_path.unlink()

                # 1. Cross-agent write by worker_b (including forged actor/target_agent_id) -> 403 CROSS_AGENT_FORBIDDEN
                st_x, _, b_x = rh.request(
                    "POST",
                    f"/hub/v1/jobs/{jid}/progress",
                    token=toks["tok_b"],
                    body={"percent": 25, "step": "hijack"},
                )
                self.assertEqual(403, st_x, b_x)
                self.assertEqual("CROSS_AGENT_FORBIDDEN", b_x.get("error"))

                st_xf, _, b_xf = rh.request(
                    "POST",
                    f"/hub/v1/jobs/{jid}/progress",
                    token=toks["tok_b"],
                    body={"percent": 25, "actor": "worker_a", "target_agent_id": "worker_a"},
                )
                self.assertEqual(403, st_xf, b_xf)
                self.assertEqual("CROSS_AGENT_FORBIDDEN", b_xf.get("error"))

                # 2. Missing / forged / peek-only tokens -> 401
                for bad_tok in (None, "agy_fed_worker_a.badid.badsecret123456", toks["tok_a_peek"]):
                    st_bad, _, _ = rh.request(
                        "POST",
                        f"/hub/v1/jobs/{jid}/progress",
                        token=bad_tok,
                        body={"percent": 15},
                    )
                    self.assertEqual(401, st_bad)

                # Zero queue/bus/history/presence side effects from rejected requests
                self.assertEqual({}, rh.server.presence.snapshot())
                self.assertFalse(pres_path.exists())
                pj = fed.PullWorkerQueue(tmp).get(jid)
                self.assertIsNone(pj.get("progress"))
                self.assertFalse(pj.get("progress_history"))
                with bot_bus.bind_bus_dir(tmp):
                    bj = bot_bus.get_job(jid)
                    self.assertEqual("", bj.get("progress"))

                # 3. Barrier-synchronized concurrent token revocation at commit boundary
                orig_update = fed.PullWorkerQueue.update_progress
                entered = threading.Event()
                proceed = threading.Event()

                def _paused_update(self_q, job_id_arg, agent_id_arg, payload_arg, **kw):
                    def _hook():
                        entered.set()
                        assert proceed.wait(timeout=5.0)
                    kw["pre_commit_hook"] = _hook
                    return orig_update(self_q, job_id_arg, agent_id_arg, payload_arg, **kw)

                results: List[Tuple[int, Any]] = []

                def _worker_post():
                    st_r, _, b_r = rh.request(
                        "POST",
                        f"/hub/v1/jobs/{jid}/progress",
                        token=toks["tok_a"],
                        body={"percent": 60, "step": "paused"},
                    )
                    results.append((st_r, b_r))

                with mock.patch.object(fed.PullWorkerQueue, "update_progress", _paused_update):
                    th = threading.Thread(target=_worker_post)
                    th.start()
                    self.assertTrue(entered.wait(timeout=5.0))
                    # Revoke worker_a's token while progress write is paused before commit guard
                    fed.revoke_agent("worker_a", owner_auth=owner, bus_dir=tmp)
                    proceed.set()
                    th.join(timeout=5.0)

                self.assertEqual(1, len(results))
                self.assertEqual(401, results[0][0], results[0][1])
                pj_after = fed.PullWorkerQueue(tmp).get(jid)
                self.assertIsNone(pj_after.get("progress"))
                self.assertFalse(pj_after.get("progress_history"))
                self.assertEqual({}, rh.server.presence.snapshot())

                # Audit log must never contain raw tokens
                audit_txt = (Path(fed.federation_dir(tmp)) / "audit.jsonl").read_text(encoding="utf-8")
                for raw_sec in (toks["tok_a"], toks["tok_b"], toks["tok_a_peek"], "badsecret123456"):
                    self.assertNotIn(raw_sec, audit_txt)

    def test_c2_team_isolation_roster_busy_and_forged_env(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            owner = fed.make_owner_auth("owner_root")
            fed.register_agent(
                "lead_t1",
                kind="agy_local",
                driver="agy",
                transport="local_cli",
                trust_level="local_admin",
                capabilities={"can_dispatch": True, "can_receive": True, "coordinator_peer": False},
                owner_auth=owner,
                bus_dir=tmp,
            )
            fed.register_agent(
                "lead_t2",
                kind="agy_local",
                driver="agy",
                transport="local_cli",
                trust_level="local_admin",
                capabilities={"can_dispatch": True, "can_receive": True, "coordinator_peer": False},
                owner_auth=owner,
                bus_dir=tmp,
            )
            fed.register_agent(
                "shared_w",
                kind="http_a2a",
                driver="pull_worker",
                transport="pull_worker",
                endpoint_url="https://shared.example.com",
                trust_level="remote_trusted",
                capabilities={"can_dispatch": False, "can_receive": True},
                owner_auth=owner,
                bus_dir=tmp,
            )
            fed.register_agent(
                "shared_local",
                kind="agy_local",
                driver="agy",
                transport="local_cli",
                trust_level="local_worker",
                capabilities={"can_dispatch": False, "can_receive": True},
                owner_auth=owner,
                bus_dir=tmp,
            )
            fed.create_team("team-one", leader_agent_id="lead_t1", members=["lead_t1", "shared_w", "shared_local"], owner_auth=owner, bus_dir=tmp)
            fed.create_team("team-two", leader_agent_id="lead_t2", members=["lead_t2", "shared_w", "shared_local"], owner_auth=owner, bus_dir=tmp)

            tok_t1 = fed.mint_agent_token("lead_t1", owner_auth=owner, bus_dir=tmp)["token"]
            tok_t2 = fed.mint_agent_token("lead_t2", owner_auth=owner, bus_dir=tmp)["token"]
            tok_w = fed.mint_agent_token("shared_w", owner_auth=owner, bus_dir=tmp)["token"]

            # Legacy heartbeat marks shared_local busy globally (must NOT leak to team-one!)
            with bot_bus.bind_bus_dir(tmp):
                bot_bus.heartbeat_bot({
                    "handle": "shared_local",
                    "pid": os.getpid(),
                    "role": "worker",
                    "busy": True,
                    "running_priority": 1,
                    "current_job": "secret_t2_local_job",
                })

            with _RunningHub(bus_dir=tmp) as rh:
                # shared_w has ONLY team-two jobs: 1 claimed + 1 queued
                jid_t2_run = _dispatch_and_claim_pull(
                    rh, tmp, tok_lead=tok_t2, tok_worker=tok_w, target_bot="shared_w", team_id="team-two", prompt="T2_SECRET_RUN"
                )
                st_q2, _, body_q2 = rh.request(
                    "POST",
                    "/hub/v1/dispatch",
                    token=tok_t2,
                    body={"bot": "shared_w", "prompt": "T2_SECRET_QUEUED", "team_id": "team-two", "wait": False},
                )
                self.assertEqual(200, st_q2)
                jid_t2_q = body_q2["jobs"][0]["job_id"]
                # Pull-only job in team-two
                pull_only_t2 = fed.PullWorkerQueue(tmp).enqueue(
                    "shared_w",
                    "T2_PULL_ONLY_SECRET",
                    job_id="pull-t2-secret-01",
                    team_id="team-two",
                    from_agent_id="lead_t2",
                    owner_auth=owner,
                    env=_clean_env({"AGY_BOT_BUS_DIR": tmp}),
                )

                # 1. Hub /hub/v1/roster as lead_t1 -> shared_w & shared_local MUST show idle/0
                st_r1, _, r1_body = rh.request("GET", "/hub/v1/roster", token=tok_t1)
                self.assertEqual(200, st_r1, r1_body)
                r1_by_h = {r["handle"]: r for r in r1_body["roster"]}
                self.assertNotIn("lead_t2", r1_by_h)
                self.assertEqual(["team-one"], [t["team_id"] for t in r1_body["teams"]])
                self.assertFalse(r1_by_h["shared_w"]["busy"])
                self.assertIsNone(r1_by_h["shared_w"]["running_job_id"])
                self.assertEqual(0, r1_by_h["shared_w"]["queued_jobs"])
                self.assertFalse(r1_by_h["shared_local"]["busy"])
                self.assertIsNone(r1_by_h["shared_local"]["running_job_id"])
                self.assertEqual(0, r1_by_h["shared_local"]["queued_jobs"])
                self.assertNotIn("T2_SECRET", json.dumps(r1_body))

                # Compare with lead_t2 -> sees shared_w busy with jid_t2_run and queued_jobs=2
                st_r2, _, r2_body = rh.request("GET", "/hub/v1/roster", token=tok_t2)
                self.assertEqual(200, st_r2)
                r2_by_h = {r["handle"]: r for r in r2_body["roster"]}
                self.assertTrue(r2_by_h["shared_w"]["busy"])
                self.assertEqual(jid_t2_run, r2_by_h["shared_w"]["running_job_id"])
                self.assertEqual(2, r2_by_h["shared_w"]["queued_jobs"])

                # 2. Direct job ID guessing by lead_t1 on Hub GET -> 403, zero federation summary
                for target_jid in (jid_t2_run, jid_t2_q, pull_only_t2["job_id"]):
                    st_g, _, b_g = rh.request("GET", f"/hub/v1/jobs/{target_jid}", token=tok_t1)
                    self.assertEqual(403, st_g, f"Expected 403 for {target_jid}, got {st_g}: {b_g}")
                    self.assertNotIn("federation", b_g)
                    self.assertNotIn("T2_SECRET", json.dumps(b_g))
                    self.assertNotIn("token_hash", json.dumps(b_g))

                # 3. MCP team_roster & team_job(list/status) with forged env vars
                forged_env = _clean_env(
                    {
                        "AGY_BOT_BUS_DIR": tmp,
                        "AGY_BOT_BUS_ENABLE": "1",
                        "AGY_BOT_BUS_ROLE": "coordinator",
                        "AGY_BOT_HANDLE": "lead_t1",
                        "AGY_BOT_TEAM_ID": "team-two",
                        "AGY_TRUST_LEVEL": "local_admin",
                        "AGY_FEDERATION_TOKEN": tok_t1,
                    }
                )
                with mock.patch.dict(os.environ, forged_env, clear=True):
                    mcp_roster = json.loads(bot_bus_mcp._handle_team_roster({})["content"][0]["text"])
                    m_by_h = {r["handle"]: r for r in mcp_roster["roster"]}
                    self.assertNotIn("lead_t2", m_by_h)
                    self.assertFalse(m_by_h["shared_w"]["busy"])
                    self.assertIsNone(m_by_h["shared_w"]["running_job_id"])
                    self.assertEqual(0, m_by_h["shared_w"]["queued_jobs"])

                    mcp_list = json.loads(bot_bus_mcp._handle_team_job({"action": "list", "limit": 20})["content"][0]["text"])
                    self.assertEqual([], mcp_list["jobs"])

                    for target_jid in (jid_t2_run, pull_only_t2["job_id"]):
                        with self.assertRaises(PermissionError):
                            bot_bus_mcp._handle_team_job({"action": "status", "job_id": target_jid})

    def test_c2_scoped_mixed_heartbeat(self):
        heartbeat = {"handle": "worker_a", "current_job": "hidden", "running_priority": 3, "queue_depth": 15}
        visible = {"job_id": "visible", "target_bot": "worker_a", "status": "running", "priority_level": 0}
        item, = fed.enrich_roster_with_visible_jobs([heartbeat], [visible], [])
        keys = ("busy", "current_job", "running_job_id", "running_priority", "queued_jobs", "queue_depth")
        self.assertEqual((True, "visible", "visible", 0, 0, 0), tuple(item[k] for k in keys))

    def test_c2_c8_summary_requires_exact_pull_identity(self):
        job = {"job_id": "job-one", "target_bot": " Worker_A ", "team_id": "alpha", "target_transport": "pull_worker"}
        record = {"job_id": "job-one", "target_agent_id": "worker_a", "team_id": "alpha", "progress": 42}
        def summary(bus, pull):
            return fed.build_job_federation_summary(bus, pull_job=pull, presence_map={}, agents_map={})
        self.assertEqual(42, summary(job, record)["progress"])
        self.assertIsNone(summary(dict(job, target_transport="local_cli"), record))
        self.assertIsNone(summary(dict(job, team_id=""), record))
        for mismatch in [dict(team_id="beta"), dict(team_id=""), dict(job_id="job-two"), dict(target_agent_id="worker_b")]:
            self.assertIsNone(summary(job, dict(record, **mismatch)))

    def test_c3_state_machine_cancel_completion_races_and_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            toks = _seed_pull_cluster(tmp)
            with _RunningHub(bus_dir=tmp, presence_flush_interval_sec=0.0) as rh:
                disp = hub.ExternalWorkerDispatcher(bus_dir=tmp)
                # 1. Queued job -> 409 JOB_NOT_RUNNING
                st_d, _, b_d = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_a", "prompt": "queued task", "team_id": "team-alpha", "wait": False},
                )
                self.assertEqual(200, st_d)
                jid_q = b_d["jobs"][0]["job_id"]
                disp.poll_once()
                st_pq, _, b_pq = rh.request(
                    "POST", f"/hub/v1/jobs/{jid_q}/progress", token=toks["tok_a"], body={"percent": 10}
                )
                self.assertEqual(409, st_pq, b_pq)
                self.assertEqual("JOB_NOT_RUNNING", b_pq.get("error"))

                # 2. Cancelled, done, error terminal jobs -> 409 JOB_NOT_RUNNING
                jid_c = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                rh.request("POST", f"/hub/v1/jobs/{jid_c}/cancel", token=toks["tok_lead"], body={"reason": "abort"})
                self.assertEqual(409, rh.request("POST", f"/hub/v1/jobs/{jid_c}/progress", token=toks["tok_a"], body={"percent": 50})[0])

                jid_done = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                rh.request("POST", f"/hub/v1/jobs/{jid_done}/result", token=toks["tok_a"], body={"status": "done", "result_text": "ok"})
                self.assertEqual(409, rh.request("POST", f"/hub/v1/jobs/{jid_done}/progress", token=toks["tok_a"], body={"percent": 90})[0])

                jid_err = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                rh.request("POST", f"/hub/v1/jobs/{jid_err}/result", token=toks["tok_a"], body={"status": "error", "error": "boom"})
                self.assertEqual(409, rh.request("POST", f"/hub/v1/jobs/{jid_err}/progress", token=toks["tok_a"], body={"percent": 90})[0])

                # 3. Repeated 100% / completed==total never auto-completes or emits duplicate batch_done
                jid_100 = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                for _ in range(3):
                    st_100, _, b_100 = rh.request(
                        "POST", f"/hub/v1/jobs/{jid_100}/progress", token=toks["tok_a"],
                        body={"percent": 100, "completed": 5, "total": 5, "step": "finalizing"},
                    )
                    self.assertEqual(200, st_100, b_100)
                self.assertEqual("claimed", fed.PullWorkerQueue(tmp).get(jid_100)["status"])
                with bot_bus.bind_bus_dir(tmp):
                    bj_100 = bot_bus.get_job(jid_100)
                    self.assertEqual("running", bj_100["status"])
                    self.assertFalse(bj_100["batch_notified"])

                # 4. Drift: pull=claimed, bus=terminal -> 409 JOB_NOT_RUNNING, no history append, no bus resurrection
                jid_drift = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                with bot_bus.bind_bus_dir(tmp):
                    bot_bus.finish_job(jid_drift, status="done", result_text="early finish")
                st_dr, _, b_dr = rh.request(
                    "POST", f"/hub/v1/jobs/{jid_drift}/progress", token=toks["tok_a"], body={"percent": 40}
                )
                self.assertEqual(409, st_dr, b_dr)
                self.assertFalse(fed.PullWorkerQueue(tmp).get(jid_drift).get("progress_history"))
                with bot_bus.bind_bus_dir(tmp):
                    self.assertEqual("done", bot_bus.get_job(jid_drift)["status"])

                # Hold progress after preflight, before any commit locks. Exercise both
                # fully synchronized cancellation and bus-only terminal drift.
                orig_upd = fed.PullWorkerQueue.update_progress
                for winner in ("cancel", "done", "cancel_requested"):
                    with self.subTest(winner=winner):
                        jid = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                        entered, release = threading.Event(), threading.Event()
                        results = []

                        def pause():
                            entered.set()
                            self.assertTrue(release.wait(5))

                        def paused_update(queue, *args, **kw):
                            return orig_upd(queue, *args, pre_commit_hook=pause, **kw)

                        def report():
                            results.append(rh.request("POST", f"/hub/v1/jobs/{jid}/progress",
                                                      token=toks["tok_a"], body={"percent": 77}))

                        with mock.patch.object(fed.PullWorkerQueue, "update_progress", paused_update):
                            worker = threading.Thread(target=report)
                            worker.start()
                            try:
                                self.assertTrue(entered.wait(5))
                                with bot_bus.bind_bus_dir(tmp):
                                    if winner == "cancel":
                                        self.assertEqual(200, rh.request("POST", f"/hub/v1/jobs/{jid}/cancel",
                                                                         token=toks["tok_lead"], body={})[0])
                                    elif winner == "done":
                                        bot_bus.finish_job(jid, status="done", result_text="won bus lock")
                                    else:
                                        bot_bus.update_job(jid, cancel_requested=True)
                                    bus_before = bot_bus.get_job(jid)
                                pull_before = fed.PullWorkerQueue(tmp).get(jid)
                                presence_before = rh.server.presence.snapshot()
                            finally:
                                release.set()
                                worker.join(5)
                        self.assertFalse(worker.is_alive())
                        self.assertEqual([(409, "JOB_NOT_RUNNING")], [(st, body.get("error")) for st, _, body in results])
                        self.assertEqual(pull_before, fed.PullWorkerQueue(tmp).get(jid))
                        self.assertFalse(pull_before.get("progress_history"))
                        self.assertEqual(presence_before, rh.server.presence.snapshot())
                        with bot_bus.bind_bus_dir(tmp):
                            self.assertEqual(bus_before, bot_bus.get_job(jid))

                # 7. Progress first, then result -> result succeeds cleanly
                jid_r3 = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                self.assertEqual(200, rh.request("POST", f"/hub/v1/jobs/{jid_r3}/progress", token=toks["tok_a"], body={"percent": 55})[0])
                self.assertEqual(200, rh.request("POST", f"/hub/v1/jobs/{jid_r3}/result", token=toks["tok_a"], body={"status": "done", "result_text": "done_ok"})[0])

    def test_c4_file_security_symlinks_fifos_dirs_oversized_deep_json_and_bad_job_ids(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Missing directories -> read-only readers return empty and NEVER mkdir/create locks/files
            empty_bus = os.path.join(tmp, "empty_bus")
            os.makedirs(empty_bus, mode=0o700)
            ok_pr, pr_map, _ = fed.read_presence_map_no_symlink(empty_bus, now_ts=1760000000.0)
            self.assertTrue(ok_pr)
            self.assertEqual({}, pr_map)
            ok_pj, pj_val, _ = fed.read_pull_job_no_symlink(empty_bus, "pull-missing-01")
            self.assertTrue(ok_pj)
            self.assertIsNone(pj_val)
            ok_pq, pq_map, _ = fed.read_pull_queue_map_no_symlink(empty_bus)
            self.assertTrue(ok_pq)
            self.assertEqual({}, pq_map)
            self.assertEqual([], fed.list_effective_roster(bus_dir=empty_bus))
            self.assertIsNone(fed.PullWorkerQueue(empty_bus).get("pull-missing-01"))
            self.assertEqual(["empty_bus"], os.listdir(tmp))
            self.assertEqual([], os.listdir(empty_bus))

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            toks = _seed_pull_cluster(tmp)
            canary_file = Path(tmp) / "outside_canary.json"
            canary_marker = "CANARY_OUTSIDE_" + "MARKER_C4"
            canary_file.write_text(json.dumps({"worker_a": {"last_seen_at": time.time(), "last_action": "peek"}, "marker": canary_marker}), encoding="utf-8")
            canary_dir = Path(tmp) / "outside_dir"
            canary_dir.mkdir()
            (canary_dir / "pull-fake.json").write_text(json.dumps({"job_id": "pull-fake", "marker": canary_marker}), encoding="utf-8")

            with _RunningHub(bus_dir=tmp) as rh:
                jid = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                fed_dir = Path(fed.federation_dir(tmp))
                qdir = Path(fed.pull_queue_dir(tmp))
                pres_path = fed_dir / "presence.json"
                job_path = qdir / f"{jid}.json"
                pq_lock = qdir / "pull_queue.lock"
                fed_lock = fed_dir / "federation.lock"

                # 2. presence.json replaced with symlink, dir, FIFO -> fail-closed 403, no hang, no path/canary leak
                for kind in ("symlink", "dir", "fifo"):
                    if pres_path.exists() or pres_path.is_symlink():
                        if pres_path.is_dir() and not pres_path.is_symlink():
                            pres_path.rmdir()
                        else:
                            pres_path.unlink()
                    if kind == "symlink":
                        os.symlink(canary_file, pres_path)
                    elif kind == "dir":
                        pres_path.mkdir()
                    else:
                        os.mkfifo(pres_path)
                    st, _, body = rh.request("GET", "/hub/v1/roster", token=toks["tok_lead"])
                    self.assertEqual(403, st, f"presence {kind}: {body}")
                    self.assertNotIn(canary_marker, json.dumps(body))
                    self.assertNotIn(str(tmp), json.dumps(body))
                if pres_path.is_fifo() or pres_path.is_symlink():
                    pres_path.unlink()

                # 3. pull_queue/<jid>.json replaced with symlink, dir, FIFO -> fail-closed 403, no hang
                orig_job_bytes = job_path.read_bytes()
                for kind in ("symlink", "dir", "fifo"):
                    if job_path.exists() or job_path.is_symlink():
                        if job_path.is_dir() and not job_path.is_symlink():
                            job_path.rmdir()
                        else:
                            job_path.unlink()
                    if kind == "symlink":
                        os.symlink(canary_file, job_path)
                    elif kind == "dir":
                        job_path.mkdir()
                    else:
                        os.mkfifo(job_path)
                    st, _, body = rh.request("GET", f"/hub/v1/jobs/{jid}", token=toks["tok_lead"])
                    self.assertEqual(403, st, f"job {kind}: {body}")
                    self.assertNotIn(canary_marker, json.dumps(body))
                    self.assertNotIn(str(tmp), json.dumps(body))
                    st_p, _, b_p = rh.request("POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"], body={"percent": 10})
                    self.assertEqual(403, st_p, f"progress job {kind}: {b_p}")
                if job_path.is_dir() and not job_path.is_symlink():
                    job_path.rmdir()
                elif job_path.exists() or job_path.is_symlink():
                    job_path.unlink()
                job_path.write_bytes(orig_job_bytes)

                # 4. Lock files (pull_queue.lock & federation.lock) replaced with symlink, dir, FIFO -> fail-closed
                for lpath in (pq_lock, fed_lock):
                    for kind in ("symlink", "dir", "fifo"):
                        if lpath.exists() or lpath.is_symlink():
                            if lpath.is_dir() and not lpath.is_symlink():
                                lpath.rmdir()
                            else:
                                lpath.unlink()
                        if kind == "symlink":
                            os.symlink(canary_file, lpath)
                        elif kind == "dir":
                            lpath.mkdir()
                        else:
                            os.mkfifo(lpath)
                        if lpath == pq_lock:
                            with self.assertRaises(PermissionError) as ctx:
                                fed.PullWorkerQueue(tmp).update_progress(jid, "worker_a", {"percent": 20}, auth_token=toks["tok_a"])
                            self.assertIn("SECURITY_SYMLINK_REJECTED", str(ctx.exception))
                        else:
                            with self.assertRaises(PermissionError) as ctx:
                                fed.list_agents(bus_dir=tmp)
                            self.assertIn("SECURITY_SYMLINK_REJECTED", str(ctx.exception))
                    if lpath.is_dir() and not lpath.is_symlink():
                        lpath.rmdir()
                    elif lpath.exists() or lpath.is_symlink():
                        lpath.unlink()

                # 5. pull_queue dir itself replaced with symlink -> fail-closed
                q_backup = fed_dir / "pull_queue_bak"
                qdir.rename(q_backup)
                os.symlink(canary_dir, qdir)
                try:
                    st_q, _, b_q = rh.request("GET", "/hub/v1/jobs", token=toks["tok_lead"])
                    self.assertEqual(403, st_q, b_q)
                    self.assertNotIn(canary_marker, json.dumps(b_q))
                    with self.assertRaises(PermissionError):
                        fed.PullWorkerQueue(tmp).get(jid)
                finally:
                    qdir.unlink()
                    q_backup.rename(qdir)

                # 6. Oversized (> 1 MiB) & deep JSON & malformed JSON -> no 500, no full load of giant file
                oversized_job = ('{"job_id":"' + jid + '","pad":"' + ("X" * (fed.MAX_PULL_JOB_READ_BYTES + 1024)) + '"}').encode("utf-8")
                job_path.write_bytes(oversized_job)
                ok_big, _, err_big = fed.read_pull_job_no_symlink(tmp, jid)
                self.assertFalse(ok_big)
                self.assertIn("FILE_TOO_LARGE", err_big)
                st_big, _, _ = rh.request("GET", f"/hub/v1/jobs/{jid}", token=toks["tok_lead"])
                self.assertEqual(403, st_big)

                # Deep JSON in presence.json -> no RecursionError / 500
                deep_json = ("[" * 2500) + ("]" * 2500)
                pres_path.write_text(deep_json, encoding="utf-8")
                ok_dp, dp_map, _ = fed.read_presence_map_no_symlink(tmp, now_ts=time.time())
                self.assertTrue(ok_dp)
                self.assertEqual({}, dp_map)
                pres_path.unlink()
                job_path.write_bytes(orig_job_bytes)

                # Deep JSON in POST /progress body -> 400 (not 500!)
                st_dp, _, _ = rh.request_raw(
                    "POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"], raw_body=deep_json.encode("utf-8")
                )
                self.assertEqual(400, st_dp)

                # 7. Illegal job IDs -> 400
                for bad_path in (
                    "/hub/v1/jobs/..%2Fsecret/progress",
                    "/hub/v1/jobs/%2e%2e%2fsecret/progress",
                    "/hub/v1/jobs/a%5cb/progress",
                    "/hub/v1/jobs/../secret/progress",
                ):
                    st_id, _, b_id = rh.request("POST", bad_path, token=toks["tok_a"], body={"percent": 10})
                    self.assertEqual(400, st_id, f"POST {bad_path}: {b_id}")
                for bad_get in (
                    "/hub/v1/jobs/..%2Fsecret",
                    "/hub/v1/jobs/%2e%2e%2fsecret",
                    "/hub/v1/jobs/../secret",
                ):
                    st_gbad, _, b_gbad = rh.request("GET", bad_get, token=toks["tok_lead"])
                    self.assertEqual(400, st_gbad, f"GET {bad_get}: {b_gbad}")

    def test_c4_readonly_roster_and_jobs_never_create(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o555)
            try:
                for bus in (root / "missing", root):
                    with bot_bus.bind_bus_dir(str(bus)):
                        self.assertEqual([], bot_bus.list_jobs())
                        self.assertEqual([], bot_bus.list_roster())
                        self.assertEqual([], fed.list_effective_roster(bus_dir=str(bus)))
                    self.assertEqual([], list(root.iterdir()))
            finally:
                root.chmod(0o700)

    def test_c5_c6_integer_overflow_and_unknown_keys(self):
        huge = 10**400
        self.assertIsNone(fed._sanitize_presence_ts(huge, max_ts=time.time() + 60))
        for sanitizer in (fed._finite_nonneg_ts, bot_bus._finite_nonneg_ts, fed._sanitize_summary_progress):
            self.assertIsNone(sanitizer(huge))
        with self.assertRaises(ValueError):
            fed.validate_and_sanitize_progress_payload({"percent": huge})
        with self.assertRaisesRegex(ValueError, "^Unsupported or reserved progress field$"):
            fed.validate_and_sanitize_progress_payload({"untrusted_field_marker": 1})

    def test_c5_presence_truth_ttl_skew_actions_and_roster_compat(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            owner = fed.make_owner_auth("owner_root")
            for aid, en in (
                ("ag_fresh", True),
                ("ag_ttl_edge", True),
                ("ag_stale", True),
                ("ag_missing", True),
                ("ag_disabled", False),
                ("ag_skew_ok", True),
                ("ag_skew_bad", True),
                ("ag_nan", True),
                ("ag_inf", True),
                ("ag_bool", True),
                ("ag_neg", True),
                ("ag_unknown_act", True),
            ):
                fed.register_agent(
                    aid,
                    kind="http_a2a",
                    driver="pull_worker",
                    transport="pull_worker",
                    endpoint_url=f"https://{aid}.example.com",
                    enabled=en,
                    owner_auth=owner,
                    bus_dir=tmp,
                )

            now = 1760001000.0
            ttl = fed.PRESENCE_TTL_SEC
            self.assertEqual(300.0, ttl)
            self.assertEqual(ttl, studio_fed.WORKBENCH_ONLINE_WINDOW_SEC)
            self.assertIn("progress", fed.VALID_PRESENCE_ACTIONS)
            self.assertIn("progress", hub.VALID_PRESENCE_ACTIONS)
            self.assertIn("progress", studio_fed.PRESENCE_VALID_ACTIONS)

            raw_presence = (
                "{"
                f'"ag_fresh":{{"last_seen_at":{now - 10.0},"last_action":"progress","token":"SYNTH_LEAK_1"}},'
                f'"ag_ttl_edge":{{"last_seen_at":{now - ttl},"last_action":"peek"}},'
                f'"ag_stale":{{"last_seen_at":{now - ttl - 0.1},"last_action":"inbox"}},'
                f'"ag_disabled":{{"last_seen_at":{now - 2.0},"last_action":"progress"}},'
                f'"ag_skew_ok":{{"last_seen_at":{now + 60.0},"last_action":"progress"}},'
                f'"ag_skew_bad":{{"last_seen_at":{now + 60.001},"last_action":"progress"}},'
                f'"ag_nan":{{"last_seen_at":NaN,"last_action":"progress"}},'
                f'"ag_inf":{{"last_seen_at":Infinity,"last_action":"progress"}},'
                f'"ag_bool":{{"last_seen_at":true,"last_action":"progress"}},'
                f'"ag_neg":{{"last_seen_at":-5.0,"last_action":"progress"}},'
                f'"ag_unknown_act":{{"last_seen_at":{now - 5.0},"last_action":"<script>evil</script>"}}'
                "}"
            )
            pres_path = Path(fed.federation_dir(tmp)) / "presence.json"
            pres_path.write_text(raw_presence, encoding="utf-8")

            ok_fed, map_fed, _ = fed.read_presence_map_no_symlink(tmp, now_ts=now)
            ok_stu, map_stu, _ = studio_fed._read_presence_map_no_symlink(tmp, now_ts=now)
            self.assertTrue(ok_fed and ok_stu)
            self.assertEqual(map_fed, map_stu)
            self.assertNotIn("SYNTH_LEAK_1", json.dumps(map_fed))

            roster_all = {r["agent_id"]: r for r in fed.list_effective_roster(bus_dir=tmp, include_offline=True, now_ts=now)}
            roster_on = {r["agent_id"]: r for r in fed.list_effective_roster(bus_dir=tmp, include_offline=False, now_ts=now)}

            # Compatibility: `online` preserves `is_enabled`, `include_offline=False` excludes only disabled
            self.assertIn("ag_missing", roster_on)
            self.assertNotIn("ag_disabled", roster_on)
            self.assertIn("ag_disabled", roster_all)
            self.assertFalse(roster_all["ag_disabled"]["online"])
            self.assertFalse(roster_all["ag_disabled"]["enabled"])
            self.assertEqual("disabled", roster_all["ag_disabled"]["presence_status"])
            self.assertFalse(roster_all["ag_disabled"]["presence_online"])

            self.assertTrue(roster_all["ag_fresh"]["online"])
            self.assertTrue(roster_all["ag_fresh"]["presence_online"])
            self.assertEqual("online", roster_all["ag_fresh"]["presence_status"])
            self.assertEqual(10.0, roster_all["ag_fresh"]["last_seen_age_s"])
            self.assertEqual("progress", roster_all["ag_fresh"]["last_action"])

            self.assertEqual("online", roster_all["ag_ttl_edge"]["presence_status"])
            self.assertEqual("stale", roster_all["ag_stale"]["presence_status"])
            self.assertFalse(roster_all["ag_stale"]["presence_online"])
            self.assertTrue(roster_all["ag_stale"]["online"])

            self.assertEqual("never_seen", roster_all["ag_missing"]["presence_status"])
            self.assertIsNone(roster_all["ag_missing"]["last_seen_at"])
            self.assertIsNone(roster_all["ag_missing"]["last_seen_age_s"])
            self.assertEqual("", roster_all["ag_missing"]["last_action"])

            self.assertEqual("online", roster_all["ag_skew_ok"]["presence_status"])
            self.assertEqual(0.0, roster_all["ag_skew_ok"]["last_seen_age_s"])

            for bad_id in ("ag_skew_bad", "ag_nan", "ag_inf", "ag_bool", "ag_neg"):
                self.assertEqual("never_seen", roster_all[bad_id]["presence_status"], bad_id)
                self.assertFalse(roster_all[bad_id]["presence_online"], bad_id)

            self.assertEqual("", roster_all["ag_unknown_act"]["last_action"])
            self.assertNotIn("<script>", json.dumps(roster_all["ag_unknown_act"]))

    def test_c6_progress_redaction_validation_limits_and_history_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            toks = _seed_pull_cluster(tmp)
            with _RunningHub(bus_dir=tmp, presence_flush_interval_sec=0.0) as rh:
                jid = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])

                # 1. Secret redaction BEFORE truncation across all 5 outlets
                synth_bearer = "SynthBearer" + "Value998877"
                synth_api = "sk-" + "synthkey-abcdef1234567890"
                synth_pw = "SynthPass" + "Word_42!"
                synth_fed = "agy_fed_" + "worker_a.tid99.synthvalue999"
                step_with_secret = ("x" * 110) + f" Bearer {synth_bearer} password={synth_pw} " + synth_fed
                msg_with_secret = (
                    f"Bearer {synth_bearer} api_key={synth_api} password={synth_pw} "
                    f"token={synth_fed} " + ("中文进度🚀" * 150)
                )
                st_ok, _, b_ok = rh.request(
                    "POST",
                    f"/hub/v1/jobs/{jid}/progress",
                    token=toks["tok_a"],
                    body={"percent": 0, "step": step_with_secret, "message": msg_with_secret, "completed": 0, "total": 10},
                )
                self.assertEqual(200, st_ok, b_ok)
                self.assertEqual(0, b_ok["progress"])
                self.assertLessEqual(len(b_ok["progress_detail"]["step"]), fed.PROGRESS_STEP_MAX_CHARS)
                self.assertLessEqual(len(b_ok["progress_detail"]["message"]), fed.PROGRESS_MESSAGE_MAX_CHARS)

                # Verify zero synthetic secrets across response, pull_queue, bot_bus, history, and audit
                pq_txt = (Path(fed.pull_queue_dir(tmp)) / f"{jid}.json").read_text(encoding="utf-8")
                bus_txt = (Path(tmp) / "jobs" / f"{jid}.json").read_text(encoding="utf-8")
                audit_txt = (Path(fed.federation_dir(tmp)) / "audit.jsonl").read_text(encoding="utf-8")
                resp_txt = json.dumps(b_ok, ensure_ascii=False)
                for sec in (synth_bearer, synth_api, synth_pw, synth_fed, toks["tok_a"]):
                    for outlet_name, txt in (("response", resp_txt), ("pull_queue", pq_txt), ("bot_bus", bus_txt), ("audit", audit_txt)):
                        self.assertNotIn(sec, txt, f"Secret leaked in {outlet_name}")

                # 2. Numeric/type/field validation -> 400 with zero partial commit
                bad_payloads = [
                    {"percent": 10**400},
                    {"untrusted_field_marker": 1},
                    {},
                    {"unknown": 1},
                    {"percent": 10, "actor": "worker_a"},
                    {"percent": -0.1},
                    {"percent": 100.1},
                    {"percent": True},
                    {"percent": "50"},
                    {"completed": -1, "total": 5},
                    {"completed": 1.5, "total": 5},
                    {"completed": True, "total": 5},
                    {"completed": 6, "total": 5},
                    {"total": -1},
                    {"step": 123},
                    {"message": ["not", "str"]},
                ]
                for bad in bad_payloads:
                    st_bad, _, err = rh.request("POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"], body=bad)
                    self.assertNotIn("untrusted_field_marker", json.dumps(err))
                    self.assertEqual(400, st_bad, f"Expected 400 for {bad!r}")

                for non_obj in (b"[1,2]", b'"hello"', b"123", b"null", b'{"percent":NaN}', b'{"percent":Infinity}'):
                    st_nb, _, _ = rh.request_raw("POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"], raw_body=non_obj)
                    self.assertEqual(400, st_nb, f"Expected 400 for {non_obj!r}")

                # 3. Body byte limit boundary (±1 around PROGRESS_BODY_MAX_BYTES = 8192)
                prefix = b'{"step":"ok","message":"'
                suffix = b'"}'
                exact_pad = fed.PROGRESS_BODY_MAX_BYTES - len(prefix) - len(suffix)
                st_eq, _, _ = rh.request_raw(
                    "POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"],
                    raw_body=prefix + (b"a" * exact_pad) + suffix,
                )
                self.assertEqual(200, st_eq)
                st_over, _, _ = rh.request_raw(
                    "POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"],
                    raw_body=prefix + (b"a" * (exact_pad + 1)) + suffix,
                )
                self.assertEqual(400, st_over)

                # 4. History cap H + 1 (PROGRESS_HISTORY_MAX = 20)
                for idx in range(fed.PROGRESS_HISTORY_MAX + 5):
                    st_h, _, b_h = rh.request(
                        "POST", f"/hub/v1/jobs/{jid}/progress", token=toks["tok_a"],
                        body={"percent": idx, "step": f"s-{idx}"},
                    )
                    self.assertEqual(200, st_h)
                    self.assertLessEqual(b_h["history_count"], fed.PROGRESS_HISTORY_MAX)
                pj_hist = fed.PullWorkerQueue(tmp).get(jid)["progress_history"]
                self.assertEqual(fed.PROGRESS_HISTORY_MAX, len(pj_hist))
                self.assertEqual(f"s-{fed.PROGRESS_HISTORY_MAX + 4}", pj_hist[-1]["step"])

    def test_c7_heal_requires_full_scope(self):
        allowed = hub.ExternalWorkerDispatcher._has_live_full_token
        for records in (None, [], [{"scope": "peek"}], [{"scope": "invalid"}],
                        [{"scope": "full", "revoked_at": 1}], [{"scope": "full", "expires_at": 1}]):
            self.assertFalse(allowed(records))
        self.assertTrue(allowed([{"scope": "full"}]))

    def test_queue_enumeration_budget(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(fed.pull_queue_dir(tmp)).mkdir(parents=True)

            def entries():
                for _ in range(1001):
                    yield Path("ignored.tmp")
                self.fail("enumerated past truncation sentinel")

            with mock.patch.object(os, "scandir") as scan:
                scan.return_value.__enter__.return_value = entries()
                self.assertEqual((True, {}, "PULL_QUEUE_TRUNCATED"), fed.read_pull_queue_map_no_symlink(tmp, max_files=100000))

    def test_c7_dispatcher_self_healing_concurrency_and_reaper_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            toks = _seed_pull_cluster(tmp)
            owner = fed.make_owner_auth("owner_root")
            with _RunningHub(bus_dir=tmp) as rh:
                # 1. Construct drift: pull=claimed (with saved progress), bus=queued
                st_d, _, b_d = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_a", "prompt": "heal drift task", "team_id": "team-alpha", "wait": False},
                )
                self.assertEqual(200, st_d)
                jid = b_d["jobs"][0]["job_id"]
                disp1 = hub.ExternalWorkerDispatcher(bus_dir=tmp)
                self.assertEqual(1, disp1.poll_once()["bridged_pull"])

                # Worker claims directly in PullWorkerQueue + reports progress while bot_bus stays queued (drift)
                claimed_pull = fed.PullWorkerQueue(tmp).claim("worker_a", job_id=jid, auth_token=toks["tok_a"])
                self.assertIsNotNone(claimed_pull)
                fed.PullWorkerQueue(tmp).update_progress(
                    jid, "worker_a", {"percent": 45, "step": "phase2", "message": "working"}, auth_token=toks["tok_a"]
                )
                with bot_bus.bind_bus_dir(tmp):
                    self.assertEqual("queued", bot_bus.get_job(jid)["status"])

                # Simulate Dispatcher restart: fresh dispatcher polls 3 times
                disp2 = hub.ExternalWorkerDispatcher(bus_dir=tmp)
                import fcntl
                claim = bot_bus.claim_job

                def check_claim(*args, **kwargs):
                    for name in (fed.lock_file_path(tmp), fed.PullWorkerQueue(tmp).lock_path, Path(tmp) / "bus.lock"):
                        with open(name) as probe, self.assertRaises(BlockingIOError, msg=str(name)):
                            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return claim(*args, **kwargs)

                with mock.patch.object(bot_bus, "claim_job", check_claim):
                    s1 = disp2.poll_once()
                self.assertEqual(1, s1["pull_healed"])
                self.assertEqual(0, s1["bridged_pull"])
                with bot_bus.bind_bus_dir(tmp):
                    bj = bot_bus.get_job(jid)
                    self.assertEqual("running", bj["status"])
                    self.assertEqual(0, bj["worker_pid"])
                    self.assertTrue(bj["worker_remote"])
                    self.assertEqual(45, bj["progress"])
                    started_t0 = bj["started_at"]

                s2 = disp2.poll_once()
                s3 = disp2.poll_once()
                self.assertEqual(0, s2["pull_healed"])
                self.assertEqual(0, s3["pull_healed"])
                with bot_bus.bind_bus_dir(tmp):
                    bj_after = bot_bus.get_job(jid)
                    self.assertEqual(started_t0, bj_after["started_at"])
                    self.assertEqual(45, bj_after["progress"])

                # 2. Zombie reaper safety: remote running job with empty /proc (no Hub PID) MUST NOT be reaped
                empty_proc = Path(tmp) / "fake_proc"
                empty_proc.mkdir()
                with bot_bus.bind_bus_dir(tmp):
                    reaped = bot_bus.reap_zombie_jobs(now=started_t0 + 60.0, grace_sec=15.0, proc_root=str(empty_proc))
                    self.assertEqual([], reaped)
                    self.assertEqual("running", bot_bus.get_job(jid)["status"])

                # 3. Concurrent dual poll_once() on fresh drift job (no deadlock, deterministic single heal)
                st_d2, _, b_d2 = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_a", "prompt": "concurrent heal", "team_id": "team-alpha", "wait": False},
                )
                jid_conc = b_d2["jobs"][0]["job_id"]
                disp2.poll_once()
                fed.PullWorkerQueue(tmp).claim("worker_a", job_id=jid_conc, auth_token=toks["tok_a"])
                barrier = threading.Barrier(2)
                heal_counts: List[int] = []

                def _conc_poll():
                    d = hub.ExternalWorkerDispatcher(bus_dir=tmp)
                    barrier.wait(timeout=5.0)
                    heal_counts.append(d.poll_once()["pull_healed"])

                t1 = threading.Thread(target=_conc_poll)
                t2 = threading.Thread(target=_conc_poll)
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)
                self.assertEqual(1, sum(heal_counts))

                # 4. Negative guards: cancelled/terminal bus, target mismatch, disabled/revoked agent, failed claim_job
                # 4a. Bus already cancelled
                st_dc, _, b_dc = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_a", "prompt": "bus cancelled drift", "team_id": "team-alpha", "wait": False},
                )
                jid_bc = b_dc["jobs"][0]["job_id"]
                disp2.poll_once()
                fed.PullWorkerQueue(tmp).claim("worker_a", job_id=jid_bc, auth_token=toks["tok_a"])
                with bot_bus.bind_bus_dir(tmp):
                    bot_bus.finish_job(jid_bc, status="cancelled", error="cancelled")
                self.assertEqual(0, disp2.poll_once()["pull_healed"])
                with bot_bus.bind_bus_dir(tmp):
                    self.assertEqual("cancelled", bot_bus.get_job(jid_bc)["status"])

                # 4b. Target mismatch
                st_dm, _, b_dm = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_a", "prompt": "mismatch drift", "team_id": "team-alpha", "wait": False},
                )
                jid_mm = b_dm["jobs"][0]["job_id"]
                disp2.poll_once()
                fed.PullWorkerQueue(tmp).claim("worker_a", job_id=jid_mm, auth_token=toks["tok_a"])
                p_mm_path = Path(fed.pull_queue_dir(tmp)) / f"{jid_mm}.json"
                p_mm = json.loads(p_mm_path.read_text(encoding="utf-8"))
                p_mm["target_agent_id"] = "worker_b"
                p_mm_path.write_text(json.dumps(p_mm), encoding="utf-8")
                self.assertEqual(0, disp2.poll_once()["pull_healed"])
                with bot_bus.bind_bus_dir(tmp):
                    self.assertEqual("queued", bot_bus.get_job(jid_mm)["status"])

                # 4c. Disabled / revoked worker_b
                st_dr, _, b_dr = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_b", "prompt": "revoked drift", "team_id": "team-alpha", "wait": False},
                )
                jid_rev = b_dr["jobs"][0]["job_id"]
                disp2.poll_once()
                fed.PullWorkerQueue(tmp).claim("worker_b", job_id=jid_rev, auth_token=toks["tok_b"])
                fed.update_agent("worker_b", enabled=False, owner_auth=owner, bus_dir=tmp)
                self.assertEqual(0, disp2.poll_once()["pull_healed"])
                with bot_bus.bind_bus_dir(tmp):
                    self.assertEqual("queued", bot_bus.get_job(jid_rev)["status"])

                # 4d. claim_job fails -> must NOT force-write running
                st_df, _, b_df = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "worker_a", "prompt": "claim fail drift", "team_id": "team-alpha", "wait": False},
                )
                jid_cf = b_df["jobs"][0]["job_id"]
                disp2.poll_once()
                fed.PullWorkerQueue(tmp).claim("worker_a", job_id=jid_cf, auth_token=toks["tok_a"])
                with mock.patch.object(bot_bus, "claim_job", return_value=None):
                    self.assertEqual(0, disp2.poll_once()["pull_healed"])
                with bot_bus.bind_bus_dir(tmp):
                    self.assertEqual("queued", bot_bus.get_job(jid_cf)["status"])

    def test_c8_summary_regression_parity_and_export_integrity(self) -> None:
        # 1. Fixed clock summarize_job_brief tests (missing/malformed timestamps + progress=0 + terminal retention)
        fixed_now = 1760002000.0
        q_brief = bot_bus.summarize_job_brief(
            {"job_id": "j-q", "target_bot": "w1", "status": "queued", "created_at": fixed_now - 25.0},
            now=fixed_now,
        )
        self.assertEqual(fixed_now - 25.0, q_brief["created_at"])
        self.assertIsNone(q_brief["started_at"])
        self.assertEqual(25.0, q_brief["queued_age_s"])
        self.assertIsNone(q_brief["running_age_s"])
        self.assertIsNone(q_brief["progress"])

        r_brief = bot_bus.summarize_job_brief(
            {
                "job_id": "j-r",
                "target_bot": "w1",
                "status": "running",
                "created_at": fixed_now - 40.0,
                "started_at": fixed_now - 12.0,
                "progress": 0,
                "progress_updated_at": fixed_now - 2.0,
                "progress_detail": {"percent": 0, "step": "init", "updated_at": fixed_now - 2.0},
            },
            now=fixed_now,
        )
        self.assertEqual(0, r_brief["progress"])
        self.assertEqual(0, r_brief["progress_detail"]["percent"])
        self.assertIsNone(r_brief["queued_age_s"])
        self.assertEqual(12.0, r_brief["running_age_s"])
        self.assertEqual(fixed_now - 2.0, r_brief["progress_updated_at"])

        t_brief = bot_bus.summarize_job_brief(
            {
                "job_id": "j-t",
                "target_bot": "w1",
                "status": "done",
                "created_at": fixed_now - 50.0,
                "started_at": fixed_now - 30.0,
                "finished_at": fixed_now - 5.0,
                "progress": 100,
                "progress_updated_at": fixed_now - 6.0,
                "progress_detail": {"percent": 100, "step": "complete", "updated_at": fixed_now - 6.0},
            },
            now=fixed_now,
        )
        self.assertEqual("done", t_brief["status"])
        self.assertEqual(100, t_brief["progress"])
        self.assertEqual(fixed_now - 6.0, t_brief["progress_updated_at"])
        self.assertIsNone(t_brief["running_age_s"])
        self.assertIsNone(t_brief["queued_age_s"])
        self.assertEqual(25.0, t_brief["duration_s"])

        bad_brief = bot_bus.summarize_job_brief(
            {
                "job_id": "j-bad",
                "target_bot": "w1",
                "status": "running",
                "created_at": float("nan"),
                "started_at": float("inf"),
                "finished_at": -10,
                "progress": 0.0,
            },
            now=fixed_now,
        )
        self.assertIsNone(bad_brief["created_at"])
        self.assertIsNone(bad_brief["started_at"])
        self.assertIsNone(bad_brief["running_age_s"])
        self.assertEqual(0, bad_brief["progress"])

        # 2. Cross-entrypoint federation summary parity + non-pull exclusion
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True):
            toks = _seed_pull_cluster(tmp)
            owner = fed.make_owner_auth("owner_root")
            fed.register_agent(
                "local_w",
                kind="agy_local",
                driver="agy",
                transport="local_cli",
                trust_level="local_worker",
                capabilities={"can_dispatch": False, "can_receive": True},
                owner_auth=owner,
                bus_dir=tmp,
            )
            fed.add_team_member("team-alpha", "local_w", owner_auth=owner, bus_dir=tmp)

            with _RunningHub(bus_dir=tmp, presence_flush_interval_sec=0.0) as rh:
                jid_pull = _dispatch_and_claim_pull(rh, tmp, tok_lead=toks["tok_lead"], tok_worker=toks["tok_a"])
                rh.request("POST", f"/hub/v1/jobs/{jid_pull}/progress", token=toks["tok_a"], body={"percent": 0, "step": "boot"})

                # Dispatch a non-pull local job
                st_loc, _, b_loc = rh.request(
                    "POST", "/hub/v1/dispatch", token=toks["tok_lead"],
                    body={"bot": "local_w", "prompt": "local work", "team_id": "team-alpha", "wait": False},
                )
                self.assertEqual(200, st_loc)
                jid_loc = b_loc["jobs"][0]["job_id"]

                # Hub GET /hub/v1/jobs/<id>
                st_hg, _, b_hg = rh.request("GET", f"/hub/v1/jobs/{jid_pull}", token=toks["tok_lead"])
                self.assertEqual(200, st_hg)
                st_hl, _, b_hl = rh.request("GET", f"/hub/v1/jobs/{jid_loc}", token=toks["tok_lead"])
                self.assertEqual(200, st_hl)
                self.assertNotIn("federation", b_hl["job"])

                # MCP team_job status & list
                mcp_env = _clean_env(
                    {
                        "AGY_BOT_BUS_DIR": tmp,
                        "AGY_BOT_BUS_ENABLE": "1",
                        "AGY_BOT_BUS_ROLE": "coordinator",
                        "AGY_BOT_HANDLE": "coord_lead",
                        "AGY_FEDERATION_TOKEN": toks["tok_lead"],
                    }
                )
                with mock.patch.dict(os.environ, mcp_env, clear=True):
                    mcp_status = json.loads(bot_bus_mcp._handle_team_job({"action": "status", "job_id": jid_pull})["content"][0]["text"])
                    mcp_list = json.loads(bot_bus_mcp._handle_team_job({"action": "list", "limit": 20})["content"][0]["text"])
                    mcp_loc = json.loads(bot_bus_mcp._handle_team_job({"action": "status", "job_id": jid_loc})["content"][0]["text"])

                mcp_list_pull = next(j for j in mcp_list["jobs"] if j["job_id"] == jid_pull)
                mcp_list_loc = next(j for j in mcp_list["jobs"] if j["job_id"] == jid_loc)
                self.assertNotIn("federation", mcp_loc)
                self.assertNotIn("federation", mcp_list_loc)

                # Compare federation summaries across all 3 entrypoints (ignoring minor age float jitter)
                for src in (b_hg["job"]["federation"], mcp_status["federation"], mcp_list_pull["federation"]):
                    self.assertEqual("claimed", src["pull_status"])
                    self.assertEqual(0, src["progress"])
                    self.assertEqual("boot", src["progress_detail"]["step"])
                    self.assertEqual("online", src["target_presence"]["presence_status"])
                    self.assertEqual("progress", src["target_presence"]["last_action"])

        # 3. Export whitelist includes this test suite
        import verify_gate
        test_file = "tests/test_federation_observability.py"
        if export_public is not None:
            self.assertIn(test_file, export_public.CORE_SYNC_EXACT)
            self.assertIn("studio/federation_presence.py", export_public.CORE_SYNC_EXACT)
        for scope in ("bridge", "security", "studio"):
            self.assertIn(test_file, [rel for _, rel in verify_gate.collect_scope_unittest_plan(REPO_ROOT, scope)])


if __name__ == "__main__":
    unittest.main()

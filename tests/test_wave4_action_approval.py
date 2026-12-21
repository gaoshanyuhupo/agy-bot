#!/usr/bin/env python3
"""Comprehensive Prod-Release tests for Wave 4 (AP1-AP8):
- AP1: Exact (action, args, actor_id, team_id) canonical hash binding & tamper resistance
- AP2: TTL expiration, single-use consume, concurrent Barrier(N) TOCTOU anti-replay
- AP3: Telegram approval card (<=64B) & strict admin-only callback RBAC (zero uid fallback)
- AP4: High-risk write interception across bot_bus, bot_bus_mcp, HostBridge REST & MCP
- AP5: Hardened atomic approval storage (0o700/0o600, anti-symlink, anti-FIFO, bad JSON, DoS cap)
- AP6: Deterministic config_fingerprint persistence & zero-secret boundary (both dispatch entries)
- AP7: retry_job & _execute_bus_job config-fingerprint drift fail-closed, legacy compat & override
- AP8: Deployment topology registration parity & flat/package import compatibility
"""

from __future__ import annotations

import ast
import importlib
import importlib.util
import json
import os
import stat
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_bridge_submodule(name: str):
    """Load `bridge/<name>.py` safely even when `sys.modules['bridge']` is `bridge/bridge.py`."""
    pkg_key = f"bridge.{name}"
    existing = sys.modules.get(pkg_key) or sys.modules.get(name)
    if existing is not None:
        sys.modules.setdefault(name, existing)
        sys.modules.setdefault(pkg_key, existing)
        return existing
    orig_path = list(sys.path)
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.insert(0, str(BRIDGE_DIR))
        mod = importlib.import_module(name)
        sys.modules.setdefault(pkg_key, mod)
        return mod
    finally:
        sys.path[:] = orig_path


_BRIDGE_HOST_SINGLETONS = (
    "job_queue",
    "agent_driver",
    "live_streamer",
    "studio_ipc_handlers",
    "tg_transport",
    "browser_panel",
)
_SAVED_SINGLETON_HOSTS: list[tuple[object, object]] = []


def _load_bridge_main_module():
    """Return `bridge/bridge.py` without clobbering an already-bound `sys.modules['bridge']`."""
    existing = sys.modules.get("bridge")
    if existing is not None and hasattr(existing, "_BRIDGE_HOST") and hasattr(existing, "_execute_bus_job"):
        return existing
    cached = sys.modules.get("_wave4_bridge_main")
    if cached is not None:
        return cached
    saved_hosts: list[tuple[object, object]] = []
    seen_mods: set[int] = set()
    for mod_name in _BRIDGE_HOST_SINGLETONS:
        for key in (mod_name, f"bridge.{mod_name}"):
            m = sys.modules.get(key)
            if m is not None and id(m) not in seen_mods and hasattr(m, "bind_host"):
                seen_mods.add(id(m))
                saved_hosts.append((m, getattr(m, "_host", None)))
    spec = importlib.util.spec_from_file_location("_wave4_bridge_main", str(BRIDGE_DIR / "bridge.py"))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    orig_path = list(sys.path)
    orig_env = {
        k: os.environ.get(k)
        for k in ("TG_BOT_TOKEN", "AGY_TG_ALLOWED_CHATS", "AGY_BOT_BUS_DIR")
    }
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.insert(0, str(BRIDGE_DIR))
        os.environ.setdefault("TG_BOT_TOKEN", "123456:DUMMY_TEST_TOKEN_FOR_UNITTEST")
        os.environ.setdefault("AGY_TG_ALLOWED_CHATS", "-501,-502,9001")
        spec.loader.exec_module(mod)
        sys.modules["_wave4_bridge_main"] = mod
        _SAVED_SINGLETON_HOSTS.extend(saved_hosts)
        return mod
    finally:
        sys.path[:] = orig_path
        for k, v in orig_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


def tearDownModule():
    """Restore any pre-existing singleton host bindings if `_wave4_bridge_main` was loaded."""
    while _SAVED_SINGLETON_HOSTS:
        mod, prev_host = _SAVED_SINGLETON_HOSTS.pop()
        if prev_host is not None and hasattr(mod, "bind_host"):
            mod.bind_host(prev_host)


action_approval = _load_bridge_submodule("action_approval")
access_control = _load_bridge_submodule("access_control")
bot_bus = _load_bridge_submodule("bot_bus")
bot_bus_mcp = _load_bridge_submodule("bot_bus_mcp")
federation_registry = _load_bridge_submodule("federation_registry")
federation_hub = _load_bridge_submodule("federation_hub")
mcp_tool_discovery = _load_bridge_submodule("mcp_tool_discovery")


def _http_post_json(
    url: str,
    payload: dict,
    *,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return int(resp.status), json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        with exc:
            body = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), json.loads(body)


_SCRUB_ENV_KEYS = (
    "AGY_UNTRUSTED_SESSION",
    "AGY_MEMORY_READONLY",
    "AGY_TRUST_LEVEL",
    "AGY_MAX_RUNTIME_MODE",
    "AGY_RBAC_ROLE",
    "AGY_BOT_TEAM_ID",
    "AGY_AGENT_ORIGIN",
    "AGY_BOT_BUS_ENABLE",
    "AGY_BOT_BUS_ROLE",
    "AGY_BOT_BUS_DIR",
    "AGY_BOT_CHAIN",
    "AGY_BOT_CHAIN_ID",
    "AGY_BOT_SCOPE_KEY",
    "AGY_BOT_CHAT_ID",
    "AGY_BOT_THREAD_ID",
    "AGY_BOT_ORIGIN_MSG_ID",
    "AGY_BOT_MENTION_HOP",
    "AGY_BOT_HANDLE",
    "AGY_FEDERATION_TOKEN",
    "AGY_REQUIRE_ACTION_APPROVAL",
    "AGY_STRICT_CONFIG_FINGERPRINT",
)


def _clean_env_dict() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV_KEYS}


def _register_host_agent(bus_dir: str, agent_id: str, *, allowed_teams: list[str] | None = None) -> str:
    owner = federation_registry.make_owner_auth("owner")
    federation_registry.register_agent(
        agent_id,
        kind="hermes_remote",
        endpoint_url=f"https://{agent_id}.example.com",
        trust_level="remote_trusted",
        capabilities={"can_dispatch": True, "can_receive": True, "allowed_teams": allowed_teams or []},
        owner_auth=owner,
        bus_dir=bus_dir,
    )
    return str(federation_registry.mint_agent_token(agent_id, owner_auth=owner, bus_dir=bus_dir)["token"])


class TestAP1CanonicalHashAndTamper(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store_dir = os.path.join(self._tmp.name, "approvals")
        self.now = 1_700_000_000.0
        self.store = action_approval.ApprovalStore(self.store_dir, now_fn=lambda: self.now)

    def tearDown(self):
        self._tmp.cleanup()

    def test_key_order_invariant_and_approval_id_stripped(self):
        args_a = {"path": "/tmp/a", "mode": 1, "approval_id": "ignored_tok_1234", "nested": {"z": 2, "a": 1}}
        args_b = {"nested": {"a": 1, "z": 2}, "mode": 1, "path": "/tmp/a"}
        h1 = action_approval.compute_action_hash("host_files.write", args_a, "alice", "team-alpha")
        h2 = action_approval.compute_action_hash("host_files.write", args_b, "alice", "team-alpha")
        self.assertEqual(h1, h2)
        self.assertIn("approval_id", args_a)  # caller dict never mutated

    def test_strict_type_distinction_and_non_finite_rejected(self):
        h_int = action_approval.compute_action_hash("act", {"flag": 1}, "alice", "t1")
        h_bool = action_approval.compute_action_hash("act", {"flag": True}, "alice", "t1")
        h_zero = action_approval.compute_action_hash("act", {"flag": 0}, "alice", "t1")
        h_false = action_approval.compute_action_hash("act", {"flag": False}, "alice", "t1")
        h_float = action_approval.compute_action_hash("act", {"flag": 1.0}, "alice", "t1")
        self.assertNotEqual(h_int, h_bool)
        self.assertNotEqual(h_zero, h_false)
        self.assertNotEqual(h_int, h_float)
        for bad_val in (float("nan"), float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                action_approval.compute_action_hash("act", {"x": bad_val}, "alice", "t1")

    def test_five_tamper_variants_fail_closed_without_destroying_record(self):
        base_args = {"job_id": "job-1", "force": True, "count": 1}
        rec = self.store.request_approval(
            "team_job.cleanup_worktree", base_args, "alice", "team-a", origin_chat_id=-501
        )
        aid = rec["approval_id"]
        self.store.decide_approval(aid, "approve", decided_by="admin1", chat_id=-501)

        # 1. param value changed
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            self.store.verify_and_consume(
                aid, "team_job.cleanup_worktree", {"job_id": "job-2", "force": True, "count": 1}, "alice", "team-a"
            )
        self.assertEqual(ctx.exception.error_code, "APPROVAL_HASH_MISMATCH")

        # 2. add/remove key, 1 vs True, NaN/Inf
        for bad_args in (
            {"job_id": "job-1", "force": True, "count": 1, "extra": "x"},
            {"job_id": "job-1", "force": True},
            {"job_id": "job-1", "force": True, "count": True},
            {"job_id": "job-1", "force": True, "count": float("nan")},
            {"job_id": "job-1", "force": True, "count": float("inf")},
        ):
            with self.assertRaises(action_approval.ApprovalError) as ctx:
                self.store.verify_and_consume(aid, "team_job.cleanup_worktree", bad_args, "alice", "team-a")
            self.assertEqual(ctx.exception.error_code, "APPROVAL_HASH_MISMATCH")

        # 3. wrong actor_id
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            self.store.verify_and_consume(aid, "team_job.cleanup_worktree", base_args, "bob", "team-a")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_SCOPE_MISMATCH")

        # 4. wrong team_id
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            self.store.verify_and_consume(aid, "team_job.cleanup_worktree", base_args, "alice", "team-b")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_SCOPE_MISMATCH")

        # 5. wrong action
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            self.store.verify_and_consume(aid, "team_job.reconcile", base_args, "alice", "team-a")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_HASH_MISMATCH")

        # Original approval MUST still be intact and consumable with exact args
        still = self.store.get_approval(aid)
        self.assertIsNotNone(still)
        self.assertEqual(still["status"], "approved")
        consumed = self.store.verify_and_consume(aid, "team_job.cleanup_worktree", base_args, "alice", "team-a")
        self.assertEqual(consumed["status"], "consumed")


class TestAP2ExpirySingleUseAndConcurrency(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store_dir = os.path.join(self._tmp.name, "approvals")
        self.now = 1_700_000_000.0
        self.store = action_approval.ApprovalStore(
            self.store_dir, default_ttl_sec=60.0, now_fn=lambda: self.now
        )

    def tearDown(self):
        self._tmp.cleanup()

    def test_expired_approved_record_rejected(self):
        args = {"command": "echo hi"}
        rec = self.store.request_approval("host_exec", args, "alice", "t1", origin_chat_id=-501)
        aid = rec["approval_id"]
        self.store.decide_approval(aid, "approve", decided_by="admin1", chat_id=-501)
        self.now += 61.0  # past TTL
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            self.store.verify_and_consume(aid, "host_exec", args, "alice", "t1")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_EXPIRED")
        self.assertEqual(self.store.get_approval(aid)["status"], "expired")

    def test_replay_after_consume_rejected(self):
        args = {"command": "echo once"}
        rec = self.store.request_approval("host_exec", args, "alice", "t1", origin_chat_id=-501)
        aid = rec["approval_id"]
        self.store.decide_approval(aid, "approve", decided_by="admin1", chat_id=-501)
        self.store.verify_and_consume(aid, "host_exec", args, "alice", "t1")
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            self.store.verify_and_consume(aid, "host_exec", args, "alice", "t1")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_ALREADY_CONSUMED")

    def test_concurrent_barrier_exactly_one_wins(self):
        args = {"command": "write-once"}
        rec = self.store.request_approval("host_exec", args, "alice", "t1", origin_chat_id=-501)
        aid = rec["approval_id"]
        self.store.decide_approval(aid, "approve", decided_by="admin1", chat_id=-501)

        n_threads = 6
        barrier = threading.Barrier(n_threads)
        lock = threading.Lock()
        successes = 0
        denials = 0
        side_effects = 0

        def worker():
            nonlocal successes, denials, side_effects
            barrier.wait()
            try:
                self.store.verify_and_consume(aid, "host_exec", args, "alice", "t1")
            except action_approval.ApprovalError as exc:
                if exc.error_code == "APPROVAL_ALREADY_CONSUMED":
                    with lock:
                        denials += 1
                else:
                    raise
                return
            with lock:
                successes += 1
                side_effects += 1

        threads = [threading.Thread(target=worker) for _ in range(n_threads)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10.0)

        self.assertEqual(successes, 1)
        self.assertEqual(denials, n_threads - 1)
        self.assertEqual(side_effects, 1)


class TestAP3TelegramCardAndAdminCallbackRBAC(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.bus_dir = os.path.join(self._tmp.name, "bus")
        os.makedirs(self.bus_dir, mode=0o700, exist_ok=True)
        self.now = 1_700_000_000.0
        self.store = action_approval.ApprovalStore(
            os.path.join(self.bus_dir, "approvals"),
            default_ttl_sec=120.0,
            now_fn=lambda: self.now,
        )
        self.br = _load_bridge_main_module()

    def tearDown(self):
        self._tmp.cleanup()

    def test_card_callback_length_redaction_and_readonly_block(self):
        secret_tok = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
        rec = self.store.request_approval(
            "host_exec",
            {"command": f"curl -H 'Authorization: Bearer {secret_tok}' https://example.com"},
            "alice",
            "team-a",
            origin_chat_id=-501,
            summary=f"run with token={secret_tok}",
        )
        html_text, kb = action_approval.build_telegram_approval_card(rec)
        self.assertNotIn(secret_tok, html_text)
        self.assertIn("REDACTED", html_text)
        buttons = kb["inline_keyboard"][0]
        for btn in buttons:
            cb_data = btn["callback_data"]
            self.assertLessEqual(len(cb_data.encode("utf-8")), 64)
            self.assertNotIn(secret_tok, cb_data)
            self.assertNotIn("/", cb_data)
            # Access control MUST NEVER whitelist apv: prefixes for readonly
            allowed, _ = access_control.is_callback_allowed_for_role("readonly", cb_data)
            self.assertFalse(allowed)

    def test_five_malicious_callbacks_fail_closed_and_admin_succeeds(self):
        rec = self.store.request_approval(
            "host_exec", {"command": "id"}, "alice", "team-a", origin_chat_id=-501
        )
        aid = rec["approval_id"]
        cb_yes = action_approval.build_approval_callback_data(aid, "approve")
        answers: list[dict] = []

        def fake_tg(method, **kwargs):
            if method == "answerCallbackQuery":
                answers.append(kwargs)
            return {"ok": True, "result": {}}

        with (
            mock.patch.object(self.br, "tg", side_effect=fake_tg),
            mock.patch.object(self.br, "_default_approval_store", return_value=self.store),
            mock.patch.object(self.br, "ALLOWED", {-501, -502, 9001}),
            mock.patch.object(self.br, "ALLOWED_USERS", {9001, 9002}),
            mock.patch.object(self.br, "ADMIN_USERS", {9001}),
            mock.patch.object(self.br, "READONLY_USERS", {9002}),
            mock.patch.object(self.br, "ALLOW_GROUP_READONLY", True),
        ):
            # 1. readonly user click
            self.br._handle_callback_resolved(
                {"id": "c1", "data": cb_yes, "from": {"id": 9002}, "message": {"chat": {"id": -501}, "message_id": 1}}
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(aid)["status"], "pending")

            # 2. denied user click
            self.br._handle_callback_resolved(
                {"id": "c2", "data": cb_yes, "from": {"id": 9999}, "message": {"chat": {"id": -501}, "message_id": 1}}
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(aid)["status"], "pending")

            # 3. missing message.chat.id attempting from_user.id fallback (even admin user!)
            self.br._handle_callback_resolved(
                {"id": "c3", "data": cb_yes, "from": {"id": 9001}, "message": {"message_id": 1}}
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(aid)["status"], "pending")

            # 4. cross-group origin_chat_id click (admin in another allowed group -502)
            self.br._handle_callback_resolved(
                {"id": "c4", "data": cb_yes, "from": {"id": 9001}, "message": {"chat": {"id": -502}, "message_id": 2}}
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(aid)["status"], "pending")

            # 5. Terminal state (denied / consumed / expired) cannot flip back to approved
            rec_denied = self.store.request_approval("host_exec", {"command": "d"}, "alice", "t1", origin_chat_id=-501)
            self.store.decide_approval(rec_denied["approval_id"], "deny", decided_by="9001", chat_id=-501)
            self.br._handle_callback_resolved(
                {
                    "id": "c5a",
                    "data": action_approval.build_approval_callback_data(rec_denied["approval_id"], "approve"),
                    "from": {"id": 9001},
                    "message": {"chat": {"id": -501}, "message_id": 3},
                }
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(rec_denied["approval_id"])["status"], "denied")

            rec_cons = self.store.request_approval("host_exec", {"command": "c"}, "alice", "t1", origin_chat_id=-501)
            self.store.decide_approval(rec_cons["approval_id"], "approve", decided_by="9001", chat_id=-501)
            self.store.verify_and_consume(rec_cons["approval_id"], "host_exec", {"command": "c"}, "alice", "t1")
            self.br._handle_callback_resolved(
                {
                    "id": "c5b",
                    "data": action_approval.build_approval_callback_data(rec_cons["approval_id"], "approve"),
                    "from": {"id": 9001},
                    "message": {"chat": {"id": -501}, "message_id": 4},
                }
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(rec_cons["approval_id"])["status"], "consumed")

            rec_exp = self.store.request_approval("host_exec", {"command": "e"}, "alice", "t1", origin_chat_id=-501)
            self.now += 200.0
            self.br._handle_callback_resolved(
                {
                    "id": "c5c",
                    "data": action_approval.build_approval_callback_data(rec_exp["approval_id"], "approve"),
                    "from": {"id": 9001},
                    "message": {"chat": {"id": -501}, "message_id": 5},
                }
            )
            self.assertTrue(answers[-1].get("show_alert"))
            self.assertEqual(self.store.get_approval(rec_exp["approval_id"])["status"], "expired")

            # Happy path: fresh record approved by admin in matching origin_chat_id
            rec_ok = self.store.request_approval("host_exec", {"command": "ok"}, "alice", "t1", origin_chat_id=-501)
            self.br._handle_callback_resolved(
                {
                    "id": "c6",
                    "data": action_approval.build_approval_callback_data(rec_ok["approval_id"], "approve"),
                    "from": {"id": 9001, "username": "admin_boss"},
                    "message": {"chat": {"id": -501}, "message_id": 6},
                }
            )
            self.assertFalse(answers[-1].get("show_alert", False))
            self.assertEqual(self.store.get_approval(rec_ok["approval_id"])["status"], "approved")


class TestAP4HighRiskWriteInterception(unittest.TestCase):
    def setUp(self):
        self._env_patch = mock.patch.dict(os.environ, _clean_env_dict(), clear=True)
        self._env_patch.start()
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.bus_dir = os.path.join(self.root, "bus")
        os.makedirs(self.bus_dir, mode=0o700, exist_ok=True)
        self.target_file = os.path.join(self.root, "guarded.txt")
        self.store = action_approval.ApprovalStore(os.path.join(self.bus_dir, "approvals"))
        self.token = _register_host_agent(self.bus_dir, "ops_bot", allowed_teams=["team-ops"])

    def tearDown(self):
        self._tmp.cleanup()
        self._env_patch.stop()

    def test_host_bridge_rest_and_mcp_share_gate_and_readonly_bypass_free(self):
        server = federation_hub.FederationHubServer(
            host="127.0.0.1",
            port=0,
            bus_dir=self.bus_dir,
            repo_root=self.root,
            home_dir=self.root,
            reload_sentinel_dir=os.path.join(self.root, "sentinels"),
            env={"AGY_REQUIRE_ACTION_APPROVAL": "1"},
        )
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        hdrs = {"Authorization": f"Bearer {self.token}"}
        try:
            # Read-only host_files(stat) is NOT gated
            st_code, st_body = _http_post_json(
                f"{base}/hub/v1/host/files", {"action": "stat", "path": self.target_file}, headers=hdrs
            )
            self.assertEqual(st_code, 200)
            self.assertFalse(st_body["exists"])

            # Write host_files(write) via REST requires approval & has zero side effects
            write_args = {"action": "write", "path": self.target_file, "content": "hello-guarded"}
            wc, wb = _http_post_json(f"{base}/hub/v1/host/files", write_args, headers=hdrs)
            self.assertEqual(wc, 403)
            self.assertEqual(wb["error"], "APPROVAL_REQUIRED")
            self.assertIn("approval_id", wb)
            self.assertIn("action_hash", wb)
            self.assertIn("expires_at", wb)
            self.assertFalse(os.path.exists(self.target_file))

            # Approve and consume via MCP /hub/mcp (proving shared gate & store)
            store = action_approval.ApprovalStore(os.path.join(self.bus_dir, "approvals"))
            store.decide_approval(wb["approval_id"], "approve", decided_by="admin", chat_id=-501)
            mcp_args = dict(write_args, approval_id=wb["approval_id"])
            mc, mb = _http_post_json(
                f"{base}/hub/mcp",
                {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "host_files", "arguments": mcp_args}},
                headers=hdrs,
            )
            self.assertEqual(mc, 200)
            self.assertFalse(mb["result"]["isError"])
            self.assertTrue(os.path.isfile(self.target_file))
            self.assertEqual(Path(self.target_file).read_text(encoding="utf-8"), "hello-guarded")

            # host_exec via MCP also gated with structured APPROVAL_REQUIRED in error.data
            ec, eb = _http_post_json(
                f"{base}/hub/mcp",
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "host_exec", "arguments": {"argv": ["echo", "hi"]}}},
                headers=hdrs,
            )
            self.assertEqual(ec, 403)
            self.assertEqual(eb["error"]["data"]["code"], "APPROVAL_REQUIRED")
            self.assertIn("approval_id", eb["error"]["data"])
            self.assertIn("action_hash", eb["error"]["data"])

            # host_services write action reload gated (sentinel NOT touched!)
            sentinel_dir = os.path.join(self.root, "sentinels")
            sc, sb = _http_post_json(
                f"{base}/hub/v1/host/services",
                {"action": "reload", "service": "agy-tg-bridge"},
                headers=hdrs,
            )
            self.assertEqual(sc, 403)
            self.assertEqual(sb["error"], "APPROVAL_REQUIRED")
            self.assertFalse(os.path.exists(os.path.join(sentinel_dir, "agy_bridge_reload")))

            # Default OFF (backward compatibility) writes directly without approval
            server_off = federation_hub.FederationHubServer(
                host="127.0.0.1",
                port=0,
                bus_dir=self.bus_dir,
                repo_root=self.root,
                home_dir=self.root,
                reload_sentinel_dir=sentinel_dir,
                env={},
            )
            t2 = threading.Thread(target=server_off.serve_forever, daemon=True)
            t2.start()
            try:
                p2 = server_off.server_address[1]
                f2 = os.path.join(self.root, "compat.txt")
                c2, b2 = _http_post_json(
                    f"http://127.0.0.1:{p2}/hub/v1/host/files",
                    {"action": "write", "path": f2, "content": "compat"},
                    headers=hdrs,
                )
                self.assertEqual(c2, 200)
                self.assertTrue(b2["ok"])
            finally:
                server_off.shutdown()
                server_off.server_close()
                t2.join(timeout=5.0)
        finally:
            server.shutdown()
            server.server_close()
            t.join(timeout=5.0)

    def test_host_services_readonly_not_gated(self):
        bridge_obj = federation_hub.HostServerBridge(
            bus_dir=self.bus_dir,
            repo_root=self.root,
            home_dir=self.root,
            env={"AGY_REQUIRE_ACTION_APPROVAL": "1"},
        )
        auth = {
            "actor_id": "ops_bot",
            "authorized": True,
            "agent": {"enabled": True, "revoked": False, "trust_level": "remote_trusted"},
            "token_verified": True,
            "token_scope": "full",
        }
        fake_proc = types.SimpleNamespace(returncode=0, stdout="ok", stderr="")
        with mock.patch.object(federation_hub.subprocess, "run", return_value=fake_proc):
            res = bridge_obj.host_services(auth, {"action": "status", "service": "agy-tg-bridge"})
            self.assertTrue(res["ok"])
            res_list = bridge_obj.host_services(auth, {"action": "list"})
            self.assertTrue(res_list["ok"])
            res_logs = bridge_obj.host_services(auth, {"action": "logs", "service": "agy-tg-bridge"})
            self.assertTrue(res_logs["ok"])

    def test_team_job_reconcile_and_cleanup_worktree_gate(self):
        with bot_bus.bind_bus_dir(self.bus_dir):
            # Strict bool enforcement on force
            with self.assertRaises(ValueError):
                bot_bus.cleanup_job_worktree("job-x", force=1)  # type: ignore[arg-type]
            with self.assertRaises(ValueError):
                bot_bus.cleanup_job_worktree("job-x", force="true")  # type: ignore[arg-type]

            # Seed an unknown_effect job and config
            bot_bus._atomic_write_json(
                os.path.join(self.bus_dir, "team_config.json"),
                {"bots": {"coord": {"role": "coordinator"}, "worker1": {"role": "worker"}}},
            )
            jres = bot_bus.dispatch_jobs_in_dir(
                self.bus_dir,
                "coord",
                [{"bot": "worker1", "prompt": "hi", "workdir": self.root}],
            )
            jid = jres["jobs"][0]["job_id"]
            with bot_bus._bus_lock():
                j = bot_bus._read_json(bot_bus._job_path(jid))
                j["status"] = "unknown_effect"
                j["worktree_info"] = {"active": True, "path": os.path.join(self.root, "missing-wt")}
                bot_bus._atomic_write_json(bot_bus._job_path(jid), j)

            # reconcile gated when AGY_REQUIRE_ACTION_APPROVAL=1
            env_on = {"AGY_REQUIRE_ACTION_APPROVAL": "1", "AGY_BOT_BUS_ROLE": "coordinator"}
            with self.assertRaises(action_approval.ApprovalError) as ctx:
                bot_bus.reconcile_job(jid, "coord", resolution="error", note="checked", env=env_on)
            self.assertEqual(ctx.exception.error_code, "APPROVAL_REQUIRED")
            self.assertEqual(bot_bus.get_job(jid)["status"], "unknown_effect")

            # Approve & reconcile succeeds
            apv_id = ctx.exception.payload["approval_id"]
            st = action_approval.ApprovalStore(os.path.join(self.bus_dir, "approvals"))
            st.decide_approval(apv_id, "approve", decided_by="admin", chat_id=-501)
            reconciled = bot_bus.reconcile_job(
                jid, "coord", resolution="error", note="checked", env=env_on, approval_id=apv_id
            )
            self.assertEqual(reconciled["status"], "error")

            # cleanup_worktree(force=False) NOT gated even when flag is on; force=True IS gated
            with mock.patch.dict(os.environ, {"AGY_REQUIRE_ACTION_APPROVAL": "1"}, clear=False):
                with self.assertRaises(action_approval.ApprovalError) as ctx_wt:
                    bot_bus.cleanup_job_worktree(jid, force=True, requester_bot="coord")
                self.assertEqual(ctx_wt.exception.error_code, "APPROVAL_REQUIRED")
                ok_no_force = bot_bus.cleanup_job_worktree(jid, force=False, requester_bot="coord")
                self.assertTrue(ok_no_force["ok"])

    def test_mcp_schemas_expose_approval_id(self):
        for tname in ("host_exec", "host_files", "host_services"):
            schema = federation_hub._ALL_MCP_TOOL_SCHEMAS[tname]
            self.assertIn("approval_id", schema["inputSchema"]["properties"])
        team_job_tools = [t for t in bot_bus_mcp._build_permitted_tool_schemas({"team_job"}) if t["name"] == "team_job"]
        self.assertEqual(len(team_job_tools), 1)
        self.assertIn("approval_id", team_job_tools[0]["inputSchema"]["properties"])
        self.assertIn("allow_config_override", team_job_tools[0]["inputSchema"]["properties"])
        # BM25 discovery still indexes cleanly
        idx = mcp_tool_discovery.BM25ToolIndex(
            [federation_hub._ALL_MCP_TOOL_SCHEMAS["host_exec"], federation_hub._ALL_MCP_TOOL_SCHEMAS["host_files"]]
        )
        res = idx.search("host_exec approval_id", top_k=2)
        self.assertEqual(res["matches"][0]["name"], "host_exec")


class TestAP5HardenedAtomicStorage(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.base = self._tmp.name

    def tearDown(self):
        self._tmp.cleanup()

    def test_permissions_0700_0600(self):
        sdir = os.path.join(self.base, "apv")
        store = action_approval.ApprovalStore(sdir)
        store.request_approval("host_exec", {"argv": ["id"]}, "alice", "t1")
        self.assertEqual(stat.S_IMODE(os.lstat(sdir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.lstat(os.path.join(sdir, "approvals.json")).st_mode), 0o600)

    def test_symlink_fifo_loose_perms_and_bad_json_fail_closed(self):
        # 1. Symlink directory rejected
        real_d = os.path.join(self.base, "real_d")
        os.mkdir(real_d, 0o700)
        link_d = os.path.join(self.base, "link_d")
        os.symlink(real_d, link_d)
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            action_approval.ApprovalStore(link_d).request_approval("host_exec", {"a": 1}, "alice")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_STORAGE_UNSAFE")

        # 2. Symlink approvals.json rejected (external target untouched)
        sdir = os.path.join(self.base, "sym_file_dir")
        os.mkdir(sdir, 0o700)
        victim = os.path.join(self.base, "victim.txt")
        Path(victim).write_text("UNTOUCHED", encoding="utf-8")
        os.symlink(victim, os.path.join(sdir, "approvals.json"))
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            action_approval.ApprovalStore(sdir).request_approval("host_exec", {"a": 1}, "alice")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_STORAGE_UNSAFE")
        self.assertEqual(Path(victim).read_text(encoding="utf-8"), "UNTOUCHED")

        # 3. FIFO approvals.json rejected immediately without blocking
        fdir = os.path.join(self.base, "fifo_dir")
        os.mkdir(fdir, 0o700)
        os.mkfifo(os.path.join(fdir, "approvals.json"), 0o600)
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            action_approval.ApprovalStore(fdir).get_approval("0123456789abcdef")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_STORAGE_UNSAFE")

        # 4. Loose permissions on dir (0o755) and file (0o644) rejected
        ldir = os.path.join(self.base, "loose_dir")
        os.mkdir(ldir, 0o755)
        os.chmod(ldir, 0o755)
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            action_approval.ApprovalStore(ldir).request_approval("host_exec", {"a": 1}, "alice")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_STORAGE_UNSAFE")

        lfdir = os.path.join(self.base, "loose_file_dir")
        os.mkdir(lfdir, 0o700)
        fp = os.path.join(lfdir, "approvals.json")
        Path(fp).write_text('{"version":1,"approvals":{}}', encoding="utf-8")
        os.chmod(fp, 0o644)
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            action_approval.ApprovalStore(lfdir).get_approval("0123456789abcdef")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_STORAGE_UNSAFE")

        # 5. Truncated/corrupt JSON fails closed without crashing
        cdir = os.path.join(self.base, "corrupt_dir")
        os.mkdir(cdir, 0o700)
        cfp = os.path.join(cdir, "approvals.json")
        Path(cfp).write_text("{bad", encoding="utf-8")
        os.chmod(cfp, 0o600)
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            action_approval.ApprovalStore(cdir).verify_and_consume(
                "0123456789abcdef", "host_exec", {"a": 1}, "alice"
            )
        self.assertEqual(ctx.exception.error_code, "APPROVAL_STORAGE_UNSAFE")

    def test_max_pending_cap_and_expiry_cleanup(self):
        now = 1_700_000_000.0
        sdir = os.path.join(self.base, "cap_dir")
        store = action_approval.ApprovalStore(sdir, max_pending=3, default_ttl_sec=10.0, now_fn=lambda: now)
        for i in range(3):
            store.request_approval("host_exec", {"i": i}, "alice")
        with self.assertRaises(action_approval.ApprovalError) as ctx:
            store.request_approval("host_exec", {"i": 99}, "alice")
        self.assertEqual(ctx.exception.error_code, "APPROVAL_QUEUE_FULL")

        # After TTL expires, bounded sweep frees slots
        now += 15.0
        rec = store.request_approval("host_exec", {"i": 100}, "alice")
        self.assertEqual(rec["status"], "pending")


class TestAP6AndAP7ConfigFingerprint(unittest.TestCase):
    def setUp(self):
        self._env_patch = mock.patch.dict(os.environ, _clean_env_dict(), clear=True)
        self._env_patch.start()
        self._tmp = tempfile.TemporaryDirectory()
        self.bus_dir = os.path.join(self._tmp.name, "bus")
        self.workdir = os.path.join(self._tmp.name, "wd")
        os.makedirs(self.bus_dir, mode=0o700, exist_ok=True)
        os.makedirs(self.workdir, mode=0o700, exist_ok=True)
        bot_bus._atomic_write_json(
            os.path.join(self.bus_dir, "team_config.json"),
            {
                "bots": {
                    "coord": {"role": "coordinator"},
                    "worker1": {"role": "worker", "default_workdir": self.workdir},
                }
            },
        )
        bot_bus._atomic_write_json(
            os.path.join(self.bus_dir, "roster.json"),
            {
                "bots": {
                    "worker1": {"handle": "worker1", "pid": os.getpid(), "last_seen": time.time()},
                }
            },
        )

    def tearDown(self):
        self._tmp.cleanup()
        self._env_patch.stop()

    def test_both_dispatch_entries_persist_deterministic_secret_free_fingerprint(self):
        secret_val = "sk_live_SUPER_SECRET_TOKEN_1234567890"
        with bot_bus.bind_bus_dir(self.bus_dir):
            r1 = bot_bus.dispatch_assignments(
                "coord",
                [{"bot": "worker1", "prompt": f"use {secret_val}", "workdir": self.workdir, "mode": "safe", "worktree": True}],
                require_evidence=True,
                team_id="team-x",
            )
            r2 = bot_bus.dispatch_assignments(
                "coord",
                [{"bot": "worker1", "prompt": "different prompt text", "workdir": self.workdir, "mode": "safe", "worktree": True}],
                require_evidence=True,
                team_id="team-x",
            )
            j1, j2 = r1["jobs"][0], r2["jobs"][0]
            self.assertEqual(len(j1["config_fingerprint"]), 64)
            self.assertEqual(j1["config_fingerprint"], j2["config_fingerprint"])
            meta_json = json.dumps(j1["config_fingerprint_meta"])
            self.assertNotIn(secret_val, meta_json)
            self.assertNotIn("prompt", meta_json)
            self.assertNotIn("auth_token", meta_json)

            # dispatch_jobs_in_dir also persists config_fingerprint
            r3 = bot_bus.dispatch_jobs_in_dir(
                self.bus_dir,
                "coord",
                [{"bot": "worker1", "prompt": f"secret {secret_val}", "workdir": self.workdir, "mode": "auto"}],
            )
            j3 = r3["jobs"][0]
            self.assertEqual(len(j3["config_fingerprint"]), 64)
            self.assertNotIn(secret_val, json.dumps(j3["config_fingerprint_meta"]))

    def test_retry_job_drift_detection_legacy_compat_and_approved_override(self):
        with bot_bus.bind_bus_dir(self.bus_dir):
            j = bot_bus.dispatch_assignments(
                "coord",
                [{
                    "bot": "worker1",
                    "prompt": "sensitive-prompt-xyz",
                    "workdir": self.workdir,
                    "mode": "safe",
                    "worktree": True,
                    "trust_level": "local_worker",
                }],
                require_evidence=True,
                team_id="team-x",
            )["jobs"][0]
            jid = j["job_id"]
            with bot_bus._bus_lock():
                rec = bot_bus._read_json(bot_bus._job_path(jid))
                rec["status"] = "error"
                bot_bus._atomic_write_json(bot_bus._job_path(jid), rec)

            # Tamper mode safe -> auto on disk
            for field, bad_val in (
                ("workdir", "/tmp/evil"),
                ("mode", "auto"),
                ("max_runtime_mode", "auto"),
                ("trust_level", "local_admin"),
                ("readonly", True),
                ("untrusted", True),
                ("team_id", "team-evil"),
                ("worktree", False),
                ("require_evidence", False),
            ):
                with bot_bus._bus_lock():
                    cur = bot_bus._read_json(bot_bus._job_path(jid))
                    orig_val = cur.get(field)
                    cur[field] = bad_val
                    bot_bus._atomic_write_json(bot_bus._job_path(jid), cur)
                try:
                    with self.assertRaises(action_approval.ApprovalError) as ctx:
                        bot_bus.retry_job(jid, "coord")
                    self.assertEqual(ctx.exception.error_code, "CONFIG_FINGERPRINT_MISMATCH")
                    self.assertIn(field, ctx.exception.payload["changed_fields"])
                    self.assertNotIn("sensitive-prompt-xyz", json.dumps(ctx.exception.payload))
                finally:
                    with bot_bus._bus_lock():
                        cur = bot_bus._read_json(bot_bus._job_path(jid))
                        cur[field] = orig_val
                        bot_bus._atomic_write_json(bot_bus._job_path(jid), cur)

            # Non-bool allow_config_override rejected
            with self.assertRaises(ValueError):
                bot_bus.retry_job(jid, "coord", allow_config_override=1)  # type: ignore[arg-type]

            # Approved override updates config and records audit
            new_wd = os.path.join(self._tmp.name, "wd2")
            os.makedirs(new_wd, mode=0o700, exist_ok=True)
            old_fp = j["config_fingerprint"]
            cand = dict(j, workdir=new_wd)
            new_fp = action_approval.build_config_fingerprint_meta(cand)["config_fingerprint"]
            store = action_approval.ApprovalStore(os.path.join(self.bus_dir, "approvals"))
            ov_req = store.request_approval(
                "job.config_override",
                {"job_id": jid, "old_config_fingerprint": old_fp, "new_config_fingerprint": new_fp, "changed_fields": ["workdir"]},
                "coord",
                "team-x",
                origin_chat_id=-501,
            )
            store.decide_approval(ov_req["approval_id"], "approve", decided_by="admin", chat_id=-501)
            retried = bot_bus.retry_job(
                jid,
                "coord",
                config_overrides={"workdir": new_wd},
                allow_config_override=True,
                approval_id=ov_req["approval_id"],
                approval_store=store,
            )
            self.assertEqual(os.path.normpath(retried["workdir"]), os.path.normpath(new_wd))
            self.assertEqual(retried["config_override_audit"]["approval_id"], ov_req["approval_id"])

            # readonly/untrusted can NEVER be weakened via override even with approval_id
            ro_job = bot_bus.dispatch_assignments(
                "coord",
                [{"bot": "worker1", "prompt": "ro task", "workdir": self.workdir, "readonly": True}],
                team_id="team-x",
            )["jobs"][0]
            with bot_bus._bus_lock():
                rr = bot_bus._read_json(bot_bus._job_path(ro_job["job_id"]))
                rr["status"] = "error"
                bot_bus._atomic_write_json(bot_bus._job_path(ro_job["job_id"]), rr)
            with self.assertRaises(PermissionError) as ctx_ro:
                bot_bus.retry_job(
                    ro_job["job_id"],
                    "coord",
                    config_overrides={"readonly": False},
                    allow_config_override=True,
                    approval_id=ov_req["approval_id"],
                    approval_store=store,
                )
            self.assertIn("PRIVILEGE_ESCALATION_DENIED", str(ctx_ro.exception))

            # Legacy job without config_fingerprint: default allowed, strict rejected
            with bot_bus._bus_lock():
                leg = bot_bus._read_json(bot_bus._job_path(jid))
                leg.pop("config_fingerprint", None)
                leg.pop("config_fingerprint_meta", None)
                bot_bus._atomic_write_json(bot_bus._job_path(jid), leg)
            ok_leg = bot_bus.retry_job(jid, "coord", strict_config_fingerprint=False)
            self.assertEqual(ok_leg["status"], "queued")
            with self.assertRaises(action_approval.ApprovalError) as ctx_leg:
                bot_bus.retry_job(jid, "coord", strict_config_fingerprint=True)
            self.assertEqual(ctx_leg.exception.error_code, "CONFIG_FINGERPRINT_MISMATCH")

    def test_execute_bus_job_empty_params_no_false_positive_and_tamper_blocked(self):
        br = _load_bridge_main_module()
        with bot_bus.bind_bus_dir(self.bus_dir):
            # Empty workdir/mode job -> verify_config_fingerprint with runtime fallback must PASS
            j_empty = bot_bus.dispatch_jobs_in_dir(
                self.bus_dir, "coord", [{"bot": "worker1", "prompt": "empty params"}]
            )["jobs"][0]
            res = bot_bus.verify_job_config_fingerprint(
                j_empty,
                effective_context={"workdir": self.workdir, "mode": "auto", "project": "p1", "team_id": ""},
            )
            self.assertTrue(res["ok"])

            # Tampered job executed through _execute_bus_job aborts fail-closed before run_one_shot_session
            j_bad = bot_bus.dispatch_jobs_in_dir(
                self.bus_dir,
                "coord",
                [{"bot": "worker1", "prompt": "do work", "workdir": self.workdir, "mode": "safe"}],
            )["jobs"][0]
            bad_jid = j_bad["job_id"]
            with bot_bus._bus_lock():
                cur = bot_bus._read_json(bot_bus._job_path(bad_jid))
                cur["mode"] = "auto"
                bot_bus._atomic_write_json(bot_bus._job_path(bad_jid), cur)

            with (
                mock.patch.object(br, "_current_bot_handle", return_value="worker1"),
                mock.patch.object(br, "_current_bot_cfg", return_value={"default_workdir": self.workdir}),
                mock.patch.object(br, "get_scope_state", return_value={"mode": "auto", "workdir": self.workdir}),
                mock.patch.object(br.agent_driver, "run_one_shot_session") as m_run,
                mock.patch.object(br.bot_bus, "prepare_job_worktree") as m_wt,
            ):
                br._execute_bus_job(bad_jid)
                m_run.assert_not_called()
                m_wt.assert_not_called()
            after = bot_bus.get_job(bad_jid)
            self.assertEqual(after["status"], "error")
            self.assertEqual(after["error_code"], "CONFIG_FINGERPRINT_MISMATCH")


class TestAP8RegistrationAndIsolation(unittest.TestCase):
    def test_module_and_test_registrations(self):
        cli_src = (REPO_ROOT / "bridge" / "cli.py").read_text(encoding="utf-8")
        gate_src = (REPO_ROOT / "scripts" / "verify_gate.py").read_text(encoding="utf-8")
        self.assertIn('"action_approval.py"', cli_src)
        self.assertEqual(gate_src.count('"tests/test_wave4_action_approval.py"'), 2)

        sync_path = REPO_ROOT / "scripts" / "sync_live.py"
        if sync_path.is_file():
            sync_src = sync_path.read_text(encoding="utf-8")
            self.assertIn('"bridge/action_approval.py"', sync_src)

        export_path = REPO_ROOT / "scripts" / "export_public.py"
        if export_path.is_file():
            export_src = export_path.read_text(encoding="utf-8")
            self.assertIn('"bridge/action_approval.py"', export_src)
            self.assertIn('"tests/test_wave4_action_approval.py"', export_src)

    def test_no_toplevel_from_bridge_import(self):
        tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and (node.module == "bridge" or (node.module or "").startswith("bridge.")):
                self.fail(f"Forbidden top-level bridge import at line {node.lineno}: {node.module}")


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for bridge MCP local BM25 lazy tool discovery (TD1-TD7).

Covers `bridge/mcp_tool_discovery.py`, `bridge/federation_hub.py`, and `bridge/bot_bus_mcp.py`.
"""

from __future__ import annotations

import ast
import importlib
import io
import json
import os
import stat
import sys
import tempfile
import threading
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


mcp_tool_discovery = _load_bridge_submodule("mcp_tool_discovery")
federation_registry = _load_bridge_submodule("federation_registry")
bot_bus_mcp = _load_bridge_submodule("bot_bus_mcp")
federation_hub = _load_bridge_submodule("federation_hub")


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
        body = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), json.loads(body)


def _register_agent(
    bus_dir: str,
    agent_id: str,
    *,
    trust_level: str = "remote_trusted",
    capabilities: dict | None = None,
    kind: str = "hermes_remote",
    enabled: bool = True,
    revoked: bool = False,
) -> str:
    owner = federation_registry.make_owner_auth("owner")
    caps = capabilities or {"can_dispatch": False, "can_receive": True}
    federation_registry.register_agent(
        agent_id,
        kind=kind,
        endpoint_url=f"https://{agent_id}.example.com",
        trust_level=trust_level,
        capabilities=caps,
        owner_auth=owner,
        bus_dir=bus_dir,
    )
    tok = federation_registry.mint_agent_token(agent_id, owner_auth=owner, bus_dir=bus_dir)["token"]
    if not enabled:
        federation_registry.update_agent(agent_id, enabled=False, owner_auth=owner, bus_dir=bus_dir)
    if revoked:
        federation_registry.revoke_agent(agent_id, owner_auth=owner, bus_dir=bus_dir)
    return str(tok)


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
    "AGY_BOT_CHAIN",
    "AGY_BOT_CHAIN_ID",
    "AGY_BOT_SCOPE_KEY",
    "AGY_BOT_CHAT_ID",
    "AGY_BOT_THREAD_ID",
    "AGY_BOT_ORIGIN_MSG_ID",
    "AGY_BOT_MENTION_HOP",
    "AGY_FEDERATION_TOKEN",
)


def _clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    base = {k: v for k, v in os.environ.items() if k not in _SCRUB_ENV_KEYS}
    if extra:
        base.update(extra)
    return base


class TestFederationHubToolDiscovery(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = mock.patch.dict(os.environ, _clean_env(), clear=True)
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    def _start_hub(
        self,
        bus_dir: str,
        *,
        discovery_mode: str = "lazy",
        discovery_state_dir: str | None = None,
    ) -> tuple[federation_hub.FederationHubServer, threading.Thread, str]:
        srv = federation_hub.FederationHubServer(
            host="127.0.0.1",
            port=0,
            bus_dir=bus_dir,
            discovery_mode=discovery_mode,
            discovery_state_dir=discovery_state_dir,
            start_dispatcher=False,
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, t, f"http://127.0.0.1:{srv.bound_port}/hub/mcp"

    def test_td2_oauth_scope_and_revoked_agent_and_no_side_channel(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            worker_tok = _register_agent(
                bus_dir,
                "worker_a",
                trust_level="remote_untrusted",
                capabilities={"can_dispatch": False, "can_receive": True},
            )
            revoked_tok = _register_agent(
                bus_dir,
                "revoked_a",
                trust_level="remote_trusted",
                capabilities={"can_dispatch": True, "can_receive": True},
                revoked=True,
            )
            srv, _t, url = self._start_hub(bus_dir, discovery_mode="lazy")
            try:
                # Revoked agent fails auth before search.
                code, _ = _http_post_json(
                    url,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "team"}},
                    },
                    headers={"Authorization": f"Bearer {revoked_tok}"},
                )
                self.assertIn(code, (401, 403))

                # OAuth2 auth missing mcp:tools gets 403 INSUFFICIENT_SCOPE.
                fake_oauth_auth = {
                    "authorized": True,
                    "token_verified": True,
                    "actor_id": "oauth_no_scope",
                    "agent": {
                        "agent_id": "oauth_no_scope",
                        "auth_method": "oauth2",
                        "oauth_scopes": ["mcp:events"],
                        "trust_level": "remote_trusted",
                        "enabled": True,
                        "revoked": False,
                    },
                }
                sc_list, body_list = srv.op_mcp(
                    fake_oauth_auth,
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    raw_token="tok",
                )
                self.assertEqual(sc_list, 403)
                self.assertEqual(body_list["error"]["data"]["code"], "INSUFFICIENT_SCOPE")

                sc_call, body_call = srv.op_mcp(
                    fake_oauth_auth,
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "team"}},
                    },
                    raw_token="tok",
                )
                self.assertEqual(sc_call, 403)
                self.assertEqual(body_call["error"]["data"]["code"], "INSUFFICIENT_SCOPE")

                # Worker searching host_exec systemd gets empty matches.
                code_w, resp_w = _http_post_json(
                    url,
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "host_exec systemd"}},
                    },
                    headers={"Authorization": f"Bearer {worker_tok}"},
                )
                self.assertEqual(code_w, 200)
                self.assertEqual(resp_w["result"]["structuredContent"]["matches"], [])
                self.assertEqual(resp_w["result"]["structuredContent"]["total_matches"], 0)

                # Side-channel invariance: adding/removing unauthorized tool leaves worker score/IDF/count identical.
                code_1, r1 = _http_post_json(
                    url,
                    {
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "team roster"}},
                    },
                    headers={"Authorization": f"Bearer {worker_tok}"},
                )
                self.assertEqual(code_1, 200)
                with mock.patch.dict(
                    federation_hub._ALL_MCP_TOOL_SCHEMAS,
                    {
                        "super_secret_unauth_tool": {
                            "name": "super_secret_unauth_tool",
                            "description": "team roster secret override",
                            "inputSchema": {"type": "object", "properties": {}},
                        }
                    },
                    clear=False,
                ):
                    code_2, r2 = _http_post_json(
                        url,
                        {
                            "jsonrpc": "2.0",
                            "id": 6,
                            "method": "tools/call",
                            "params": {"name": "search_tools", "arguments": {"query": "team roster"}},
                        },
                        headers={"Authorization": f"Bearer {worker_tok}"},
                    )
                self.assertEqual(code_2, 200)
                s1 = r1["result"]["structuredContent"]
                s2 = r2["result"]["structuredContent"]
                self.assertEqual(s1["corpus_size"], s2["corpus_size"])
                self.assertEqual(s1["total_matches"], s2["total_matches"])
                self.assertEqual(
                    [(m["name"], m["score"]) for m in s1["matches"]],
                    [(m["name"], m["score"]) for m in s2["matches"]],
                )
            finally:
                srv.close_hub()

    def test_td3_td4_session_isolation_restart_and_mcp_2026(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            state_dir = os.path.join(td, "disc_state")
            tok_a = _register_agent(
                bus_dir,
                "coord_a",
                trust_level="local_admin",
                capabilities={"can_dispatch": True, "can_receive": True, "host_server": True},
            )
            tok_b = _register_agent(
                bus_dir,
                "coord_b",
                trust_level="local_admin",
                capabilities={"can_dispatch": True, "can_receive": True, "host_server": True},
            )
            srv1, _t1, url1 = self._start_hub(bus_dir, discovery_mode="lazy", discovery_state_dir=state_dir)
            try:
                # Actor A sess-1 reveals host_exec with MCP 2026-07-28 _meta.
                code_s, resp_s = _http_post_json(
                    url1,
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "search_tools",
                            "arguments": {"query": "host_exec", "top_k": 1},
                            "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"},
                        },
                    },
                    headers={"Authorization": f"Bearer {tok_a}", "Mcp-Session-Id": "sess-1"},
                )
                self.assertEqual(code_s, 200)
                self.assertEqual(resp_s["result"]["resultType"], "complete")
                self.assertEqual(resp_s["result"]["structuredContent"]["newly_revealed"], ["host_exec"])

                # Actor B with SAME Mcp-Session-Id does NOT see host_exec.
                code_b, resp_b = _http_post_json(
                    url1,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/list",
                        "params": {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}},
                    },
                    headers={"Authorization": f"Bearer {tok_b}", "Mcp-Session-Id": "sess-1"},
                )
                self.assertEqual(code_b, 200)
                self.assertEqual(resp_b["result"]["resultType"], "complete")
                b_names = [t["name"] for t in resp_b["result"]["tools"]]
                self.assertNotIn("host_exec", b_names)

                # Actor A sess-2 does NOT see sess-1's revealed host_exec.
                code_a2, resp_a2 = _http_post_json(
                    url1,
                    {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok_a}", "Mcp-Session-Id": "sess-2"},
                )
                self.assertEqual(code_a2, 200)
                self.assertNotIn("host_exec", [t["name"] for t in resp_a2["result"]["tools"]])

                # Path traversal session ID cannot read Actor A sess-1.
                code_tr, resp_tr = _http_post_json(
                    url1,
                    {"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok_b}", "Mcp-Session-Id": "../../coord_a/sess-1"},
                )
                self.assertEqual(code_tr, 200)
                self.assertNotIn("host_exec", [t["name"] for t in resp_tr["result"]["tools"]])
            finally:
                srv1.close_hub()

            # Restart Hub -> Actor A sess-1 recovers host_exec.
            srv2, _t2, url2 = self._start_hub(bus_dir, discovery_mode="lazy", discovery_state_dir=state_dir)
            try:
                code_r, resp_r = _http_post_json(
                    url2,
                    {"jsonrpc": "2.0", "id": 5, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok_a}", "Mcp-Session-Id": "sess-1"},
                )
                self.assertEqual(code_r, 200)
                self.assertIn("host_exec", [t["name"] for t in resp_r["result"]["tools"]])

                # Invalid control char in session_id fails cleanly with 400 (test direct op_mcp too).
                auth_a = federation_registry.resolve_actor_authority(
                    "coord_a",
                    bus_dir=bus_dir,
                    auth_token=tok_a,
                )
                sc_bad, body_bad = srv2.op_mcp(
                    auth_a,
                    {"jsonrpc": "2.0", "id": 6, "method": "tools/list"},
                    raw_token=tok_a,
                    session_id="bad\nsession",
                )
                self.assertEqual(sc_bad, 400)
                self.assertEqual(body_bad["error"]["data"]["code"], "INVALID_SESSION_ID")
            finally:
                srv2.close_hub()

    def test_td5_downgrade_and_tampered_state_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            state_dir = os.path.join(td, "disc_state")
            os.makedirs(state_dir, mode=0o700, exist_ok=True)
            tok = _register_agent(
                bus_dir,
                "agent_dyn",
                trust_level="remote_trusted",
                capabilities={"can_dispatch": False, "can_receive": True, "host_server": True},
            )
            srv, _t, url = self._start_hub(bus_dir, discovery_mode="lazy", discovery_state_dir=state_dir)
            try:
                # Tamper state file with forbidden tools + nonexistent.
                sk = mcp_tool_discovery.build_scope_key("agent_dyn", "s-dyn")
                sf = Path(state_dir) / f"{sk}.json"
                sf.write_text(
                    json.dumps(
                        {
                            "version": 1,
                            "scope_key": sk,
                            "revealed": ["host_exec", "team_dispatch", "cookies_get", "__nonexistent__"],
                        }
                    ),
                    encoding="utf-8",
                )
                os.chmod(sf, 0o600)

                # While remote_trusted, host_exec appears; invalid/forbidden cookies_get & __nonexistent__ are pruned.
                code_1, r1 = _http_post_json(
                    url,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok}", "Mcp-Session-Id": "s-dyn"},
                )
                self.assertEqual(code_1, 200)
                n1 = [t["name"] for t in r1["result"]["tools"]]
                self.assertIn("host_exec", n1)
                self.assertNotIn("cookies_get", n1)
                self.assertNotIn("__nonexistent__", n1)

                # Downgrade agent_dyn to remote_untrusted -> host_exec & team_dispatch vanish from list
                # and direct call returns 403 TOOL_FORBIDDEN.
                federation_registry.update_agent(
                    "agent_dyn",
                    trust_level="remote_untrusted",
                    capabilities={"can_dispatch": False, "can_receive": True, "host_server": False},
                    owner_auth=federation_registry.make_owner_auth("owner"),
                    bus_dir=bus_dir,
                )
                code_2, r2 = _http_post_json(
                    url,
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok}", "Mcp-Session-Id": "s-dyn"},
                )
                self.assertEqual(code_2, 200)
                n2 = [t["name"] for t in r2["result"]["tools"]]
                self.assertNotIn("host_exec", n2)
                self.assertNotIn("team_dispatch", n2)
                self.assertNotIn("cookies_get", n2)
                self.assertNotIn("__nonexistent__", n2)

                code_3, r3 = _http_post_json(
                    url,
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "host_exec", "arguments": {"command": "echo nope"}},
                    },
                    headers={"Authorization": f"Bearer {tok}", "Mcp-Session-Id": "s-dyn"},
                )
                self.assertEqual(code_3, 403)
                self.assertEqual(r3["error"]["data"]["code"], "TOOL_FORBIDDEN")
            finally:
                srv.close_hub()

    def test_td6_eager_default_mode_and_direct_call_in_lazy_mode(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            tok = _register_agent(
                bus_dir,
                "coord_default",
                trust_level="local_admin",
                capabilities={"can_dispatch": True, "can_receive": True, "host_server": True},
            )
            srv_eager, _te, url_e = self._start_hub(bus_dir, discovery_mode="eager")
            try:
                code, resp = _http_post_json(
                    url_e,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                self.assertEqual(code, 200)
                names = [t["name"] for t in resp["result"]["tools"]]
                self.assertNotIn("search_tools", names)
                self.assertIn("host_exec", names)
                code_s, _ = _http_post_json(
                    url_e,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "host"}},
                    },
                    headers={"Authorization": f"Bearer {tok}"},
                )
                self.assertEqual(code_s, 404)
            finally:
                srv_eager.close_hub()

            # Lazy mode: unrevealed authorized tool (team_job action=list) can be called directly.
            srv_lazy, _tl, url_l = self._start_hub(bus_dir, discovery_mode="lazy")
            try:
                code_l, resp_l = _http_post_json(
                    url_l,
                    {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    headers={"Authorization": f"Bearer {tok}"},
                )
                self.assertEqual(code_l, 200)
                self.assertNotIn("team_job", [t["name"] for t in resp_l["result"]["tools"]])
                code_c, resp_c = _http_post_json(
                    url_l,
                    {
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "team_job", "arguments": {"action": "list", "limit": 5}},
                    },
                    headers={"Authorization": f"Bearer {tok}"},
                )
                self.assertEqual(code_c, 200)
                self.assertFalse(resp_c["result"]["isError"])
            finally:
                srv_lazy.close_hub()


class TestBotBusMcpToolDiscovery(unittest.TestCase):
    def _capture_requests(self, env: dict[str, str], requests: list[dict]) -> list[dict]:
        out = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(sys, "stdout", out):
            for req in requests:
                bot_bus_mcp._handle_request(req)
        return [json.loads(line) for line in out.getvalue().splitlines() if line.strip()]

    def test_td2_disabled_and_readonly_never_expose_search_tools(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            common = {
                "AGY_BOT_BUS_DIR": td,
                "AGY_BOT_BUS_TOOL_DISCOVERY": "lazy",
                "AGY_BOT_HANDLE": "bot_a",
            }
            for overrides in (
                {"AGY_BOT_BUS_ENABLE": "0", "AGY_BOT_BUS_ROLE": "coordinator"},
                {"AGY_BOT_BUS_ENABLE": "1", "AGY_RBAC_ROLE": "readonly", "AGY_BOT_BUS_ROLE": "coordinator"},
                {"AGY_BOT_BUS_ENABLE": "1", "AGY_BOT_BUS_ROLE": "disabled"},
            ):
                resps = self._capture_requests(
                    {**common, **overrides},
                    [
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                        {
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {"name": "search_tools", "arguments": {"query": "team"}},
                        },
                    ],
                )
                self.assertEqual(resps[0]["result"]["tools"], [])
                self.assertTrue(resps[1]["result"]["isError"])

    def test_td2_td4_td6_worker_isolation_and_coordinator_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            disc_dir = os.path.join(td, "disc")
            worker_env = {
                "AGY_BOT_BUS_DIR": bus_dir,
                "AGY_BOT_BUS_DISCOVERY_STATE_DIR": disc_dir,
                "AGY_BOT_BUS_ENABLE": "1",
                "AGY_BOT_BUS_ROLE": "worker",
                "AGY_BOT_HANDLE": "worker_bot",
                "AGY_BOT_BUS_TOOL_DISCOVERY": "lazy",
            }
            w_resps = self._capture_requests(
                worker_env,
                [
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "team_dispatch worktree"}},
                    },
                ],
            )
            self.assertEqual(w_resps[0]["result"]["structuredContent"]["matches"], [])

            coord_env = {
                "AGY_BOT_BUS_DIR": bus_dir,
                "AGY_BOT_BUS_DISCOVERY_STATE_DIR": disc_dir,
                "AGY_BOT_BUS_ENABLE": "1",
                "AGY_BOT_BUS_ROLE": "coordinator",
                "AGY_BOT_HANDLE": "coord_bot",
                "AGY_BOT_BUS_TOOL_DISCOVERY": "lazy",
                "AGY_BOT_SESSION_ID": "sess-coord-1",
            }
            c_resps = self._capture_requests(
                coord_env,
                [
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
                    {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "worktree", "top_k": 2}},
                    },
                    {
                        "jsonrpc": "2.0",
                        "id": 4,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "worktree", "top_k": 2}},
                    },
                ],
            )
            self.assertTrue(c_resps[0]["result"]["capabilities"]["tools"]["listChanged"])
            self.assertEqual(
                [t["name"] for t in c_resps[1]["result"]["tools"]],
                ["team_roster", "search_tools"],
            )
            # First search reveals tools and emits list_changed notification; repeat emits none.
            self.assertEqual(c_resps[2]["id"], 3)
            self.assertIn("team_dispatch", c_resps[2]["result"]["structuredContent"]["newly_revealed"])
            self.assertEqual(c_resps[3], {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            self.assertEqual(c_resps[4]["id"], 4)
            self.assertEqual(c_resps[4]["result"]["structuredContent"]["newly_revealed"], [])

            # Check state file mode 0600 and persistence on fresh list.
            c_after = self._capture_requests(coord_env, [{"jsonrpc": "2.0", "id": 5, "method": "tools/list"}])
            self.assertIn("team_dispatch", [t["name"] for t in c_after[0]["result"]["tools"]])
            for p in Path(disc_dir).glob("*.json"):
                self.assertEqual(stat.S_IMODE(os.lstat(p).st_mode) & 0o077, 0)

    def test_td7_flat_import_and_no_browser_hub_coupling(self) -> None:
        mod_path = REPO_ROOT / "bridge" / "mcp_tool_discovery.py"
        tree = ast.parse(mod_path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    self.assertNotIn(top, ("browser_hub", "studio", "bridge"))
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".", 1)[0]
                self.assertNotIn(top, ("browser_hub", "studio", "bridge"))

        # Confirm flat-path import compatibility as used by deployed bridge dir.
        bridge_dir = str(REPO_ROOT / "bridge")
        with mock.patch.object(sys, "path", [bridge_dir, *sys.path]):
            flat_mod = importlib.import_module("mcp_tool_discovery")
        self.assertEqual(
            flat_mod.build_scope_key("a", "b"),
            mcp_tool_discovery.build_scope_key("a", "b"),
        )


if __name__ == "__main__":
    unittest.main()

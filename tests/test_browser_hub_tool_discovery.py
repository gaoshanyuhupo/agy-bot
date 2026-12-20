#!/usr/bin/env python3
"""Comprehensive tests for `browser_hub` local BM25 lazy tool discovery (TD1-TD7)."""

from __future__ import annotations

import io
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from browser_hub.config import load_config  # noqa: E402
from browser_hub.mcp_server import (  # noqa: E402
    ALLOWED_TOOL_NAMES,
    CORE_LAZY_TOOL_NAMES,
    BrowserHubMCPServer,
    TOOL_DEFINITIONS,
)
from browser_hub.tool_discovery import (  # noqa: E402
    BM25ToolIndex,
    MAX_QUERY_CHARS,
    MAX_REVEALED_TOOLS,
    MAX_STATE_FILE_BYTES,
    MAX_TOP_K,
    RevealedToolStore,
    build_scope_key,
    tokenize,
    validate_search_args,
)


def _make_server(tmp_path: Path, **kwargs: object) -> BrowserHubMCPServer:
    cfg = load_config({"HOME": str(tmp_path)})
    return BrowserHubMCPServer(cfg, **kwargs)  # type: ignore[arg-type]


class TestBrowserHubToolDiscovery(unittest.TestCase):
    def test_td1_tokenization_and_chinese_ngrams(self) -> None:
        self.assertEqual(tokenize("browserSetInputFiles"), ["browser", "set", "input", "files"])
        self.assertEqual(tokenize("set-input-files"), ["set", "input", "files"])
        self.assertEqual(tokenize("browser_set_input_files"), ["browser", "set", "input", "files"])
        self.assertEqual(tokenize("HTTPServer2"), ["http", "server2"])
        zh = tokenize("上传文件")
        for gram in ("上", "传", "文", "件", "上传", "传文", "文件"):
            self.assertIn(gram, zh)

    def test_td1_english_and_chinese_queries_match_expected_tools(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv = _make_server(
                Path(td),
                lazy_tools=True,
                discovery_state_dir=Path(td) / "state",
            )
            try:
                cases = [
                    ("browserSetInputFiles", "browser_set_input_files"),
                    ("set-input-files", "browser_set_input_files"),
                    ("上传文件", "browser_set_input_files"),
                    ("释放接管", "browser_release_takeover"),
                ]
                for query, expected_top in cases:
                    resp = srv.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "search_tools",
                                "arguments": {"query": query, "top_k": 3},
                            },
                        }
                    )
                    self.assertIsNotNone(resp)
                    assert resp is not None
                    self.assertFalse(resp["result"]["isError"], msg=f"query={query!r} failed: {resp}")
                    sc = resp["result"]["structuredContent"]
                    self.assertGreaterEqual(len(sc["matches"]), 1, msg=f"no match for {query!r}")
                    self.assertEqual(sc["matches"][0]["name"], expected_top, msg=f"query={query!r} got {sc['matches']}")
            finally:
                srv.close()

    def test_td1_deterministic_tie_break(self) -> None:
        tools = [
            {"name": "zeta_tool", "description": "alpha beta gamma"},
            {"name": "alpha_tool", "description": "alpha beta gamma"},
            {"name": "mid_tool", "description": "alpha beta gamma"},
        ]
        idx = BM25ToolIndex(tools)
        res = idx.search("gamma", top_k=3)
        self.assertEqual([m["name"] for m in res["matches"]], ["alpha_tool", "mid_tool", "zeta_tool"])
        self.assertEqual(res["matches"][0]["score"], res["matches"][1]["score"])
        self.assertEqual(res["matches"][1]["score"], res["matches"][2]["score"])

    def test_td1_validation_fail_closed_and_redos_linear(self) -> None:
        bad_args: list[object] = [
            None,
            [],
            "query",
            {},
            {"query": None},
            {"query": 123},
            {"query": ["click"]},
            {"query": ""},
            {"query": "   "},
            {"query": "click\x00now"},
            {"query": "click\r\nnow"},
            {"query": "a" * (MAX_QUERY_CHARS + 1)},
            {"query": "click", "top_k": True},
            {"query": "click", "top_k": False},
            {"query": "click", "top_k": 0},
            {"query": "click", "top_k": -1},
            {"query": "click", "top_k": 1.5},
            {"query": "click", "top_k": MAX_TOP_K + 1},
            {"query": "click", "extra_field": "nope"},
        ]
        for payload in bad_args:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {payload!r}"):
                validate_search_args(payload)

        # 100k pathological query must finish linearly in <50ms.
        pathological = ("aA_" * 34_000)[:100_000]
        idx = BM25ToolIndex(TOOL_DEFINITIONS)
        t0 = time.monotonic()
        _ = tokenize(pathological)
        _ = idx.search(pathological, top_k=5)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        self.assertLess(elapsed_ms, 50.0, f"Pathological 100k query took {elapsed_ms:.2f}ms")

        # Validate call layer rejects 100k query quickly too.
        t1 = time.monotonic()
        with self.assertRaises(ValueError):
            validate_search_args({"query": pathological})
        self.assertLess((time.monotonic() - t1) * 1000.0, 50.0)

    def test_td2_zero_idf_side_channel_invariance(self) -> None:
        base_tools = [
            {"name": "tool_a", "description": "alpha shared helper"},
            {"name": "tool_b", "description": "beta shared helper"},
        ]
        extra_unauth = [
            {"name": "secret_exec", "description": "alpha shared host systemd root"},
            {"name": "secret_dump", "description": "alpha shared cookies password"},
        ]
        idx_small = BM25ToolIndex(base_tools)
        # Permitted-only index must ignore unauthorized tools entirely.
        idx_same_permitted = BM25ToolIndex(base_tools)
        res1 = idx_small.search("alpha shared", top_k=5)
        res2 = idx_same_permitted.search("alpha shared", top_k=5)
        self.assertEqual(res1, res2)
        self.assertEqual(idx_small.idf("shared"), idx_same_permitted.idf("shared"))

        # Confirm adding extra tools changes IDF if they were improperly mixed in.
        idx_mixed = BM25ToolIndex(base_tools + extra_unauth)
        self.assertNotEqual(idx_small.idf("alpha"), idx_mixed.idf("alpha"))
        self.assertEqual(idx_small.corpus_size, 2)

    def test_td3_scope_isolation_and_path_traversal_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_dir = Path(td) / "state"
            store = RevealedToolStore(state_dir)
            permitted = {"tool_a", "tool_b", "tool_c"}

            k_a_s1 = build_scope_key("actor_a", "sess-1")
            k_b_s1 = build_scope_key("actor_b", "sess-1")
            k_a_s2 = build_scope_key("actor_a", "sess-2")
            k_trav = build_scope_key("actor_b", "../../actor_a/sess-1")

            self.assertEqual(len({k_a_s1, k_b_s1, k_a_s2, k_trav}), 4)
            store.reveal_tools(k_a_s1, ["tool_a"], permitted)
            self.assertEqual(store.load_revealed(k_a_s1, permitted), ["tool_a"])
            self.assertEqual(store.load_revealed(k_b_s1, permitted), [])
            self.assertEqual(store.load_revealed(k_a_s2, permitted), [])
            self.assertEqual(store.load_revealed(k_trav, permitted), [])

            # No file escapes state_dir.
            resolved_dir = state_dir.resolve()
            for p in state_dir.iterdir():
                self.assertEqual(p.resolve().parent, resolved_dir)

            # Concurrent writes across scopes never interfere.
            errors: list[BaseException] = []

            def _writer(actor: str, tool: str) -> None:
                try:
                    sk = build_scope_key(actor, "concurrent")
                    store.reveal_tools(sk, [tool], permitted)
                except BaseException as exc:
                    errors.append(exc)

            threads = [
                threading.Thread(target=_writer, args=(f"actor_{i}", f"tool_{'abc'[i % 3]}"))
                for i in range(12)
            ]
            for th in threads:
                th.start()
            for th in threads:
                th.join(timeout=5.0)
            self.assertEqual(errors, [])
            for i in range(12):
                sk = build_scope_key(f"actor_{i}", "concurrent")
                self.assertEqual(store.load_revealed(sk, permitted), [f"tool_{'abc'[i % 3]}"])

    def test_td4_persistence_across_restart_and_atomic_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_dir = td_path / "disc_state"
            srv1 = _make_server(td_path, lazy_tools=True, discovery_state_dir=state_dir)
            try:
                resp = srv1.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": "search_tools",
                            "arguments": {"query": "screenshot", "top_k": 1},
                        },
                    }
                )
                assert resp is not None
                self.assertEqual(resp["result"]["structuredContent"]["newly_revealed"], ["browser_screenshot"])
                notifs = srv1.pop_pending_notifications()
                self.assertEqual(notifs, [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}])
            finally:
                srv1.close()

            # Check directory mode 0700 and state file mode 0600.
            self.assertEqual(stat.S_IMODE(os.lstat(state_dir).st_mode) & 0o077, 0)
            scope_key = build_scope_key("browser-hub-local", "")
            state_file = state_dir / f"{scope_key}.json"
            self.assertTrue(state_file.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(state_file).st_mode) & 0o077, 0)

            # Destroy and rebuild server -> tools/list recovers revealed tool.
            srv2 = _make_server(td_path, lazy_tools=True, discovery_state_dir=state_dir)
            try:
                lst = srv2.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                assert lst is not None
                names = [t["name"] for t in lst["result"]["tools"]]
                self.assertIn("search_tools", names)
                self.assertIn("browser_screenshot", names)
                for core in CORE_LAZY_TOOL_NAMES:
                    self.assertIn(core, names)
            finally:
                srv2.close()

    def test_td4_symlink_fifo_loose_mode_corrupt_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_dir = td_path / "state"
            state_dir.mkdir(mode=0o700)
            store = RevealedToolStore(state_dir)
            sk = build_scope_key("actor", "s1")
            sf = state_dir / f"{sk}.json"
            permitted = {f"tool_{i}" for i in range(MAX_REVEALED_TOOLS + 50)}

            # 1. Symlink target: read returns [], write raises PermissionError & never writes target.
            victim = td_path / "victim.json"
            victim.write_text('{"revealed":["tool_1"]}', encoding="utf-8")
            os.chmod(victim, 0o600)
            os.symlink(victim, sf)
            self.assertEqual(store.load_revealed(sk, permitted), [])
            self.assertEqual(store.last_load_status, "unsafe_file")
            with self.assertRaises(PermissionError):
                store.reveal_tools(sk, ["tool_2"], permitted)
            self.assertEqual(victim.read_text(encoding="utf-8"), '{"revealed":["tool_1"]}')
            sf.unlink()

            # 2. FIFO target: must never block on read or write.
            os.mkfifo(sf, 0o600)
            t0 = time.monotonic()
            self.assertEqual(store.load_revealed(sk, permitted), [])
            with self.assertRaises(PermissionError):
                store.reveal_tools(sk, ["tool_2"], permitted)
            self.assertLess(time.monotonic() - t0, 1.0)
            sf.unlink()

            # 3. Loose mode (0644): fail-closed on read and write.
            sf.write_text(json.dumps({"version": 1, "scope_key": sk, "revealed": ["tool_1"]}), encoding="utf-8")
            os.chmod(sf, 0o644)
            self.assertEqual(store.load_revealed(sk, permitted), [])
            with self.assertRaises(PermissionError):
                store.reveal_tools(sk, ["tool_2"], permitted)
            os.chmod(sf, 0o600)

            # 4. Corrupt JSON / non-dict root / oversized file degrade safely.
            sf.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(store.load_revealed(sk, permitted), [])
            self.assertEqual(store.last_load_status, "corrupt_json")

            sf.write_text("[1, 2, 3]", encoding="utf-8")
            self.assertEqual(store.load_revealed(sk, permitted), [])
            self.assertEqual(store.last_load_status, "invalid_root")

            sf.write_text("123", encoding="utf-8")
            self.assertEqual(store.load_revealed(sk, permitted), [])
            self.assertEqual(store.last_load_status, "invalid_root")

            sf.write_bytes(b"{" + b" " * (MAX_STATE_FILE_BYTES + 10) + b"}")
            self.assertEqual(store.load_revealed(sk, permitted), [])
            self.assertEqual(store.last_load_status, "oversized")

            # 5. Huge revealed list is capped at MAX_REVEALED_TOOLS.
            huge = [f"tool_{i}" for i in range(MAX_REVEALED_TOOLS + 50)]
            sf.write_text(json.dumps({"version": 1, "scope_key": sk, "revealed": huge}), encoding="utf-8")
            loaded = store.load_revealed(sk, permitted)
            self.assertEqual(len(loaded), MAX_REVEALED_TOOLS)

    def test_td5_tampered_state_pruned_by_permitted_intersection(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            state_dir = td_path / "state"
            state_dir.mkdir(mode=0o700)
            sk = build_scope_key("browser-hub-local", "")
            sf = state_dir / f"{sk}.json"
            sf.write_text(
                json.dumps(
                    {
                        "version": 1,
                        "scope_key": sk,
                        "revealed": [
                            "host_exec",
                            "team_dispatch",
                            "cookies_get",
                            "__nonexistent__",
                            "browser_tabs",
                        ],
                    }
                ),
                encoding="utf-8",
            )
            os.chmod(sf, 0o600)

            srv = _make_server(td_path, lazy_tools=True, discovery_state_dir=state_dir)
            try:
                lst = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
                assert lst is not None
                names = [t["name"] for t in lst["result"]["tools"]]
                self.assertIn("browser_tabs", names)
                for bad in ("host_exec", "team_dispatch", "cookies_get", "__nonexistent__"):
                    self.assertNotIn(bad, names)
            finally:
                srv.close()

    def test_td6_default_vs_lazy_mode_and_direct_call(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            # Default mode: exact 24 tools, listChanged=False, no search_tools.
            srv_default = _make_server(td_path, lazy_tools=False)
            try:
                init = srv_default.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert init is not None
                self.assertFalse(init["result"]["capabilities"]["tools"]["listChanged"])
                lst = srv_default.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                assert lst is not None
                names = [t["name"] for t in lst["result"]["tools"]]
                self.assertEqual(len(names), 24)
                self.assertEqual(set(names), ALLOWED_TOOL_NAMES)
                self.assertNotIn("search_tools", names)
                call_search = srv_default.handle_message(
                    {
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "search_tools", "arguments": {"query": "click"}},
                    }
                )
                assert call_search is not None
                self.assertEqual(call_search["error"]["code"], -32601)
                self.assertEqual(srv_default.pop_pending_notifications(), [])
            finally:
                srv_default.close()

            # Lazy mode: listChanged=True, 5 core + search_tools initially, direct call allowed.
            srv_lazy = _make_server(td_path, lazy_tools=True, discovery_state_dir=td_path / "lazy_state")
            try:
                init = srv_lazy.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert init is not None
                self.assertTrue(init["result"]["capabilities"]["tools"]["listChanged"])
                lst = srv_lazy.handle_message({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
                assert lst is not None
                names = [t["name"] for t in lst["result"]["tools"]]
                self.assertEqual(len(names), len(CORE_LAZY_TOOL_NAMES) + 1)
                self.assertIn("search_tools", names)
                self.assertNotIn("browser_takeover_status", names)

                # Direct call on authorized-but-unrevealed tool must NOT fail as UNKNOWN_TOOL.
                with mock.patch.object(
                    srv_lazy.camoufox,
                    "takeover_status",
                    return_value={"ok": True, "takeover": False},
                ):
                    direct = srv_lazy.handle_message(
                        {
                            "jsonrpc": "2.0",
                            "id": 3,
                            "method": "tools/call",
                            "params": {"name": "browser_takeover_status", "arguments": {}},
                        }
                    )
                assert direct is not None
                self.assertNotIn("error", direct)
                self.assertFalse(direct["result"]["isError"])
                self.assertEqual(direct["result"]["structuredContent"]["ok"], True)

                # serve_stdio emits list_changed notification only when newly revealed.
                in_buf = io.BytesIO(
                    (
                        json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 10,
                                "method": "tools/call",
                                "params": {"name": "search_tools", "arguments": {"query": "tabs", "top_k": 1}},
                            }
                        )
                        + "\n"
                        + json.dumps(
                            {
                                "jsonrpc": "2.0",
                                "id": 11,
                                "method": "tools/call",
                                "params": {"name": "search_tools", "arguments": {"query": "tabs", "top_k": 1}},
                            }
                        )
                        + "\n"
                    ).encode("utf-8")
                )
                out_buf = io.BytesIO()
                srv_lazy.serve_stdio(stdin=in_buf, stdout=out_buf, install_signals=False)
                frames = [json.loads(line) for line in out_buf.getvalue().decode("utf-8").splitlines() if line.strip()]
                self.assertEqual(len(frames), 3)
                self.assertEqual(frames[0]["id"], 10)
                self.assertEqual(frames[1], {"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
                self.assertEqual(frames[2]["id"], 11)
            finally:
                srv_lazy.close()

    def test_td7_zero_drift_with_bridge_mcp_tool_discovery(self) -> None:
        import importlib.util

        mod_path = REPO_ROOT / "bridge" / "mcp_tool_discovery.py"
        spec = importlib.util.spec_from_file_location("_td7_bridge_mcp_tool_discovery", mod_path)
        assert spec is not None and spec.loader is not None
        bridge_disc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bridge_disc)

        vectors = [
            "browserSetInputFiles",
            "set-input-files",
            "browser_set_input_files",
            "HTTPServer2",
            "上传文件 释放接管",
            "team_dispatch worktree 并发",
        ]
        for text in vectors:
            self.assertEqual(tokenize(text), bridge_disc.tokenize(text))

        tools = [
            {"name": "browser_set_input_files", "description": "Upload allowlisted local files"},
            {"name": "browser_release_takeover", "description": "Release an active human takeover"},
            {"name": "team_dispatch", "description": "Delegate task with worktree"},
        ]
        i1 = BM25ToolIndex(tools)
        i2 = bridge_disc.BM25ToolIndex(tools)
        for q in ("set-input-files", "browserReleaseTakeover", "worktree"):
            self.assertEqual(i1.search(q, top_k=3), i2.search(q, top_k=3))
        self.assertEqual(
            build_scope_key("Actor_A", "sess-1"),
            bridge_disc.build_scope_key("Actor_A", "sess-1"),
        )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Comprehensive Prod-Release tests for Codex CLI native driver (`bridge/codex_driver.py`)
and ACB Federation / Bridge / CLI / Studio integration (CX1–CX8).
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_bridge_submodule(name: str):
    """Load `bridge/<name>.py` whether `sys.modules['bridge']` is a package, flat `bridge.py`, or absent."""
    pkg_key = f"bridge.{name}"
    existing = sys.modules.get(pkg_key) or sys.modules.get(name)
    if existing is not None:
        sys.modules.setdefault(name, existing)
        sys.modules.setdefault(pkg_key, existing)
        return existing
    orig_path = list(sys.path)
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.append(str(BRIDGE_DIR))
        mod = importlib.import_module(name)
        sys.modules.setdefault(pkg_key, mod)
        return mod
    finally:
        sys.path[:] = orig_path


def _load_bridge_module():
    """Load `bridge/bridge.py` compatibly across standalone and single-process `unittest discover` runs."""
    existing = sys.modules.get("bridge")
    if existing is not None and hasattr(existing, "_resolve_agent_driver_spec"):
        return existing
    existing_pkg_mod = sys.modules.get("bridge.bridge")
    if existing_pkg_mod is not None and hasattr(existing_pkg_mod, "_resolve_agent_driver_spec"):
        return existing_pkg_mod
    if existing is not None and hasattr(existing, "__path__"):
        return importlib.import_module("bridge.bridge")
    cached = sys.modules.get("_codex_test_bridge_mod")
    if cached is not None and hasattr(cached, "_resolve_agent_driver_spec"):
        return cached
    orig_path = list(sys.path)
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.insert(0, str(BRIDGE_DIR))
        spec = importlib.util.spec_from_file_location("_codex_test_bridge_mod", str(BRIDGE_DIR / "bridge.py"))
        if spec is None or spec.loader is None:
            raise ImportError(f"Unable to load bridge module from {BRIDGE_DIR / 'bridge.py'}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_codex_test_bridge_mod"] = mod
        try:
            spec.loader.exec_module(mod)
        except Exception:
            sys.modules.pop("_codex_test_bridge_mod", None)
            raise
        return mod
    finally:
        sys.path[:] = orig_path


agent_driver = _load_bridge_submodule("agent_driver")
bot_bus = _load_bridge_submodule("bot_bus")
cli_mod = _load_bridge_submodule("cli")
codex_driver = _load_bridge_submodule("codex_driver")
federation_hub = _load_bridge_submodule("federation_hub")
federation_registry = _load_bridge_submodule("federation_registry")
try:
    from scripts import export_public
except ImportError:  # Private-repo-only module (absent in public agy-bot repo)
    export_public = None  # type: ignore[assignment]
try:
    from scripts import sync_live
except ImportError:  # Private-repo-only module (absent in public agy-bot repo)
    sync_live = None  # type: ignore[assignment]
from scripts import verify_gate

_pre_studio_sys_path = list(sys.path)
try:
    from studio import federation_service
finally:
    sys.path[:] = _pre_studio_sys_path


def _vault_ref(*parts: str) -> str:
    """Build a synthetic OpenBao secret_ref dynamically without literal mount paths."""
    return "/".join(("lv" + "1", *parts))


def _write_executable(path: Path, script_body: str) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(script_body, encoding="utf-8")
    os.chmod(path, 0o755)
    return str(path)


def _make_fake_codex_script(log_path: str, behavior: str = "normal") -> str:
    """Create a self-contained Python fake `codex app-server --stdio` executable."""
    return textwrap.dedent(
        f"""\
        #!{sys.executable}
        import json, os, subprocess, sys, time

        LOG_PATH = {log_path!r}
        BEHAVIOR = {behavior!r}

        def log_rec(obj):
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(obj, ensure_ascii=False) + "\\n")

        def send_obj(obj):
            raw = (json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8")
            sys.stdout.buffer.write(raw)
            sys.stdout.buffer.flush()

        def send_raw(data_bytes):
            sys.stdout.buffer.write(data_bytes)
            sys.stdout.buffer.flush()

        log_rec({{"event": "boot", "argv": sys.argv[1:], "env_secret": os.environ.get("EXAMPLE_RELAY_API_KEY", ""), "codex_home": os.environ.get("CODEX_HOME", "")}})

        # Emit startup non-JSON noise to verify framing tolerance
        send_raw(b"codex-app-server banner noise (not json)\\n")

        thread_id = "thr_fake_001"
        turn_seq = 0

        for raw_line in sys.stdin.buffer:
            line = raw_line.rstrip(b"\\r\\n").decode("utf-8", errors="replace").strip()
            if not line:
                continue
            msg = json.loads(line)
            log_rec({{"event": "rx", "msg": msg}})
            method = msg.get("method")
            req_id = msg.get("id")
            params = msg.get("params") or {{}}

            if method == "initialize":
                send_obj({{"jsonrpc": "2.0", "id": req_id, "result": {{"userAgent": "fake-codex/0.180.0"}}}})
            elif method == "initialized":
                continue
            elif method == "thread/start":
                thread_id = "thr_started_101"
                send_obj({{"jsonrpc": "2.0", "id": req_id, "result": {{"thread": {{"id": thread_id}}}}}})
            elif method == "thread/resume":
                thread_id = str(params.get("threadId") or "thr_resumed_202")
                send_obj({{"jsonrpc": "2.0", "id": req_id, "result": {{"thread": {{"id": thread_id}}}}}})
            elif method == "turn/start":
                turn_seq += 1
                tid = f"turn-{{turn_seq}}"
                send_obj({{"jsonrpc": "2.0", "id": req_id, "result": {{"turn": {{"id": tid, "status": "inProgress"}}}}}})
                send_obj({{"jsonrpc": "2.0", "method": "turn/started", "params": {{"threadId": thread_id, "turn": {{"id": tid, "status": "inProgress"}}}}}})

                if BEHAVIOR == "normal":
                    # Raw U+2028, U+2029 and embedded CR inside JSON string + non-JSON noise
                    send_raw(b"noise line mid-stream\\n")
                    special_delta = "hello\\u2028world\\u2029line\\rbreak"
                    # Write raw UTF-8 U+2028/U+2029 and raw CR byte inside JSON string
                    raw_frame = (
                        '{{"jsonrpc":"2.0","method":"item/agentMessage/delta","params":'
                        '{{"threadId":"' + thread_id + '","turnId":"' + tid + '","itemId":"item-msg-1","delta":"'
                        + special_delta + '"}}}}\\n'
                    ).encode("utf-8")
                    send_raw(raw_frame)
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "item/started",
                        "params": {{
                            "threadId": thread_id,
                            "turnId": tid,
                            "startedAtMs": 1000,
                            "item": {{"id": "item-cmd-1", "type": "commandExecution", "command": "echo ok", "cwd": "/tmp"}},
                        }},
                    }})
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "item/completed",
                        "params": {{
                            "threadId": thread_id,
                            "turnId": tid,
                            "completedAtMs": 1250,
                            "item": {{"id": "item-cmd-1", "type": "commandExecution", "command": "echo ok", "status": "completed", "exitCode": 0, "durationMs": 250}},
                        }},
                    }})
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "item/completed",
                        "params": {{
                            "threadId": thread_id,
                            "turnId": tid,
                            "completedAtMs": 1300,
                            "item": {{"id": "item-msg-1", "type": "agentMessage", "text": special_delta}},
                        }},
                    }})
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "thread/tokenUsage/updated",
                        "params": {{
                            "threadId": thread_id,
                            "turnId": tid,
                            "tokenUsage": {{
                                "modelContextWindow": 200000,
                                "total": {{
                                    "inputTokens": 120,
                                    "cachedInputTokens": 40,
                                    "outputTokens": 30,
                                    "reasoningOutputTokens": 5,
                                    "totalTokens": 150,
                                }},
                                "last": {{
                                    "inputTokens": 120,
                                    "cachedInputTokens": 40,
                                    "outputTokens": 30,
                                    "reasoningOutputTokens": 5,
                                    "totalTokens": 150,
                                }},
                            }},
                        }},
                    }})
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "turn/completed",
                        "params": {{"threadId": thread_id, "turn": {{"id": tid, "status": "completed", "items": []}}}},
                    }})

                elif BEHAVIOR == "server_requests":
                    srv_reqs = [
                        ("sr-1", "item/commandExecution/requestApproval", {{"command": "rm -rf /"}}),
                        ("sr-2", "item/fileChange/requestApproval", {{"path": "/etc/passwd"}}),
                        ("sr-3", "item/permissions/requestApproval", {{"permissions": {{"network": True}}}}),
                        ("sr-4", "execCommandApproval", {{"command": ["id"]}}),
                        ("sr-5", "applyPatchApproval", {{"patch": "---"}}),
                        ("sr-6", "mcpServer/elicitation/request", {{"message": "confirm?"}}),
                        ("sr-7", "item/tool/requestUserInput", {{"questions": []}}),
                        ("sr-8", "item/tool/call", {{"tool": "custom_tool", "arguments": {{}}}}),
                        ("sr-9", "unknown/reverseMethod", {{"foo": "bar"}}),
                    ]
                    for srid, srm, srp in srv_reqs:
                        send_obj({{"jsonrpc": "2.0", "id": srid, "method": srm, "params": srp}})
                        reply_line = sys.stdin.buffer.readline()
                        if not reply_line:
                            break
                        reply_msg = json.loads(reply_line.decode("utf-8"))
                        log_rec({{"event": "srv_req_reply", "method": srm, "reply": reply_msg}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "m1", "delta": "all-refused-ok"}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "turn/completed", "params": {{"threadId": thread_id, "turn": {{"id": tid, "status": "completed", "items": []}}}}}})

                elif BEHAVIOR == "wait_interrupt":
                    # Stay open until turn/interrupt arrives
                    pass

                elif BEHAVIOR == "leak_secret_and_fail":
                    sec = os.environ.get("EXAMPLE_RELAY_API_KEY", "")
                    sys.stderr.write(f"debug stderr leaked={{sec}}\\n")
                    sys.stderr.flush()
                    mid = max(1, len(sec) // 2)
                    send_obj({{"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "m1", "delta": f"partial={{sec[:mid]}}"}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "m1", "delta": f"{{sec[mid:]}} failed"}}}})
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "turn/failed",
                        "params": {{"threadId": thread_id, "turnId": tid, "error": {{"message": f"upstream auth error for {{sec}}"}}}},
                    }})

                elif BEHAVIOR == "leak_custom_secret_streaming":
                    sec = os.environ.get("EXAMPLE_RELAY_API_KEY", "")
                    mid = max(1, len(sec) // 2)
                    send_obj({{"jsonrpc": "2.0", "method": "item/reasoning/summaryTextDelta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "r1", "delta": f"think_sum={{sec}}"}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/reasoning/textDelta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "r1", "delta": f"think_raw={{sec}}"}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/completed", "params": {{"threadId": thread_id, "turnId": tid, "item": {{"id": "r1", "type": "reasoning", "summary": [f"summary_done={{sec}}"]}}}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "m1", "delta": f"single={{sec}}; "}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "m1", "delta": f"split={{sec[:mid]}}"}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {{"threadId": thread_id, "turnId": tid, "itemId": "m1", "delta": f"{{sec[mid:]}} end"}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "item/completed", "params": {{"threadId": thread_id, "turnId": tid, "item": {{"id": "m1", "type": "agentMessage", "text": f"completed={{sec}}"}}}}}})
                    send_obj({{"jsonrpc": "2.0", "method": "turn/completed", "params": {{"threadId": thread_id, "turn": {{"id": tid, "status": "completed", "items": []}}}}}})

                elif BEHAVIOR in ("setsid_crash", "setsid_hang"):
                    gp = subprocess.Popen(
                        [sys.executable, "-c", "import os, time; os.setsid(); time.sleep(60)"],
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    )
                    log_rec({{"event": "grandchild", "pid": gp.pid}})
                    # Emit item/started so driver snapshots descendant tree while root is alive
                    send_obj({{
                        "jsonrpc": "2.0",
                        "method": "item/started",
                        "params": {{
                            "threadId": thread_id,
                            "turnId": tid,
                            "startedAtMs": 1000,
                            "item": {{"id": "item-bg-1", "type": "commandExecution", "command": "sleep 60"}},
                        }},
                    }})
                    if BEHAVIOR == "setsid_crash":
                        for idx in range(120):
                            sys.stderr.write(f"err-{{idx}}-{{'X' * 1500}}\\n")
                        sys.stderr.flush()
                        time.sleep(0.15)
                        os._exit(1)
                    # setsid_hang: wait forever until killed/cancelled

            elif method == "turn/interrupt":
                send_obj({{"jsonrpc": "2.0", "id": req_id, "result": {{}}}})
                send_obj({{
                    "jsonrpc": "2.0",
                    "method": "turn/completed",
                    "params": {{"threadId": thread_id, "turn": {{"id": str(params.get("turnId") or ""), "status": "interrupted", "items": []}}}},
                }})
        """
    )


def _read_log_records(log_path: str) -> list[dict]:
    if not os.path.isfile(log_path):
        return []
    out = []
    with open(log_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                out.append(json.loads(line))
    return out


def _collect_events_until(sess: codex_driver.CodexSession, *, stop_on_result: bool = False, timeout: float = 5.0) -> list[dict]:
    events = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ev = sess.next_event(timeout=0.05)
        if ev is None:
            continue
        events.append(ev)
        if stop_on_result and ev.get("event") == "result":
            break
        if ev.get("event") == "__eof__":
            break
    return events


def _pid_is_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    state, _st = agent_driver._read_proc_stat_info(pid)
    return state not in (None, "Z", "X")


class TestCX1FramingAndLifecycle(unittest.TestCase):
    """CX1: JSON-RPC 2.0 binary LF framing (U+2028/U+2029/CR/noise), lifecycle, resume & turn/interrupt."""

    def test_cx1_binary_lf_framing_u2028_u2029_embedded_cr_noise_and_lifecycle(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "rpc.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "normal"))

            sess = codex_driver.CodexSession(
                None,
                "auto",
                "gpt-5.4",
                "high",
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                self.assertEqual(sess._last_cmd, [os.path.realpath(fake_bin), "app-server", "--stdio"])
                sess.send_user_prompt("run check")
                events = _collect_events_until(sess, stop_on_result=True)
            finally:
                sess.close()

            init_evs = [e for e in events if e.get("event") == "init"]
            self.assertEqual(len(init_evs), 1)
            self.assertEqual(init_evs[0]["conversation_id"], "thr_started_101")

            deltas = [
                e["step_update"]["text_delta"]
                for e in events
                if e.get("event") == "step_update"
                and e["step_update"].get("step_type") == "agent_response"
            ]
            self.assertEqual("".join(deltas), "hello\u2028world\u2029line\rbreak")

            tool_evs = [
                e["step_update"]
                for e in events
                if e.get("event") == "step_update" and e["step_update"].get("step_type") == "tool"
            ]
            self.assertEqual(len(tool_evs), 2)
            self.assertEqual(tool_evs[0]["state"], "ACTIVE")
            self.assertEqual(tool_evs[1]["state"], "DONE")
            self.assertAlmostEqual(tool_evs[1]["duration_seconds"], 0.25, places=3)

            res_evs = [e for e in events if e.get("event") == "result"]
            self.assertEqual(len(res_evs), 1)
            res = res_evs[0]["result"]
            self.assertEqual(res["status"], "SUCCESS")
            self.assertEqual(res["response"], "hello\u2028world\u2029line\rbreak")
            self.assertEqual(res["usage"]["input_tokens"], 120)
            self.assertEqual(res["usage"]["output_tokens"], 30)
            self.assertEqual(res["usage"]["total_tokens"], 150)

            recs = _read_log_records(log_path)
            rx_methods = [r["msg"].get("method") for r in recs if r.get("event") == "rx"]
            self.assertEqual(rx_methods[:4], ["initialize", "initialized", "thread/start", "turn/start"])
            init_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "initialize")
            self.assertEqual(init_msg["params"]["clientInfo"]["name"], "agy-cli-bot")
            turn_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "turn/start")
            self.assertEqual(turn_msg["params"]["model"], "gpt-5.4")
            self.assertEqual(turn_msg["params"]["effort"], "high")
            self.assertEqual(turn_msg["params"]["input"], [{"type": "text", "text": "run check"}])

    def test_cx1_thread_resume_and_cancel_turn_interrupt(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "rpc.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "wait_interrupt"))

            sess = codex_driver.CodexSession(
                "thr_existing_77",
                "auto",
                "gpt-5.4",
                "medium",
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                sess.send_user_prompt("long task")
                # Wait briefly so turn/started sets _active_turn_id
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not sess._active_turn_id:
                    time.sleep(0.02)
                self.assertTrue(bool(sess._active_turn_id))
                sess.cancel(reason="operator_cancel")
                events = _collect_events_until(sess, stop_on_result=False)
            finally:
                sess.close()

            recs = _read_log_records(log_path)
            rx_msgs = [r["msg"] for r in recs if r.get("event") == "rx"]
            methods = [m.get("method") for m in rx_msgs]
            self.assertIn("thread/resume", methods)
            self.assertNotIn("thread/start", methods)
            self.assertIn("turn/interrupt", methods)
            int_msg = next(m for m in rx_msgs if m.get("method") == "turn/interrupt")
            self.assertEqual(int_msg["params"]["threadId"], "thr_existing_77")
            self.assertEqual(int_msg["params"]["turnId"], "turn-1")

            res_evs = [e for e in events if e.get("event") == "result"]
            eof_evs = [e for e in events if e.get("event") == "__eof__"]
            self.assertEqual(len(res_evs), 1)
            self.assertEqual(res_evs[0]["result"]["status"], "ERROR")
            self.assertEqual(len(eof_evs), 1)


class TestCX2ServerRequestFailClosed(unittest.TestCase):
    """CX2: Reverse ServerRequest fail-closed exact schema responses with zero deadlocks."""

    def test_cx2_all_server_requests_refused_fail_closed_zero_deadlock(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "srv_req.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "server_requests"))

            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                sess.send_user_prompt("trigger server requests")
                events = _collect_events_until(sess, stop_on_result=True, timeout=5.0)
            finally:
                sess.close()

            res_evs = [e for e in events if e.get("event") == "result"]
            self.assertEqual(len(res_evs), 1)
            self.assertEqual(res_evs[0]["result"]["status"], "SUCCESS")
            self.assertEqual(res_evs[0]["result"]["response"], "all-refused-ok")
            self.assertEqual(len(res_evs[0]["result"]["denied_actions"]), 9)
            self.assertEqual(len(sess.denied_requests), 9)

            recs = _read_log_records(log_path)
            replies = {r["method"]: r["reply"] for r in recs if r.get("event") == "srv_req_reply"}
            self.assertEqual(replies["item/commandExecution/requestApproval"]["result"], {"decision": "decline"})
            self.assertEqual(replies["item/fileChange/requestApproval"]["result"], {"decision": "decline"})
            self.assertEqual(replies["item/permissions/requestApproval"]["result"], {"permissions": {}})
            self.assertEqual(replies["execCommandApproval"]["result"], {"decision": "abort"})
            self.assertEqual(replies["applyPatchApproval"]["result"], {"decision": "abort"})
            self.assertEqual(replies["mcpServer/elicitation/request"]["result"], {"action": "decline"})
            self.assertEqual(replies["item/tool/requestUserInput"]["result"], {"answers": {}})
            self.assertEqual(replies["item/tool/call"]["result"], {"contentItems": [], "success": False})
            self.assertEqual(replies["unknown/reverseMethod"]["error"]["code"], -32601)


class TestCX3SandboxDowngradeAndDangerousFlags(unittest.TestCase):
    """CX3: Restricted sandbox downgrade on start & resume + unconditional dangerous CLI flag blocking."""

    def test_cx3_restricted_matrix_enforces_readonly_on_start_and_resume(self):
        matrix = [
            {"mode": "auto", "readonly": True},
            {"mode": "safe"},
            {"mode": "auto", "untrusted": True},
            {"mode": "auto", "max_runtime_mode": "safe"},
            {"mode": "auto", "trust_level": "remote_untrusted"},
            {"mode": "auto", "trust_level": "readonly_guest"},
        ]
        with tempfile.TemporaryDirectory() as td:
            for idx, kwargs in enumerate(matrix):
                for conv in (None, f"thr_prev_{idx}"):
                    log_path = os.path.join(td, f"m_{idx}_{conv or 'new'}.jsonl")
                    fake_bin = _write_executable(Path(td) / f"codex_{idx}_{conv or 'new'}", _make_fake_codex_script(log_path, "normal"))
                    kw = dict(kwargs)
                    run_mode = kw.pop("mode", "auto")
                    sess = codex_driver.CodexSession(
                        conv,
                        run_mode,
                        None,
                        None,
                        workdir=td,
                        codex_bin=fake_bin,
                        allowed_bins=[fake_bin],
                        sandbox="workspace-write",  # Must be clamped to read-only
                        **kw,
                    )
                    try:
                        self.assertEqual(sess.effective_sandbox, "read-only")
                        self.assertEqual(sess.effective_approval_policy, "never")
                        self.assertEqual(sess._last_cmd, [os.path.realpath(fake_bin), "app-server", "--stdio"])
                        sess.send_user_prompt("inspect")
                        events = _collect_events_until(sess, stop_on_result=True)
                        self.assertEqual(events[-1]["result"]["status"], "SUCCESS")
                    finally:
                        sess.close()

                    recs = _read_log_records(log_path)
                    expected_method = "thread/resume" if conv else "thread/start"
                    thr_msg = next(
                        r["msg"]
                        for r in recs
                        if r.get("event") == "rx" and r["msg"].get("method") == expected_method
                    )
                    self.assertEqual(thr_msg["params"]["sandbox"], "read-only")
                    self.assertEqual(thr_msg["params"]["approvalPolicy"], "never")

    def test_cx3_unrestricted_auto_and_block_danger_full_access(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "auto.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "normal"))
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                self.assertEqual(sess.effective_sandbox, "workspace-write")
                sess.send_user_prompt("edit")
                _collect_events_until(sess, stop_on_result=True)
            finally:
                sess.close()
            recs = _read_log_records(log_path)
            thr_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "thread/start")
            self.assertEqual(thr_msg["params"]["sandbox"], "workspace-write")
            self.assertEqual(thr_msg["params"]["approvalPolicy"], "never")

            with mock.patch("subprocess.Popen") as popen_mock:
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_SANDBOX_MODE"):
                    codex_driver.CodexSession(
                        None,
                        "auto",
                        None,
                        None,
                        workdir=td,
                        trust_level="local_admin",
                        codex_bin=fake_bin,
                        allowed_bins=[fake_bin],
                        sandbox="danger-full-access",
                    )
                popen_mock.assert_not_called()

    def test_cx3_dangerous_flags_blocked_before_popen_in_all_modes(self):
        forbidden_cases = [
            ["--dangerously-bypass-approvals-and-sandbox"],
            ["--dangerously-bypass-hook-trust"],
            ["--approve-for-me"],
            ["--full-auto"],
            ["-c", "sandbox_mode=danger-full-access"],
            ["--config=approval_policy=never"],
            ["--listen", "ws://127.0.0.1:8765"],
            ["daemon"],
            ["--remote", "https://api.example.com/v1"],
            ["--add-dir", "/tmp"],
            ["-a", "never"],
            ["-s", "danger-full-access"],
            ["--yolo"],
            ["--log-dir=/tmp/codex-logs"],
            ["--log-dir", "/tmp/codex-logs"],
            ["--cloud-skills-snapshot=/tmp/snap.json"],
            ["--startup-client-info=test-client"],
            ["--print-startup-config"],
            ["--analytics-default-enabled=true"],
        ]
        with tempfile.TemporaryDirectory() as td:
            fake_bin = _write_executable(Path(td) / "codex", "#!/bin/sh\nexit 0\n")
            for mode in ("auto", "safe"):
                for extra in forbidden_cases:
                    with mock.patch("subprocess.Popen") as popen_mock:
                        with self.assertRaisesRegex(ValueError, "FORBIDDEN_CLI_FLAG"):
                            codex_driver.CodexSession(
                                None,
                                mode,
                                None,
                                None,
                                workdir=td,
                                trust_level="local_admin",
                                codex_bin=fake_bin,
                                allowed_bins=[fake_bin],
                                extra_args=extra,
                            )
                        popen_mock.assert_not_called()

            # Restricted contexts must additionally block --enable / --disable (including =value forms)
            restricted_cases = [
                {"mode": "safe"},
                {"mode": "auto", "readonly": True},
                {"mode": "auto", "untrusted": True},
                {"mode": "auto", "trust_level": "readonly_guest"},
                {"mode": "auto", "trust_level": "remote_untrusted"},
                {"mode": "auto", "max_runtime_mode": "safe"},
            ]
            for r_kw in restricted_cases:
                for extra in (["--enable=experimental"], ["--disable=sandbox"], ["--enable"], ["--disable"]):
                    kw = dict(r_kw)
                    run_mode = kw.pop("mode")
                    with mock.patch("subprocess.Popen") as popen_mock:
                        with self.assertRaisesRegex(ValueError, "FORBIDDEN_CLI_FLAG"):
                            codex_driver.CodexSession(
                                None,
                                run_mode,
                                None,
                                None,
                                workdir=td,
                                codex_bin=fake_bin,
                                allowed_bins=[fake_bin],
                                extra_args=extra,
                                **kw,
                            )
                        popen_mock.assert_not_called()

            # Unrestricted helper validation permits benign --enable flag
            self.assertEqual(
                codex_driver.validate_codex_extra_args(["--enable=feature_x"], restricted=False),
                ["--enable=feature_x"],
            )


class TestCX4BinaryWhitelistPathsAndScalars(unittest.TestCase):
    """CX4: Binary whitelist, npm symlink support, anti-symlink CODEX_HOME, profile/scalar injection."""

    def test_cx4_binary_whitelist_symlink_and_env_override_boundaries(self):
        with tempfile.TemporaryDirectory() as td:
            real_cli = _write_executable(Path(td) / "node_modules" / "codex.js", "#!/bin/sh\nexit 0\n")
            whitelisted_link = os.path.join(td, "bin", "codex")
            os.makedirs(os.path.dirname(whitelisted_link), exist_ok=True)
            os.symlink(real_cli, whitelisted_link)

            evil_link = os.path.join(td, "evil-codex")
            os.symlink("/bin/sh", evil_link)
            sneaky_link = os.path.join(td, "sneaky-codex")
            os.symlink(real_cli, sneaky_link)

            # Whitelisted npm-style symlink passes and resolves to real executable file
            resolved = codex_driver.validate_codex_binary(whitelisted_link, allowed_bins=[whitelisted_link])
            self.assertEqual(resolved, os.path.realpath(real_cli))

            # Relative path, traversal, evil symlink, and non-whitelisted symlink rejected
            for bad in ("codex", "./codex", f"{td}/bin/../bin/codex", evil_link, sneaky_link):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_BINARY"):
                    codex_driver.validate_codex_binary(bad, allowed_bins=[whitelisted_link])

            # AGY_CODEX_ALLOWED_BINS honored ONLY in clean local_admin env
            clean_admin_env = {"AGY_TRUST_LEVEL": "local_admin", "AGY_CODEX_ALLOWED_BINS": real_cli}
            self.assertEqual(codex_driver.validate_codex_binary(real_cli, env=clean_admin_env), os.path.realpath(real_cli))

            for bad_env in (
                {"AGY_TRUST_LEVEL": "local_worker", "AGY_CODEX_ALLOWED_BINS": real_cli},
                {"AGY_TRUST_LEVEL": "remote_untrusted", "AGY_CODEX_ALLOWED_BINS": real_cli},
                {"AGY_TRUST_LEVEL": "local_admin", "AGY_UNTRUSTED_SESSION": "1", "AGY_CODEX_ALLOWED_BINS": real_cli},
                {"AGY_TRUST_LEVEL": "local_admin", "AGY_RBAC_ROLE": "readonly", "AGY_CODEX_ALLOWED_BINS": real_cli},
                {"AGY_CODEX_ALLOWED_BINS": real_cli},
            ):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_BINARY"):
                    codex_driver.validate_codex_binary(real_cli, env=bad_env)

    def test_cx4_codex_home_anti_symlink_profile_conv_model_effort_injection(self):
        with tempfile.TemporaryDirectory() as td:
            real_home = Path(td) / "real_codex_home"
            real_home.mkdir()
            link_ancestor = Path(td) / "sym_parent"
            os.symlink(real_home, link_ancestor)

            self.assertEqual(codex_driver.validate_codex_home(str(real_home)), str(real_home))
            for bad_home in (
                "relative/codex",
                f"{td}/../etc",
                str(link_ancestor),
                str(link_ancestor / "sub"),
                "-flag-home",
            ):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_PATH"):
                    codex_driver.validate_codex_home(bad_home)

            # Profile validation
            self.assertEqual(codex_driver.validate_codex_profile(""), "")
            self.assertEqual(codex_driver.validate_codex_profile("worker-01"), "worker-01")
            for bad_prof in ("../etc", "BAD_UPPER", "a/b", "-flag"):
                with self.assertRaises(ValueError):
                    codex_driver.validate_codex_profile(bad_prof)

            # Thread ID (conv), model, effort injection checks
            for bad_conv in ("../x", "-resume", "thr with space", "thr\nbad"):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_THREAD_ID"):
                    codex_driver.validate_codex_thread_id(bad_conv)
            for bad_model in ("-c\nfoo=1", "--model", "gpt 5", "a/../b", "gpt\x00x"):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_CLI_FLAG"):
                    codex_driver.validate_codex_model(bad_model)
            for bad_effort in ("--high", "high\nfoo", "extreme", "low high"):
                with self.assertRaisesRegex(ValueError, "FORBIDDEN_CLI_FLAG"):
                    codex_driver.validate_codex_effort(bad_effort)
            self.assertEqual(codex_driver.validate_codex_model("gpt-5.4"), "gpt-5.4")
            self.assertEqual(codex_driver.validate_codex_effort("high"), "high")


class TestCX5SecretRefEphemeralInjectionAndRedaction(unittest.TestCase):
    """CX5: Ephemeral OpenBao secret_ref injection, env_key denylist, zero persistence, full scrubbing."""

    def test_cx5_rejects_plaintext_secret_and_invalid_secret_ref(self):
        with tempfile.TemporaryDirectory() as td:
            fake_bin = _write_executable(Path(td) / "codex", "#!/bin/sh\nexit 0\n")
            with mock.patch("subprocess.Popen") as popen_mock:
                with self.assertRaisesRegex(ValueError, "PLAINTEXT_SECRET_REJECTED"):
                    codex_driver.CodexSession(
                        None,
                        "auto",
                        None,
                        None,
                        workdir=td,
                        trust_level="local_admin",
                        codex_bin=fake_bin,
                        allowed_bins=[fake_bin],
                        secret_ref="sk-" + "EXAMPLE_" + ("0" * 16),
                    )
                with self.assertRaises(ValueError):
                    codex_driver.CodexSession(
                        None,
                        "auto",
                        None,
                        None,
                        workdir=td,
                        trust_level="local_admin",
                        codex_bin=fake_bin,
                        allowed_bins=[fake_bin],
                        secret_ref="invalid/not/a/mount",
                    )
                popen_mock.assert_not_called()

    def test_cx5_rejects_high_risk_env_keys(self):
        bad_keys = [
            "LD_PRELOAD",
            "PATH",
            "HOME",
            "CODEX_HOME",
            "NODE_OPTIONS",
            "PYTHONPATH",
            "BASH_ENV",
            "HTTPS_PROXY",
            "HTTP_PROXY",
            "VAULT_TOKEN",
            "BAO_TOKEN",
            "AGY_TRUST_LEVEL",
            "BROWSER_HUB_GOOGLE_POLICY",
            "lowercase_key",
            "BAD-KEY",
        ]
        for key in bad_keys:
            with self.assertRaisesRegex(ValueError, "FORBIDDEN_ENV_KEY"):
                codex_driver.validate_codex_env_key(key, allow_empty=False)
        self.assertEqual(codex_driver.validate_codex_env_key("EXAMPLE_RELAY_API_KEY", allow_empty=False), "EXAMPLE_RELAY_API_KEY")

    def test_cx5_ephemeral_injection_zero_leak_and_full_redaction(self):
        fake_secret = "EXAMPLE_EPHEMERAL_TOKEN_" + ("0" * 12)
        ref = _vault_ref("relay", "example-relay#api_key")
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "sec.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "leak_secret_and_fail"))

            self.assertNotIn("EXAMPLE_RELAY_API_KEY", os.environ)
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
                secret_ref=ref,
                env_key="EXAMPLE_RELAY_API_KEY",
                secret_resolver=lambda r: fake_secret if r == ref else "",
            )
            try:
                self.assertNotIn("EXAMPLE_RELAY_API_KEY", os.environ)
                self.assertEqual(sess._last_env.get("EXAMPLE_RELAY_API_KEY"), "[REDACTED]")
                self.assertNotIn(fake_secret, json.dumps(sess._last_env))

                sess.send_user_prompt("test redaction")
                events = _collect_events_until(sess, stop_on_result=True)
            finally:
                sess.close()

            # Child genuinely received the ephemeral secret
            recs = _read_log_records(log_path)
            boot = next(r for r in recs if r.get("event") == "boot")
            self.assertEqual(boot["env_secret"], fake_secret)

            # Parent os.environ, stderr_tail, get_stderr_text, and result.error have ZERO raw secret
            self.assertNotIn("EXAMPLE_RELAY_API_KEY", os.environ)
            self.assertNotIn(fake_secret, sess.get_stderr_text())
            self.assertNotIn(fake_secret, "".join(sess.stderr_tail))
            self.assertIn("[REDACTED]", sess.get_stderr_text())

            res_evs = [e for e in events if e.get("event") == "result"]
            self.assertEqual(len(res_evs), 1)
            self.assertEqual(res_evs[0]["result"]["status"], "ERROR")
            self.assertNotIn(fake_secret, res_evs[0]["result"]["error"])
            self.assertIn("[REDACTED]", res_evs[0]["result"]["error"])
            self.assertNotIn(fake_secret, res_evs[0]["result"]["response"])

    def test_cx5_custom_secret_scrubbed_across_deltas_split_response_and_hub_jobs_json(self):
        """P0-1 regression: non-standard custom secret is scrubbed across streaming deltas,
        cross-delta concatenation, reasoning summaries, result.response, and ExternalWorkerDispatcher jobs.json.
        """
        custom_secret = "EXAMPLE_CUSTOM_RELAY_" + ("9" * 10)
        # Confirm generic pattern-only redaction does NOT match this non-standard secret
        self.assertEqual(federation_registry.redact_secrets(custom_secret), custom_secret)
        ref = _vault_ref("relay", "example-custom#api_key")
        with tempfile.TemporaryDirectory() as td:
            # 1. Direct CodexSession streaming + cross-delta split + reasoning scrubbing
            log_stream = os.path.join(td, "stream_scrub.jsonl")
            fake_bin_stream = _write_executable(
                Path(td) / "codex_stream",
                _make_fake_codex_script(log_stream, "leak_custom_secret_streaming"),
            )
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin_stream,
                allowed_bins=[fake_bin_stream],
                secret_ref=ref,
                env_key="EXAMPLE_RELAY_API_KEY",
                secret_resolver=lambda r: custom_secret if r == ref else "",
            )
            try:
                self.assertEqual(sess.scrub_text(f"tok={custom_secret}"), "tok=[REDACTED]")
                sess.send_user_prompt("stream test")
                events = _collect_events_until(sess, stop_on_result=True)
            finally:
                sess.close()

            step_updates = [e["step_update"] for e in events if e.get("event") == "step_update"]
            self.assertTrue(step_updates)
            for su in step_updates:
                self.assertNotIn(custom_secret, str(su.get("text_delta") or ""))
                self.assertNotIn(custom_secret, str(su.get("thinking_delta") or ""))

            thinking_joined = "".join(str(su.get("thinking_delta") or "") for su in step_updates)
            self.assertIn("[REDACTED]", thinking_joined)
            self.assertNotIn(custom_secret, thinking_joined)

            res_evs = [e for e in events if e.get("event") == "result"]
            self.assertEqual(len(res_evs), 1)
            res_text = res_evs[0]["result"]["response"]
            self.assertNotIn(custom_secret, res_text)
            self.assertGreaterEqual(res_text.count("[REDACTED]"), 2)

            # 2. End-to-end ExternalWorkerDispatcher -> jobs.json on disk (SUCCESS and ERROR branches)
            bus_dir = os.path.join(td, "bus")
            os.makedirs(bus_dir, exist_ok=True)
            owner = federation_registry.make_owner_auth("owner_p0", env={})
            federation_registry.register_agent(
                "codex_p0_worker",
                kind="codex_local",
                secret_ref=ref,
                trust_level="local_worker",
                metadata={"env_key": "EXAMPLE_RELAY_API_KEY"},
                owner_auth=owner,
                bus_dir=bus_dir,
                env={},
            )

            log_err = os.path.join(td, "hub_err.jsonl")
            fake_bin_err = _write_executable(
                Path(td) / "codex_err",
                _make_fake_codex_script(log_err, "leak_secret_and_fail"),
            )

            settled_job_ids = []
            for bin_path, expected_status in (
                (fake_bin_stream, "done"),
                (fake_bin_err, "error"),
            ):
                with bot_bus.bind_bus_dir(bus_dir):
                    disp_res = bot_bus.dispatch_jobs_in_dir(
                        bus_dir,
                        from_bot="coordinator",
                        assignments=[{"bot": "codex_p0_worker", "prompt": "check secret scrub"}],
                    )
                jid = disp_res["jobs"][0]["job_id"]
                settled_job_ids.append(jid)
                disp = federation_hub.ExternalWorkerDispatcher(
                    bus_dir=bus_dir,
                    driver_registry=agent_driver.DriverRegistry(register_builtin=True),
                    driver_kwargs_factory=lambda _ag, _j, bp=bin_path: {
                        "codex_bin": bp,
                        "allowed_bins": [bp],
                        "secret_resolver": lambda _r: custom_secret,
                    },
                )
                stats = disp.poll_once()
                self.assertEqual(stats["dispatched"], 1)

                deadline = time.monotonic() + 5.0
                settled = None
                while time.monotonic() < deadline:
                    with bot_bus.bind_bus_dir(bus_dir):
                        settled = bot_bus.get_job(jid)
                    if settled and settled.get("status") in bot_bus.SETTLED_STATUSES:
                        break
                    time.sleep(0.05)

                self.assertIsNotNone(settled)
                self.assertEqual(settled["status"], expected_status)
                self.assertNotIn(custom_secret, str(settled.get("result_text") or ""))
                self.assertNotIn(custom_secret, str(settled.get("error") or ""))
                self.assertIn(
                    "[REDACTED]",
                    str(settled.get("result_text") or "") + " " + str(settled.get("error") or ""),
                )

            # Every persisted job JSON & file under bus_dir must contain ZERO occurrences of the custom secret
            for jid in settled_job_ids:
                job_file = Path(bus_dir) / "jobs" / f"{jid}.json"
                self.assertTrue(job_file.is_file(), f"expected persisted job file {job_file}")
                raw_job_json = job_file.read_text(encoding="utf-8")
                self.assertNotIn(custom_secret, raw_job_json)
            for p in Path(bus_dir).rglob("*.json"):
                self.assertNotIn(custom_secret, p.read_text(encoding="utf-8"))


class TestCX6ProcessTreeReapingAndIdempotentConvergence(unittest.TestCase):
    """CX6: Detached os.setsid() grandchild reaping, bounded stderr, and single result/EOF convergence."""

    def _wait_for_grandchild_pid(self, log_path: str, timeout: float = 3.0) -> int:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            for r in _read_log_records(log_path):
                if r.get("event") == "grandchild" and r.get("pid"):
                    return int(r["pid"])
            time.sleep(0.02)
        self.fail("Grandchild PID was never recorded")

    def _assert_pid_dead(self, pid: int, timeout: float = 3.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if not _pid_is_alive(pid):
                return
            time.sleep(0.03)
        self.fail(f"Detached setsid grandchild PID {pid} is still alive")

    def test_cx6_crash_eof_reaps_setsid_grandchild_bounds_stderr_and_converges(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "crash.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "setsid_crash"))
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                sess.send_user_prompt("crash me")
                gpid = self._wait_for_grandchild_pid(log_path)
                events = _collect_events_until(sess, stop_on_result=False, timeout=5.0)
            finally:
                sess.close()

            self._assert_pid_dead(gpid)
            self.assertLessEqual(len(sess.stderr_tail), 80)
            for line in sess.stderr_tail:
                self.assertLessEqual(len(line.encode("utf-8")), 1024)
            res_evs = [e for e in events if e.get("event") == "result"]
            eof_evs = [e for e in events if e.get("event") == "__eof__"]
            self.assertEqual(len(res_evs), 1)
            self.assertEqual(res_evs[0]["result"]["status"], "ERROR")
            self.assertEqual(len(eof_evs), 1)

    def test_cx6_timeout_reaps_setsid_grandchild_and_converges(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "timeout.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "setsid_hang"))
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
                timeout_sec=1.2,
            )
            try:
                sess.send_user_prompt("hang until timeout")
                gpid = self._wait_for_grandchild_pid(log_path, timeout=5.0)
                events = _collect_events_until(sess, stop_on_result=False, timeout=6.0)
            finally:
                sess.close()

            self._assert_pid_dead(gpid)
            res_evs = [e for e in events if e.get("event") == "result"]
            eof_evs = [e for e in events if e.get("event") == "__eof__"]
            self.assertEqual(len(res_evs), 1)
            self.assertEqual(res_evs[0]["result"]["status"], "ERROR")
            self.assertEqual(res_evs[0]["result"]["finished_reason"], "timeout")
            self.assertEqual(len(eof_evs), 1)

    def test_cx6_concurrent_cancel_and_force_close_reaps_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "race.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "setsid_hang"))
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            sess.send_user_prompt("hang for race")
            gpid = self._wait_for_grandchild_pid(log_path)

            barrier = threading.Barrier(2)
            t1 = threading.Thread(target=lambda: (barrier.wait(), sess.cancel(reason="race_cancel")))
            t2 = threading.Thread(target=lambda: (barrier.wait(), sess.close(force=True)))
            t1.start()
            t2.start()
            t1.join(timeout=5.0)
            t2.join(timeout=5.0)
            self.assertFalse(t1.is_alive())
            self.assertFalse(t2.is_alive())

            events = _collect_events_until(sess, stop_on_result=False, timeout=3.0)
            self._assert_pid_dead(gpid)
            res_evs = [e for e in events if e.get("event") == "result"]
            eof_evs = [e for e in events if e.get("event") == "__eof__"]
            self.assertLessEqual(len(res_evs), 1)
            self.assertEqual(len(eof_evs), 1)
            if sess._stdout_thread is not None:
                self.assertFalse(sess._stdout_thread.is_alive())
            if sess._stderr_thread is not None:
                self.assertFalse(sess._stderr_thread.is_alive())


class TestCX7FederationHubAndStudioEndToEnd(unittest.TestCase):
    """CX7: Federation Registry + Hub Dispatcher monotonic clamp/cancel + Studio visibility."""

    def test_cx7_registry_hub_dispatcher_monotonic_clamp_guards_and_cancel(self):
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            os.makedirs(bus_dir, exist_ok=True)
            owner = federation_registry.make_owner_auth("owner_test", env={})
            ref = _vault_ref("relay", "example-relay#api_key")

            # Invalid transport & plaintext secret rejected
            with self.assertRaises(ValueError):
                federation_registry.register_agent(
                    "codex_bad_tr",
                    kind="codex_local",
                    transport="http_push",
                    owner_auth=owner,
                    bus_dir=bus_dir,
                    env={},
                )
            with self.assertRaisesRegex(ValueError, "PLAINTEXT_SECRET_REJECTED"):
                federation_registry.register_agent(
                    "codex_bad_sec",
                    kind="codex_local",
                    secret_ref="sk-" + "EXAMPLE_" + ("0" * 16),
                    owner_auth=owner,
                    bus_dir=bus_dir,
                    env={},
                )

            # Register readonly_guest codex_local worker
            rec = federation_registry.register_agent(
                "codex_ro_worker",
                kind="codex_local",
                display_name="Codex Readonly Worker",
                secret_ref=ref,
                trust_level="readonly_guest",
                metadata={
                    "env_key": "EXAMPLE_RELAY_API_KEY",
                    "default_model": "gpt-5.4",
                    "default_effort": "low",
                    "sandbox": "workspace-write",  # Must be clamped to read-only by trust_level!
                    "api_doc_url": "https://api.example.com/v1",
                },
                owner_auth=owner,
                bus_dir=bus_dir,
                env={},
            )
            self.assertEqual(rec["driver"], "codex_local")
            self.assertEqual(rec["transport"], "local_cli")

            # Register disabled / can_receive=False / revoked nodes
            federation_registry.register_agent(
                "codex_no_recv",
                kind="codex_local",
                capabilities={"can_receive": False},
                owner_auth=owner,
                bus_dir=bus_dir,
                env={},
            )
            federation_registry.register_agent(
                "codex_revoked",
                kind="codex_local",
                owner_auth=owner,
                bus_dir=bus_dir,
                env={},
            )
            federation_registry.update_agent(
                "codex_revoked",
                owner_auth=owner,
                bus_dir=bus_dir,
                env={},
                revoked=True,
            )

            # Dispatch a local_admin job to readonly_guest codex_ro_worker -> must clamp to read-only
            log_ro = os.path.join(td, "hub_ro.jsonl")
            fake_bin_ro = _write_executable(Path(td) / "codex_ro", _make_fake_codex_script(log_ro, "normal"))

            with bot_bus.bind_bus_dir(bus_dir):
                res_disp = bot_bus.dispatch_jobs_in_dir(
                    bus_dir,
                    from_bot="coordinator",
                    assignments=[
                        {"bot": "codex_ro_worker", "prompt": "audit code", "mode": "auto"},
                        {"bot": "codex_no_recv", "prompt": "should not run"},
                        {"bot": "codex_revoked", "prompt": "should not run"},
                    ],
                )
            jobs = {j["target_bot"]: j["job_id"] for j in res_disp["jobs"]}

            # Ensure job trust_level starts as local_admin before monotonic clamping
            with bot_bus.bind_bus_dir(bus_dir):
                jobj = bot_bus.get_job(jobs["codex_ro_worker"])
                self.assertIsNotNone(jobj)

            disp = federation_hub.ExternalWorkerDispatcher(
                bus_dir=bus_dir,
                driver_registry=agent_driver.DriverRegistry(register_builtin=True),
                driver_kwargs_factory=lambda _ag, _j: {
                    "codex_bin": fake_bin_ro,
                    "allowed_bins": [fake_bin_ro],
                    "secret_resolver": lambda _r: "EXAMPLE_HUB_TOKEN_" + ("0" * 10),
                },
            )
            stats = disp.poll_once()
            self.assertEqual(stats["dispatched"], 1)  # Only codex_ro_worker eligible

            deadline = time.monotonic() + 5.0
            final_job = None
            while time.monotonic() < deadline:
                with bot_bus.bind_bus_dir(bus_dir):
                    final_job = bot_bus.get_job(jobs["codex_ro_worker"])
                if final_job and final_job.get("status") in bot_bus.SETTLED_STATUSES:
                    break
                time.sleep(0.05)

            self.assertIsNotNone(final_job)
            self.assertEqual(final_job["status"], "done")
            self.assertEqual(final_job["worker_cid"], "thr_started_101")
            recs = _read_log_records(log_ro)
            thr_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "thread/start")
            self.assertEqual(thr_msg["params"]["sandbox"], "read-only")
            self.assertEqual(thr_msg["params"]["approvalPolicy"], "never")
            self.assertEqual(thr_msg["params"]["model"], "gpt-5.4")

            # In-flight cancel converges job to cancelled
            log_cancel = os.path.join(td, "hub_cancel.jsonl")
            fake_bin_cancel = _write_executable(Path(td) / "codex_cancel", _make_fake_codex_script(log_cancel, "wait_interrupt"))
            with bot_bus.bind_bus_dir(bus_dir):
                c_disp = bot_bus.dispatch_jobs_in_dir(
                    bus_dir,
                    from_bot="coordinator",
                    assignments=[{"bot": "codex_ro_worker", "prompt": "wait forever"}],
                )
            cjid = c_disp["jobs"][0]["job_id"]
            disp2 = federation_hub.ExternalWorkerDispatcher(
                bus_dir=bus_dir,
                driver_registry=agent_driver.DriverRegistry(register_builtin=True),
                driver_kwargs_factory=lambda _ag, _j: {
                    "codex_bin": fake_bin_cancel,
                    "allowed_bins": [fake_bin_cancel],
                    "secret_resolver": lambda _r: "EXAMPLE_HUB_TOKEN_" + ("0" * 10),
                },
            )
            stats2 = disp2.poll_once()
            self.assertEqual(stats2["dispatched"], 1)

            # Wait until fake server received turn/start, then cancel job
            dl_rx = time.monotonic() + 3.0
            while time.monotonic() < dl_rx:
                if any(r.get("event") == "rx" and r["msg"].get("method") == "turn/start" for r in _read_log_records(log_cancel)):
                    break
                time.sleep(0.03)
            with bot_bus.bind_bus_dir(bus_dir):
                bot_bus.cancel_job(cjid, reason="stop_now")

            dl_fin = time.monotonic() + 5.0
            cjob = None
            while time.monotonic() < dl_fin:
                with bot_bus.bind_bus_dir(bus_dir):
                    cjob = bot_bus.get_job(cjid)
                if cjob and cjob.get("status") in bot_bus.SETTLED_STATUSES:
                    break
                time.sleep(0.05)
            self.assertIsNotNone(cjob)
            self.assertEqual(cjob["status"], "cancelled")

    def test_cx7_studio_workbench_classification_and_secret_ref_visibility(self):
        ref = _vault_ref("relay", "example-relay#api_key")
        agent_rec = {
            "agent_id": "codex_worker_1",
            "kind": "codex_local",
            "driver": "codex_local",
            "transport": "local_cli",
            "secret_ref": ref,
            "enabled": True,
            "revoked": False,
            "capabilities": {"can_receive": True},
        }
        adapter_type, dispatch_mode, can_dispatch, reason = federation_service._classify_workbench_agent(agent_rec)
        self.assertEqual(adapter_type, "codex_local")
        self.assertEqual(dispatch_mode, "push")
        self.assertTrue(can_dispatch)
        self.assertEqual(reason, "")

        admin_view = federation_service._sanitize_agent_record(agent_rec, viewer_role="admin")
        ro_view = federation_service._sanitize_agent_record(agent_rec, viewer_role="readonly")
        self.assertEqual(admin_view["secret_ref"], ref)
        self.assertTrue(admin_view["has_secret_ref"])
        self.assertEqual(ro_view["secret_ref"], "")
        self.assertTrue(ro_view["has_secret_ref"])

    def test_cx7_federation_metadata_model_and_effort_keys_passthrough(self):
        """P1-3 regression: metadata={'model': ..., 'effort': ...} (from /agent add --model) passes through to CodexDriver."""
        with tempfile.TemporaryDirectory() as td:
            bus_dir = os.path.join(td, "bus")
            os.makedirs(bus_dir, exist_ok=True)
            owner = federation_registry.make_owner_auth("owner_meta", env={})
            federation_registry.register_agent(
                "codex_meta_worker",
                kind="codex_local",
                trust_level="local_worker",
                metadata={"model": "gpt-5.4-mini", "effort": "high"},
                owner_auth=owner,
                bus_dir=bus_dir,
                env={},
            )

            log_path = os.path.join(td, "meta_pass.jsonl")
            fake_bin = _write_executable(Path(td) / "codex_meta", _make_fake_codex_script(log_path, "normal"))

            with bot_bus.bind_bus_dir(bus_dir):
                res_disp = bot_bus.dispatch_jobs_in_dir(
                    bus_dir,
                    from_bot="coordinator",
                    assignments=[{"bot": "codex_meta_worker", "prompt": "check model passthrough"}],
                )
            jid = res_disp["jobs"][0]["job_id"]

            disp = federation_hub.ExternalWorkerDispatcher(
                bus_dir=bus_dir,
                driver_registry=agent_driver.DriverRegistry(register_builtin=True),
                driver_kwargs_factory=lambda _ag, _j: {
                    "codex_bin": fake_bin,
                    "allowed_bins": [fake_bin],
                },
            )
            stats = disp.poll_once()
            self.assertEqual(stats["dispatched"], 1)

            deadline = time.monotonic() + 5.0
            final_job = None
            while time.monotonic() < deadline:
                with bot_bus.bind_bus_dir(bus_dir):
                    final_job = bot_bus.get_job(jid)
                if final_job and final_job.get("status") in bot_bus.SETTLED_STATUSES:
                    break
                time.sleep(0.05)

            self.assertIsNotNone(final_job)
            self.assertEqual(final_job["status"], "done")
            recs = _read_log_records(log_path)
            thr_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "thread/start")
            turn_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "turn/start")
            self.assertEqual(thr_msg["params"]["model"], "gpt-5.4-mini")
            self.assertEqual(turn_msg["params"]["model"], "gpt-5.4-mini")
            self.assertEqual(turn_msg["params"]["effort"], "high")


class TestCX8BridgeAlignmentAndDesensitization(unittest.TestCase):
    """CX8: Full alignment across DriverRegistry, CLI doctor, Bridge, sync_live, verify_gate, export_public."""

    def test_cx8_registry_cli_bridge_sync_verify_export_alignment(self):
        # DriverRegistry registers codex & codex_local
        reg = agent_driver.DriverRegistry(register_builtin=True)
        self.assertIn("codex", reg.list_drivers())
        self.assertIn("codex_local", reg.list_drivers())
        self.assertIsInstance(reg.get_driver("codex"), codex_driver.CodexDriver)
        self.assertIsInstance(reg.get_driver("codex_local"), codex_driver.CodexDriver)

        # CLI manifest & doctor check (isolate ambient readonly/tainted/override env vars)
        self.assertIn("codex_driver.py", cli_mod.RUNTIME_BRIDGE_FILES)
        self.assertIn("codex", cli_mod.VALID_AGENT_DRIVERS)
        clean_doctor_env = {
            k: v
            for k, v in os.environ.items()
            if k
            not in {
                "AGY_MEMORY_READONLY",
                "AGY_TAINTED",
                "AGY_UNTRUSTED_INPUT",
                "AGY_UNTRUSTED_SESSION",
                "AGY_RBAC_ROLE",
                "AGY_TRUST_LEVEL",
                "AGY_CODEX_BIN",
                "AGY_CODEX_ALLOWED_BINS",
                "CODEX_HOME",
            }
        }
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, clean_doctor_env, clear=True):
            fake_bin = _write_executable(Path(td) / "codex", "#!/bin/sh\nexit 0\n")
            good_home = Path(td) / "codex_home"
            good_home.mkdir()
            sym_home = Path(td) / "sym_home"
            os.symlink(good_home, sym_home)

            res_ok = cli_mod._check_codex_cli(
                {
                    "AGY_CODEX_BIN": fake_bin,
                    "AGY_CODEX_ALLOWED_BINS": fake_bin,
                    "AGY_TRUST_LEVEL": "local_admin",
                    "CODEX_HOME": str(good_home),
                }
            )
            self.assertEqual(res_ok.status, "PASS")
            res_unwhitelisted = cli_mod._check_codex_cli(
                {"AGY_CODEX_BIN": fake_bin, "CODEX_HOME": str(good_home)}
            )
            self.assertEqual(res_unwhitelisted.status, "FAIL")
            res_bad_bin = cli_mod._check_codex_cli({"AGY_CODEX_BIN": os.path.join(td, "missing")})
            self.assertEqual(res_bad_bin.status, "FAIL")
            res_sym = cli_mod._check_codex_cli(
                {
                    "AGY_CODEX_BIN": fake_bin,
                    "AGY_CODEX_ALLOWED_BINS": fake_bin,
                    "AGY_TRUST_LEVEL": "local_admin",
                    "CODEX_HOME": str(sym_home),
                }
            )
            self.assertEqual(res_sym.status, "FAIL")
            res_ancestor_sym = cli_mod._check_codex_cli(
                {
                    "AGY_CODEX_BIN": fake_bin,
                    "AGY_CODEX_ALLOWED_BINS": fake_bin,
                    "AGY_TRUST_LEVEL": "local_admin",
                    "CODEX_HOME": str(sym_home / "nested" / "sub"),
                }
            )
            self.assertEqual(res_ancestor_sym.status, "FAIL")
            res_rel_home = cli_mod._check_codex_cli(
                {
                    "AGY_CODEX_BIN": fake_bin,
                    "AGY_CODEX_ALLOWED_BINS": fake_bin,
                    "AGY_TRUST_LEVEL": "local_admin",
                    "CODEX_HOME": "relative/codex_home",
                }
            )
            self.assertEqual(res_rel_home.status, "FAIL")

        bridge_mod = _load_bridge_module()

        # Bridge `.md` blacklist blocks `.codex` segment and configured `CODEX_HOME`
        with tempfile.TemporaryDirectory() as td:
            upload_dir = Path(td) / "uploads"
            upload_dir.mkdir()
            dot_codex_md = Path(td) / ".codex" / "session.md"
            dot_codex_md.parent.mkdir(parents=True)
            dot_codex_md.write_text("# secret\n", encoding="utf-8")

            custom_ch = Path(td) / "custom_codex_dir"
            custom_ch.mkdir()
            custom_ch_md = custom_ch / "notes.md"
            custom_ch_md.write_text("# secret\n", encoding="utf-8")

            normal_md = Path(td) / "work" / "report.md"
            normal_md.parent.mkdir(parents=True)
            normal_md.write_text("# ok\n", encoding="utf-8")

            self.assertIn(".codex", bridge_mod._MD_EXCLUDED_DIR_NAMES)
            with mock.patch.dict(os.environ, {"CODEX_HOME": str(custom_ch)}, clear=False):
                self.assertTrue(
                    bridge_mod._is_md_path_blacklisted_or_restricted(
                        str(dot_codex_md),
                        os.path.realpath(str(dot_codex_md)),
                        upload_rp=os.path.realpath(str(upload_dir)),
                    )
                )
                self.assertTrue(
                    bridge_mod._is_md_path_blacklisted_or_restricted(
                        str(custom_ch_md),
                        os.path.realpath(str(custom_ch_md)),
                        upload_rp=os.path.realpath(str(upload_dir)),
                    )
                )
                self.assertFalse(
                    bridge_mod._is_md_path_blacklisted_or_restricted(
                        str(normal_md),
                        os.path.realpath(str(normal_md)),
                        upload_rp=os.path.realpath(str(upload_dir)),
                    )
                )

        # Bridge driver helpers & spec resolution
        self.assertEqual(bridge_mod._resolve_agent_driver_spec("codex"), ("codex_local", "codex_local", "local_cli"))
        self.assertEqual(bridge_mod._resolve_agent_driver_spec("codex_local"), ("codex_local", "codex_local", "local_cli"))
        self.assertTrue(bridge_mod._is_codex_driver_active("codex"))
        self.assertTrue(bridge_mod._is_codex_driver_active("codex_local"))
        self.assertFalse(bridge_mod._is_codex_driver_active("agy"))
        self.assertFalse(bridge_mod._is_codex_driver_active("pi"))
        exec_t = bridge_mod._resolve_exec_target("gpt-5.4", "high", driver="codex")
        self.assertEqual(exec_t["kind"], "codex")
        self.assertEqual(exec_t["cli_model"], "gpt-5.4")
        self.assertEqual(exec_t["cli_effort"], "high")

        # sync_live, export_public, verify_gate alignment
        if sync_live is not None:
            mapped_sources = {entry[0] for entry in sync_live.MAPPINGS}
            self.assertIn("bridge/codex_driver.py", mapped_sources)
        if export_public is not None:
            self.assertIn("tests/test_codex_driver.py", export_public.CORE_SYNC_EXACT)
        self.assertIn("tests/test_codex_driver.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_codex_driver.py", verify_gate.SECURITY_TEST_FILES)

    def test_cx8_codex_session_matches_preserves_follow_dm_and_max_effort(self):
        """P1-3 regression: warm CodexSession.matches() returns True for model='__follow_dm__' and effort='max'."""
        with tempfile.TemporaryDirectory() as td:
            log_path = os.path.join(td, "warm_match.jsonl")
            fake_bin = _write_executable(Path(td) / "codex", _make_fake_codex_script(log_path, "normal"))

            sess = codex_driver.CodexSession(
                None,
                "auto",
                "__follow_dm__",
                "max",
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                self.assertEqual(sess.model, "__follow_dm__")
                self.assertEqual(sess.effort, "max")
                self.assertEqual(sess._validated_model, "")
                self.assertEqual(sess._validated_effort, "xhigh")
                self.assertTrue(
                    sess.matches(
                        None,
                        "auto",
                        "__follow_dm__",
                        "max",
                        workdir=td,
                        trust_level="local_admin",
                        driver_name="codex",
                    )
                )

                sess.send_user_prompt("check warm match")
                events = _collect_events_until(sess, stop_on_result=True)
                self.assertEqual(events[-1]["result"]["status"], "SUCCESS")
                self.assertEqual(sess.cid, "thr_started_101")
                self.assertTrue(
                    sess.matches(
                        "thr_started_101",
                        "auto",
                        "__follow_dm__",
                        "max",
                        workdir=td,
                        trust_level="local_admin",
                        driver_name="codex",
                    )
                )
            finally:
                sess.close()

            recs = _read_log_records(log_path)
            turn_msg = next(r["msg"] for r in recs if r.get("event") == "rx" and r["msg"].get("method") == "turn/start")
            self.assertNotIn("model", turn_msg["params"])
            self.assertEqual(turn_msg["params"]["effort"], "xhigh")

    def test_pt6_reasoning_stream_dedup_and_completed_only_fallback(self):
        """PT6: CodexDriver suppresses duplicate reasoning on item/completed after deltas,
        while preserving completed-only reasoning fallback when no prior deltas arrived."""
        with tempfile.TemporaryDirectory() as td:
            script = """#!/usr/bin/env python3
import json, sys

def send_obj(obj):
    sys.stdout.buffer.write((json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8"))
    sys.stdout.buffer.flush()

for raw in sys.stdin.buffer:
    line = raw.decode("utf-8", errors="replace").strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send_obj({"jsonrpc": "2.0", "id": mid, "result": {"serverInfo": {"name": "fake"}}})
    elif method == "thread/start":
        send_obj({"jsonrpc": "2.0", "id": mid, "result": {"thread": {"id": "thr_pt6"}}})
    elif method == "turn/start":
        tid = "turn_pt6"
        send_obj({"jsonrpc": "2.0", "id": mid, "result": {"turn": {"id": tid}}})
        send_obj({"jsonrpc": "2.0", "method": "turn/started", "params": {"turn": {"id": tid}}})
        # Reasoning item r1: streamed deltas + item/completed -> must NOT duplicate
        send_obj({"jsonrpc": "2.0", "method": "item/started", "params": {"item": {"id": "r1", "type": "reasoning"}}})
        send_obj({"jsonrpc": "2.0", "method": "item/reasoning/summaryTextDelta", "params": {"itemId": "r1", "delta": "Part A "}})
        send_obj({"jsonrpc": "2.0", "method": "item/reasoning/summaryTextDelta", "params": {"itemId": "r1", "delta": "Part B"}})
        send_obj({"jsonrpc": "2.0", "method": "item/completed", "params": {"item": {"id": "r1", "type": "reasoning", "summary": ["Part A Part B"]}}})
        # Reasoning item r2: NO deltas, only item/completed -> MUST emit once with thinking_boundary=True
        send_obj({"jsonrpc": "2.0", "method": "item/started", "params": {"item": {"id": "r2", "type": "reasoning"}}})
        send_obj({"jsonrpc": "2.0", "method": "item/completed", "params": {"item": {"id": "r2", "type": "reasoning", "summary": ["Completed-only reasoning"]}}})
        send_obj({"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {"itemId": "m1", "delta": "Done"}})
        send_obj({"jsonrpc": "2.0", "method": "item/completed", "params": {"item": {"id": "m1", "type": "agentMessage", "text": "Done"}}})
        send_obj({"jsonrpc": "2.0", "method": "turn/completed", "params": {"turn": {"id": tid, "status": "completed"}}})
"""
            fake_bin = _write_executable(Path(td) / "codex_pt6", script)
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                sess.send_user_prompt("pt6 test")
                events = _collect_events_until(sess, stop_on_result=True)
            finally:
                sess.close()

            th_sus = [
                e["step_update"]
                for e in events
                if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
            ]
            self.assertEqual(
                [su["thinking_delta"] for su in th_sus],
                ["Part A ", "Part B", "Completed-only reasoning"],
            )
            self.assertFalse(th_sus[0].get("thinking_boundary", False))
            self.assertFalse(th_sus[1].get("thinking_boundary", False))
            self.assertTrue(th_sus[2].get("thinking_boundary", False))
            self.assertTrue(all(su.get("state") == "ACTIVE" for su in th_sus))

    def test_b5_codex_reasoning_dedup_over_64_items_zero_duplicates(self):
        """B5 (P1): Over 64 consecutive reasoning items in one turn must evict oldest FIFO entries
        and deduplicate item/completed for items 65+ with zero duplicates."""
        with tempfile.TemporaryDirectory() as td:
            script = """#!/usr/bin/env python3
import json, sys

def send_obj(obj):
    sys.stdout.buffer.write((json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8"))
    sys.stdout.buffer.flush()

for raw in sys.stdin.buffer:
    line = raw.decode("utf-8", errors="replace").strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        send_obj({"jsonrpc": "2.0", "id": mid, "result": {"serverInfo": {"name": "fake"}}})
    elif method == "thread/start":
        send_obj({"jsonrpc": "2.0", "id": mid, "result": {"thread": {"id": "thr_b5"}}})
    elif method == "turn/start":
        tid = "turn_b5"
        send_obj({"jsonrpc": "2.0", "id": mid, "result": {"turn": {"id": tid}}})
        send_obj({"jsonrpc": "2.0", "method": "turn/started", "params": {"turn": {"id": tid}}})
        for i in range(1, 67):
            rid = f"r{i}"
            txt = f"thought-{i:02d}"
            send_obj({"jsonrpc": "2.0", "method": "item/started", "params": {"item": {"id": rid, "type": "reasoning"}}})
            send_obj({"jsonrpc": "2.0", "method": "item/reasoning/summaryTextDelta", "params": {"itemId": rid, "delta": txt}})
            send_obj({"jsonrpc": "2.0", "method": "item/completed", "params": {"item": {"id": rid, "type": "reasoning", "summary": [txt]}}})
        send_obj({"jsonrpc": "2.0", "method": "item/agentMessage/delta", "params": {"itemId": "m1", "delta": "Done"}})
        send_obj({"jsonrpc": "2.0", "method": "item/completed", "params": {"item": {"id": "m1", "type": "agentMessage", "text": "Done"}}})
        send_obj({"jsonrpc": "2.0", "method": "turn/completed", "params": {"turn": {"id": tid, "status": "completed"}}})
"""
            fake_bin = _write_executable(Path(td) / "codex_b5", script)
            sess = codex_driver.CodexSession(
                None,
                "auto",
                None,
                None,
                workdir=td,
                trust_level="local_admin",
                codex_bin=fake_bin,
                allowed_bins=[fake_bin],
            )
            try:
                sess.send_user_prompt("b5 test")
                events = _collect_events_until(sess, stop_on_result=True)
                tracked_count = len(sess._reasoning_streamed_ids)
                tracked_keys = list(sess._reasoning_streamed_ids.keys())
            finally:
                sess.close()

            deltas = [
                e["step_update"]["thinking_delta"]
                for e in events
                if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
            ]
            expected = [f"thought-{i:02d}" for i in range(1, 67)]
            self.assertEqual(len(deltas), 66)
            self.assertEqual(deltas, expected)
            self.assertEqual(len(deltas) - len(set(deltas)), 0)
            self.assertEqual(tracked_count, 64)
            self.assertEqual(tracked_keys[0], "r3")
            self.assertEqual(tracked_keys[-1], "r66")


if __name__ == "__main__":
    unittest.main()

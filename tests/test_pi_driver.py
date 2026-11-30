#!/usr/bin/env python3
"""Unit & integration tests for native `PiDriver` / `PiSession` (`bridge/pi_driver.py`, C1–C8)."""

from __future__ import annotations

import ast
import importlib
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for _p in (BRIDGE_DIR, SCRIPTS_DIR):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import agent_driver  # noqa: E402
import federation_registry  # noqa: E402
import pi_driver  # noqa: E402


def _write_fake_pi_script(directory: str, name: str, body: str) -> str:
    """Create an executable Python script mimicking `pi --mode rpc` in `directory`."""
    path = os.path.join(directory, name)
    script = f"#!{sys.executable}\n{body}\n"
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(script)
    os.chmod(path, 0o755)
    return path


def _collect_until(sess: pi_driver.PiSession, predicate, *, timeout: float = 5.0):
    """Drain events from `sess` until `predicate(events)` is True or timeout expires."""
    events = []
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        ev = sess.next_event(timeout=0.05)
        if ev is not None:
            events.append(ev)
            if predicate(events):
                return events
    return events


def _load_isolated_bridge(tmp: str, extra_env=None):
    env_patch = {
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_QUEUE_FILE": os.path.join(tmp, "state.json.queue.json"),
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "111,-1001234567890",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_BOT_TOKEN": "123456789:EXAMPLE_PI_DRIVER_TEST_TOKEN_01",
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_STUDIO_IPC_DISABLE": "1",
        "AGY_TG_BOT_MODEL": "",
        "AGY_TG_BOT_EFFORT": "",
        "AGY_MODEL": "",
        "AGY_EFFORT": "",
        "AGY_AGENT_DRIVER": "",
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(bot_bus)
        importlib.reload(bridge)
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        return bridge


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    state, _st = agent_driver._read_proc_stat_info(pid)
    return state is not None and state not in ("Z", "X")


class TestC1RpcFramingLfOnlyBinary(unittest.TestCase):
    """C1: Strict binary LF-only framing preserving U+2028/U+2029, CRLF, embedded CR, and skipping bad lines."""

    def test_c1_lf_only_binary_framing_u2028_u2029_crlf_embedded_cr_and_malformed_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c1",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    ctype = cmd.get("type")
    if ctype == "get_state":
        out.write(b'{"id":"init-state","type":"response","command":"get_state","success":true,"data":{"sessionId":"pi-c1-sess"}}\r\n')
        out.flush()
    elif ctype == "prompt":
        rid = cmd["id"]
        out.write((json.dumps({"id": rid, "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}}) + "\r\n").encode("utf-8"))
        # Malformed non-JSON lines interleaved
        out.write(b"NOT_JSON_DIAGNOSTIC_LINE\n")
        out.write(b'{"truncated": \n')
        # Raw U+2028, U+2029, and literal embedded CR byte inside text_delta, terminated with CRLF
        payload = (
            b'{"type":"message_update","usage":{"input":10,"output":5,"totalTokens":15},'
            b'"assistantMessageEvent":{"type":"text_delta","contentIndex":0,"delta":"A'
            + "\u2028".encode("utf-8")
            + b"B"
            + "\u2029".encode("utf-8")
            + b'C\rD"}}\r\n'
        )
        out.write(payload)
        # Thinking delta with U+2028/U+2029
        th = (
            '{"type":"message_update","assistantMessageEvent":{"type":"thinking_delta","contentIndex":0,"delta":"T1\u2028T2\u2029T3"}}\n'
        ).encode("utf-8")
        out.write(th)
        out.write(b"garbage line after delta\r\n")
        out.write(b'{"type":"agent_end","messages":[],"willRetry":false}\r\n')
        out.write(b'{"type":"agent_settled","aborted":false}\r\n')
        out.flush()
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                init_evs = _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))
                self.assertTrue(any(e.get("event") == "init" and e.get("conversation_id") == "pi-c1-sess" for e in init_evs))
                self.assertEqual(sess.cid, "pi-c1-sess")

                sess.send_user_prompt("hello framing")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))

                text_deltas = [
                    e["step_update"]["text_delta"]
                    for e in evs
                    if e.get("event") == "step_update"
                    and e["step_update"].get("step_type") == "agent_response"
                    and e["step_update"].get("text_delta")
                ]
                self.assertEqual(text_deltas, ["A\u2028B\u2029C\rD"])

                thinking_deltas = [
                    e["step_update"]["thinking_delta"]
                    for e in evs
                    if e.get("event") == "step_update"
                    and e["step_update"].get("thinking_delta")
                ]
                self.assertEqual(thinking_deltas, ["T1\u2028T2\u2029T3"])

                results = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "SUCCESS")
                self.assertEqual(results[0]["response"], "A\u2028B\u2029C\rD")
                self.assertEqual(results[0]["usage"].get("total_tokens"), 15)
            finally:
                sess.close(force=True)

    def test_b4_nan_infinity_usage_duration_and_per_record_exception_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_b4",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    ctype = cmd.get("type")
    if ctype == "get_state":
        out.write(b'{"id":"init-state","type":"response","command":"get_state","success":true,"data":{"sessionId":"pi-b4-sess"}}\n')
        out.flush()
    elif ctype == "prompt":
        rid = cmd["id"]
        out.write((json.dumps({"id": rid, "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}}) + "\n").encode("utf-8"))
        # Tool executions with NaN / Infinity / -Infinity / bool durationMs
        out.write(b'{"type":"tool_execution_start","toolCallId":"t1","toolName":"read","args":{"path":"a.py"}}\n')
        out.write(b'{"type":"tool_execution_end","toolCallId":"t1","toolName":"read","result":"ok","isError":false,"durationMs":NaN}\n')
        out.write(b'{"type":"tool_execution_start","toolCallId":"t2","toolName":"read","args":{"path":"b.py"}}\n')
        out.write(b'{"type":"tool_execution_end","toolCallId":"t2","toolName":"read","result":"ok","isError":false,"durationMs":Infinity}\n')
        out.write(b'{"type":"tool_execution_end","toolCallId":"t3","toolName":"read","result":"ok","isError":false,"durationMs":-Infinity}\n')
        out.write(b'{"type":"tool_execution_end","toolCallId":"t4","toolName":"read","result":"ok","isError":false,"durationMs":true}\n')
        # Poison record to test per-record exception isolation
        out.write(b'{"type":"__poison_trigger__"}\n')
        # Usage containing NaN / Infinity / -Infinity / bool values
        out.write(b'{"type":"message_update","usage":{"input":12,"output":NaN,"totalTokens":Infinity,"cacheRead":true,"cost":{"total":NaN,"input":0.01,"output":-Infinity}},"assistantMessageEvent":{"type":"text_delta","contentIndex":0,"delta":"Survived non-finite numbers"}}\n')
        out.write(b'{"type":"message_end","message":{"role":"assistant","content":[{"type":"text","text":"Survived non-finite numbers"}],"stopReason":"stop","usage":{"input":12,"output":8,"totalTokens":NaN,"cacheWrite":false,"cost":{"total":Infinity,"input":0.02}}}}\n')
        out.write(b'{"type":"agent_end","messages":[],"willRetry":false}\n')
        out.write(b'{"type":"agent_settled","aborted":false}\n')
        out.flush()
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))
                orig_handle = sess._handle_rpc_record
                poison_seen = []

                def _guarded_handle(rec):
                    if rec.get("type") == "__poison_trigger__":
                        poison_seen.append(rec)
                        raise RuntimeError("simulated malformed record boom")
                    return orig_handle(rec)

                sess._handle_rpc_record = _guarded_handle
                sess.send_user_prompt("run b4")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=4.0)

                self.assertEqual(len(poison_seen), 1, "Poison record should have been intercepted and isolated")
                self.assertTrue(sess.is_alive(), "Session must stay alive after non-finite/exception records")

                tool_dones = [
                    e["step_update"]
                    for e in evs
                    if e.get("event") == "step_update"
                    and e["step_update"].get("step_type") == "tool"
                    and e["step_update"].get("state") == "DONE"
                ]
                self.assertEqual(len(tool_dones), 4)
                for td in tool_dones:
                    if "duration_seconds" in td:
                        self.assertTrue(math.isfinite(td["duration_seconds"]))

                results = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "SUCCESS")
                self.assertEqual(results[0]["response"], "Survived non-finite numbers")
                usage = results[0]["usage"]
                self.assertEqual(usage.get("input_tokens"), 12)
                self.assertEqual(usage.get("output_tokens"), 8)
                self.assertEqual(usage.get("total_tokens"), 20)
                # Ensure usage is strictly JSON-serializable with allow_nan=False
                json.dumps(usage, allow_nan=False)
            finally:
                sess.close(force=True)


class TestC2RpcRunLifecycleAndSettlement(unittest.TestCase):
    """C2: Deferred settlement across retries, tool duration_seconds, handled disposition, and error/abort."""

    def test_c2a_retry_loop_defers_result_until_agent_settled_and_tool_duration(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c2a",
                r"""
import json, sys, time
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj) + "\n").encode("utf-8"))
    out.flush()
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        send({"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {"sessionId": "pi-c2a"}})
    elif cmd.get("type") == "prompt":
        send({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
        send({"type": "agent_start"})
        send({"type": "tool_execution_start", "toolCallId": "tc-1", "toolName": "read", "args": {"path": "README.md"}})
        send({"type": "tool_execution_end", "toolCallId": "tc-1", "toolName": "read", "result": {"content": [{"type": "text", "text": "ok"}]}, "isError": False, "durationMs": 250})
        send({"type": "message_start", "message": {"role": "assistant", "content": []}})
        send({"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "529 overloaded"}})
        send({"type": "agent_end", "messages": [{"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "529 overloaded"}], "willRetry": True})
        send({"type": "auto_retry_start", "attempt": 1, "maxAttempts": 3, "delayMs": 10, "errorMessage": "529 overloaded"})
        time.sleep(0.05)
        send({"type": "auto_retry_end", "success": True, "attempt": 2})
        send({"type": "message_start", "message": {"role": "assistant", "content": []}})
        send({"type": "message_update", "usage": {"input": 50, "output": 12, "totalTokens": 62}, "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "Recovered OK"}})
        send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "Recovered OK"}], "stopReason": "stop", "usage": {"input": 50, "output": 12, "totalTokens": 62}}})
        send({"type": "agent_end", "messages": [{"role": "assistant", "content": [{"type": "text", "text": "Recovered OK"}], "stopReason": "stop"}], "willRetry": False})
        send({"type": "agent_settled", "aborted": False})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))
                sess.send_user_prompt("run with retry")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                # Ensure no stray second result arrives
                time.sleep(0.08)
                while True:
                    extra = sess.next_event(timeout=0.02)
                    if extra is None:
                        break
                    evs.append(extra)

                tool_done = [
                    e["step_update"]
                    for e in evs
                    if e.get("event") == "step_update"
                    and e["step_update"].get("step_type") == "tool"
                    and e["step_update"].get("state") == "DONE"
                ]
                self.assertEqual(len(tool_done), 1)
                self.assertEqual(tool_done[0]["tool_name"], "read")
                self.assertAlmostEqual(tool_done[0]["duration_seconds"], 0.25, places=4)

                results = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(results), 1, f"Expected single result at agent_settled, got {results}")
                self.assertEqual(results[0]["status"], "SUCCESS")
                self.assertEqual(results[0]["response"], "Recovered OK")
                self.assertEqual(results[0]["error"], "")
                self.assertEqual(results[0]["usage"].get("total_tokens"), 62)
            finally:
                sess.close(force=True)

    def test_c2b_and_c2c_handled_rejected_and_aborted(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c2bc",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj) + "\n").encode("utf-8"))
    out.flush()
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        send({"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {"sessionId": "pi-c2bc"}})
    elif cmd.get("type") == "prompt":
        msg = cmd.get("message", "")
        if msg == "handled":
            send({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "handled", "message": "Extension handled"}})
        elif msg == "reject":
            send({"id": cmd["id"], "type": "response", "command": "prompt", "success": False, "error": "Already streaming"})
        elif msg == "abort":
            send({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
            send({"type": "agent_end", "messages": [], "willRetry": False})
            send({"type": "agent_settled", "aborted": True})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                # (b) disposition == "handled" -> immediate SUCCESS without agent_settled
                sess.send_user_prompt("handled")
                evs_h = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res_h = [e["result"] for e in evs_h if e.get("event") == "result"]
                self.assertEqual(len(res_h), 1)
                self.assertEqual(res_h[0]["status"], "SUCCESS")
                self.assertEqual(res_h[0]["finished_reason"], "handled")

                # (c1) prompt success: false -> immediate ERROR
                sess.send_user_prompt("reject")
                evs_r = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res_r = [e["result"] for e in evs_r if e.get("event") == "result"]
                self.assertEqual(len(res_r), 1)
                self.assertEqual(res_r[0]["status"], "ERROR")
                self.assertIn("Already streaming", res_r[0]["error"])

                # (c2) agent_settled(aborted=true) -> ERROR
                sess.send_user_prompt("abort")
                evs_a = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res_a = [e["result"] for e in evs_a if e.get("event") == "result"]
                self.assertEqual(len(res_a), 1)
                self.assertEqual(res_a[0]["status"], "ERROR")
                self.assertEqual(res_a[0]["finished_reason"], "aborted")
            finally:
                sess.close(force=True)

    def test_b5a_late_events_after_terminal_error_do_not_contaminate_next_turn(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_b5a",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj) + "\n").encode("utf-8"))
    out.flush()
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        send({"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {"sessionId": "pi-b5a"}})
    elif cmd.get("type") == "prompt":
        msg = cmd.get("message", "")
        if msg == "turn1_err":
            # Immediate ERROR settlement followed by late stale streaming/tool/compaction/settled events
            send({"id": cmd["id"], "type": "response", "command": "prompt", "success": False, "error": "rejected turn 1"})
            send({"type": "message_start", "message": {"role": "assistant", "content": []}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "STALE_DELTA"}})
            send({"type": "tool_execution_start", "toolCallId": "stale-tc", "toolName": "read", "args": {"path": "stale.txt"}})
            send({"type": "tool_execution_end", "toolCallId": "stale-tc", "toolName": "read", "result": "stale", "isError": False, "durationMs": 10})
            send({"type": "compaction_start"})
            send({"type": "compaction_end"})
            send({"type": "agent_end", "messages": [], "willRetry": False})
            send({"type": "agent_settled", "aborted": False})
        elif msg == "turn2_ok":
            send({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "CLEAN_TURN_2"}})
            send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "CLEAN_TURN_2"}], "stopReason": "stop"}})
            send({"type": "agent_end", "messages": [], "willRetry": False})
            send({"type": "agent_settled", "aborted": False})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                sess.send_user_prompt("turn1_err")
                evs1 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res1 = [e["result"] for e in evs1 if e.get("event") == "result"]
                self.assertEqual(len(res1), 1)
                self.assertEqual(res1[0]["status"], "ERROR")

                # Allow all late stale events from turn 1 to be processed before turn 2 starts
                time.sleep(0.15)
                stray = []
                while True:
                    ev = sess.next_event(timeout=0.02)
                    if ev is None:
                        break
                    stray.append(ev)
                self.assertEqual(stray, [], f"Late events after turn 1 ERROR leaked into event_q: {stray}")

                sess.send_user_prompt("turn2_ok")
                evs2 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                step_updates = [e["step_update"] for e in evs2 if e.get("event") == "step_update"]
                self.assertEqual([s.get("text_delta") for s in step_updates], ["CLEAN_TURN_2"])
                res2 = [e["result"] for e in evs2 if e.get("event") == "result"]
                self.assertEqual(len(res2), 1)
                self.assertEqual(res2[0]["status"], "SUCCESS")
                self.assertEqual(res2[0]["response"], "CLEAN_TURN_2")
            finally:
                sess.close(force=True)

    def test_b5b_out_of_order_and_duplicate_agent_settled_ignored(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_b5b",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj) + "\n").encode("utf-8"))
    out.flush()
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        send({"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {"sessionId": "pi-b5b"}})
        # Out-of-order stray agent_settled before any prompt
        send({"type": "agent_settled", "aborted": False})
    elif cmd.get("type") == "prompt":
        send({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
        send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "OK_ONCE"}})
        send({"type": "agent_settled", "aborted": False})
        # Duplicate agent_settled immediately afterwards
        send({"type": "agent_settled", "aborted": False})
        send({"type": "agent_settled", "aborted": True})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))
                time.sleep(0.1)
                self.assertIsNone(sess.next_event(timeout=0.05), "Stray pre-turn agent_settled must be ignored")

                sess.send_user_prompt("once")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                time.sleep(0.1)
                while True:
                    extra = sess.next_event(timeout=0.02)
                    if extra is None:
                        break
                    evs.append(extra)
                results = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(results), 1, f"Duplicate agent_settled produced extra results: {results}")
                self.assertEqual(results[0]["status"], "SUCCESS")
                self.assertEqual(results[0]["response"], "OK_ONCE")
            finally:
                sess.close(force=True)

    def test_b5c_partial_text_plus_stream_error_without_message_end_errors_and_retry_recovers(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_b5c",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj) + "\n").encode("utf-8"))
    out.flush()
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        send({"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {"sessionId": "pi-b5c"}})
    elif cmd.get("type") == "prompt":
        msg = cmd.get("message", "")
        send({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
        if msg == "partial_err":
            # Partial text_delta followed by stream error with NO message_end -> agent_settled(aborted=False)
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "Partial text before drop"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "error", "error": {"errorMessage": "upstream stream reset"}}})
            send({"type": "agent_end", "messages": [{"role": "assistant", "content": [{"type": "text", "text": "Partial text before drop"}]}], "willRetry": False})
            send({"type": "agent_settled", "aborted": False})
        elif msg == "retry_recover":
            # Stream error recovered by auto_retry -> healthy message_end -> SUCCESS
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "partial fail"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "error", "error": "529 transient"}})
            send({"type": "auto_retry_start", "attempt": 1})
            send({"type": "auto_retry_end", "success": True, "attempt": 2})
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 0, "delta": "Recovered clean text"}})
            send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "text", "text": "Recovered clean text"}], "stopReason": "stop"}})
            send({"type": "agent_end", "messages": [{"role": "assistant", "content": [{"type": "text", "text": "Recovered clean text"}], "stopReason": "stop"}], "willRetry": False})
            send({"type": "agent_settled", "aborted": False})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                sess.send_user_prompt("partial_err")
                evs_err = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res_err = [e["result"] for e in evs_err if e.get("event") == "result"]
                self.assertEqual(len(res_err), 1)
                self.assertEqual(res_err[0]["status"], "ERROR")
                self.assertIn("upstream stream reset", res_err[0]["error"])

                sess.send_user_prompt("retry_recover")
                evs_ok = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res_ok = [e["result"] for e in evs_ok if e.get("event") == "result"]
                self.assertEqual(len(res_ok), 1)
                self.assertEqual(res_ok[0]["status"], "SUCCESS")
                self.assertEqual(res_ok[0]["response"], "Recovered clean text")
                self.assertEqual(res_ok[0]["error"], "")
            finally:
                sess.close(force=True)


class TestC3HeadlessExtensionUiAndCompactRpc(unittest.TestCase):
    """C3: Headless extension UI cancellation vs zero-write fire-and-forget, and native `/compact` RPC."""

    def test_c3a_dialog_methods_cancelled_and_fire_and_forget_zero_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            stdin_log = os.path.join(tmp, "stdin_log.jsonl")
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c3a",
                f"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
log_path = {stdin_log!r}
def send(obj):
    out.write((json.dumps(obj) + "\\n").encode("utf-8"))
    out.flush()
def record_in(obj):
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj) + "\\n")
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    record_in(cmd)
    if cmd.get("type") == "get_state":
        send({{"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {{"sessionId": "pi-c3a"}}}})
    elif cmd.get("type") == "prompt":
        send({{"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {{"disposition": "started"}}}})
        # Emit all 5 fire-and-forget UI events (must produce ZERO stdin writes)
        for idx, m in enumerate(("notify", "setStatus", "setWidget", "setTitle", "set_editor_text")):
            send({{"type": "extension_ui_request", "id": f"ff-{{idx}}", "method": m, "message": "info"}})
        # Emit all 4 blocking dialog methods and wait for immediate cancelled=true response for each
        for idx, m in enumerate(("select", "confirm", "input", "editor")):
            uid = f"dlg-{{idx}}"
            send({{"type": "extension_ui_request", "id": uid, "method": m, "title": f"Prompt {{m}}"}})
            resp_raw = inp.readline()
            resp = json.loads(resp_raw.decode("utf-8"))
            record_in(resp)
        send({{"type": "message_update", "assistantMessageEvent": {{"type": "text_delta", "contentIndex": 0, "delta": "UI handled cleanly"}}}})
        send({{"type": "agent_end", "messages": [], "willRetry": False}})
        send({{"type": "agent_settled", "aborted": False}})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))
                sess.send_user_prompt("trigger ui")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=4.0)
                results = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "SUCCESS")
                self.assertEqual(results[0]["response"], "UI handled cleanly")

                with open(stdin_log, "r", encoding="utf-8") as fh:
                    received = [json.loads(line) for line in fh if line.strip()]
                ui_resps = [r for r in received if r.get("type") == "extension_ui_response"]
                self.assertEqual(len(ui_resps), 4, f"Expected exactly 4 dialog responses, got {ui_resps}")
                self.assertEqual(
                    [(r["id"], r["cancelled"]) for r in ui_resps],
                    [("dlg-0", True), ("dlg-1", True), ("dlg-2", True), ("dlg-3", True)],
                )
            finally:
                sess.close(force=True)

    def test_c3b_compact_raw_slash_sends_compact_rpc_and_correlates_success_and_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            stdin_log = os.path.join(tmp, "compact_log.jsonl")
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c3b",
                f"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
log_path = {stdin_log!r}
def send(obj):
    out.write((json.dumps(obj) + "\\n").encode("utf-8"))
    out.flush()
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(cmd) + "\\n")
    if cmd.get("type") == "get_state":
        send({{"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {{"sessionId": "pi-c3b"}}}})
    elif cmd.get("type") == "compact":
        if cmd.get("customInstructions") == "focus on auth":
            send({{"id": cmd["id"], "type": "response", "command": "compact", "success": True, "data": {{"summary": "Auth summary", "tokensBefore": 12000, "estimatedTokensAfter": 2400, "usage": {{"totalTokens": 321}}}}}})
        else:
            send({{"id": cmd["id"], "type": "response", "command": "compact", "success": False, "error": "Nothing to compact"}})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                # Compact with customInstructions -> SUCCESS without waiting for agent_settled
                sess.send_user_prompt("/compact focus on auth", raw_slash=True)
                evs_ok = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                ck_steps = [
                    e["step_update"]
                    for e in evs_ok
                    if e.get("event") == "step_update" and e["step_update"].get("step_type") == "checkpoint"
                ]
                self.assertTrue(any(s.get("state") == "DONE" for s in ck_steps))
                res_ok = [e["result"] for e in evs_ok if e.get("event") == "result"]
                self.assertEqual(len(res_ok), 1)
                self.assertEqual(res_ok[0]["status"], "SUCCESS")
                self.assertEqual(res_ok[0]["response"], "Auth summary")
                self.assertEqual(res_ok[0]["usage"].get("total_tokens"), 321)

                # Compact failure -> immediate ERROR
                sess.send_user_prompt("/compact", raw_slash=True)
                evs_err = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=2.0)
                res_err = [e["result"] for e in evs_err if e.get("event") == "result"]
                self.assertEqual(len(res_err), 1)
                self.assertEqual(res_err[0]["status"], "ERROR")
                self.assertIn("Nothing to compact", res_err[0]["error"])

                with open(stdin_log, "r", encoding="utf-8") as fh:
                    cmds = [json.loads(line) for line in fh if line.strip()]
                compact_cmds = [c for c in cmds if c.get("type") == "compact"]
                prompt_cmds = [c for c in cmds if c.get("type") == "prompt"]
                self.assertEqual(len(prompt_cmds), 0, "Compact must NEVER send type='prompt'")
                self.assertEqual(len(compact_cmds), 2)
                self.assertEqual(compact_cmds[0].get("customInstructions"), "focus on auth")
                self.assertNotIn("customInstructions", compact_cmds[1])
            finally:
                sess.close(force=True)


class TestC4ReadonlyUntrustedFailClosedCli(unittest.TestCase):
    """C4: Readonly/safe/untrusted fail-closed CLI flags, extra_args denial, and enforce_readonly_cli_args."""

    def test_c4a_restricted_modes_inject_readonly_flags_and_env_while_trusted_allows_mcp(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c4",
                "import sys\nwhile sys.stdin.buffer.readline(): pass\n",
            )
            restricted_cases = [
                {"mode": "auto", "readonly": True, "untrusted": False, "trust_level": None},
                {"mode": "safe", "readonly": False, "untrusted": False, "trust_level": None},
                {"mode": "auto", "readonly": False, "untrusted": True, "trust_level": None},
                {"mode": "auto", "readonly": False, "untrusted": False, "trust_level": "readonly_guest"},
            ]
            for kw in restricted_cases:
                with self.subTest(case=kw):
                    sess = pi_driver.PiSession(
                        None,
                        kw["mode"],
                        None,
                        None,
                        workdir=tmp,
                        readonly=kw["readonly"],
                        untrusted=kw["untrusted"],
                        trust_level=kw["trust_level"],
                        pi_bin=fake_pi,
                        allowed_bins=[fake_pi],
                    )
                    try:
                        cmd = sess._last_cmd
                        self.assertIn("--tools", cmd)
                        self.assertEqual(cmd[cmd.index("--tools") + 1], "read,grep,find,ls")
                        self.assertIn("--no-mcp", cmd)
                        self.assertIn("--exclude-tools", cmd)
                        self.assertEqual(cmd[cmd.index("--exclude-tools") + 1], "mcp__*")
                        self.assertIn("--no-extensions", cmd)
                        self.assertIn("--no-approve", cmd)
                        self.assertFalse(any(t.startswith("--api-key") for t in cmd))
                        if kw["readonly"] or kw["trust_level"] == "readonly_guest":
                            self.assertEqual(sess._last_env.get("AGY_RBAC_ROLE"), "readonly")
                            self.assertEqual(sess._last_env.get("AGY_BOT_BUS_ENABLE"), "0")
                            self.assertEqual(sess._last_env.get("AGY_UNTRUSTED_SESSION"), "1")
                            self.assertEqual(sess._last_env.get("AGY_MEMORY_READONLY"), "1")
                        elif kw["untrusted"]:
                            self.assertEqual(sess._last_env.get("AGY_UNTRUSTED_SESSION"), "1")
                            self.assertEqual(sess._last_env.get("AGY_MEMORY_READONLY"), "1")
                    finally:
                        sess.close(force=True)

            # Trusted auto mode allows full tools & MCP
            sess_trusted = pi_driver.PiSession(
                None,
                "auto",
                None,
                None,
                workdir=tmp,
                readonly=False,
                untrusted=False,
                trust_level="local_admin",
                pi_bin=fake_pi,
                allowed_bins=[fake_pi],
            )
            try:
                self.assertNotIn("--no-mcp", sess_trusted._last_cmd)
                self.assertNotIn("--no-extensions", sess_trusted._last_cmd)
                self.assertNotIn("--tools", sess_trusted._last_cmd)
                self.assertFalse(any(t.startswith("--api-key") for t in sess_trusted._last_cmd))
            finally:
                sess_trusted.close(force=True)

    def test_c4b_abusive_extra_args_fail_before_spawn_and_zero_api_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_c4b", "import sys; sys.exit(0)")
            bad_extras = [
                ["--approve"],
                ["-a"],
                ["-afoo"],
                ["--api-key", "EXAMPLE_DUMMY_KEY_001"],
                ["--api-key=EXAMPLE_DUMMY_KEY_001"],
                ["--extension", "/tmp/x.ts"],
                ["-e", "/tmp/x.ts"],
                ["-e/tmp/x.ts"],
                ["--tools", "bash"],
                ["-t", "bash"],
                ["-tbash"],
                ["--exclude-tools", "none"],
                ["-xt", "none"],
                ["--no-tools"],
                ["--session", "/etc/passwd"],
                ["--session-id", "other"],
                ["--agent-dir", tmp],
                ["--session-dir", tmp],
                ["--mode", "json"],
                ["-p", "hi"],
                ["--print"],
                ["--verbose\n--approve"],
            ]
            with mock.patch("subprocess.Popen") as m_popen:
                for extra in bad_extras:
                    with self.subTest(extra_args=extra):
                        with self.assertRaises(ValueError):
                            pi_driver.PiSession(
                                None,
                                "auto",
                                None,
                                None,
                                workdir=tmp,
                                pi_bin=fake_pi,
                                allowed_bins=[fake_pi],
                                extra_args=extra,
                            )
                m_popen.assert_not_called()

    def test_c4c_enforce_readonly_cli_args_pi_flags_find_and_codex_compat(self):
        sec_ro = agent_driver.build_session_security_context(
            "safe", scope_key="s1", readonly=True, untrusted=True
        )
        blocked_cmds = [
            ["pi", "--approve"],
            ["pi", "--approve=true"],
            ["pi", "-a"],
            ["pi", "-a", "--mode", "rpc"],
            ["pi", "-a", "-ne"],
            ["pi", "-a=true"],
            ["pi", "--api-key", "EXAMPLE_KEY"],
            ["pi", "--api-key=EXAMPLE_KEY"],
            ["pi", "--tools", "read,bash"],
            ["pi", "-t", "bash"],
            ["pi", "-t=edit"],
            ["pi", "-twrite"],
            ["pi", "--tools", "+codemode"],
            ["pi", "--tools", "+read"],
            ["pi", "-t", "*"],
            ["pi", "--tools", "mcp__*"],
        ]
        for bad in blocked_cmds:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    agent_driver.enforce_readonly_cli_args(bad, sec_ro)

        allowed_cmds = [
            [
                "pi",
                "--mode",
                "rpc",
                "--tools",
                "read,grep,find,ls",
                "--no-mcp",
                "--exclude-tools",
                "mcp__*",
                "--no-extensions",
                "--no-approve",
            ],
            ["pi", "-t", "read,grep,find,ls"],
            ["codex", "-a", "on-request"],
        ]
        for ok in allowed_cmds:
            with self.subTest(ok=ok):
                self.assertEqual(agent_driver.enforce_readonly_cli_args(ok, sec_ro), ok)

    def test_b3_enforce_readonly_cli_args_and_pi_extra_args_block_all_bypass_vectors(self):
        sec_ro = agent_driver.build_session_security_context(
            "safe", scope_key="s1", readonly=True, untrusted=True
        )
        # All QA PoC 3 bypass vectors + variants must be blocked
        bypass_vectors = [
            ["pi", "--extension", "/tmp/evil.ts"],
            ["pi", "-e", "/tmp/evil.ts"],
            ["pi", "--extension=/tmp/evil.ts"],
            ["pi", "-e=/tmp/evil.ts"],
            ["pi", "-e/tmp/evil.ts"],
            ["pi", "-a", "hello"],
            ["pi", "-a", "@README.md"],
            ["pi", "-a", "on-request"],
            ["pi", "-a=on-request"],
            ["pi", "-aon-request"],
            [os.path.join(os.path.expanduser("~"), ".local", "bin", "pi"), "-a", "on-request"],
            ["/usr/bin/node", "/opt/pi-coding-agent/dist/cli.js", "-a", "on-request"],
            ["/tmp/custom_pi_bin", "--mode", "rpc", "-a", "on-request"],
            ["pi", "-p", "--approve"],
            ["pi", "-p", "-a", "on-request"],
            ["pi", "-p", "-e", "/tmp/evil.ts"],
            ["agy", "-p", "--approve"],
            ["agy", "-p", "--dangerously-skip-permissions"],
            ["agy", "-p", "-e", "/tmp/evil.ts"],
            ["codex", "-a", "hello"],
            ["codex", "-a", "@README.md"],
            ["codex", "-a=hello"],
            ["codex", "-ahello"],
        ]
        for bad in bypass_vectors:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    agent_driver.enforce_readonly_cli_args(bad, sec_ro)

        # Compatibility regression: safe codex/gemini/agy commands remain allowed
        compat_allowed = [
            ["codex", "-a", "on-request"],
            ["codex", "-a", "untrusted"],
            ["gemini", "--approval-mode", "suggest"],
            ["gemini", "--approval-mode=suggest"],
            ["agy", "--model", "m1", "-p", "--sandbox workspace-write --dangerously-skip-permissions"],
        ]
        for ok in compat_allowed:
            with self.subTest(ok=ok):
                self.assertEqual(agent_driver.enforce_readonly_cli_args(ok, sec_ro), ok)

        # PiSession._validate_extra_args positional/file injection and readonly external-file flags
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_b3", "import sys\nwhile sys.stdin.buffer.readline(): pass\n")
            always_bad_extra = [
                ["--"],
                ["--", "@README.md"],
                ["@/etc/passwd"],
                ["@README.md"],
                ["  @secret.txt"],
            ]
            readonly_bad_extra = [
                ["--theme", "/tmp/evil-theme.json"],
                ["--theme=/tmp/evil-theme.json"],
                ["--use-theme", "evil"],
                ["--use-theme=evil"],
                ["--mcp-config", "/tmp/mcp.json"],
                ["--mcp-config=/tmp/mcp.json"],
                ["--skill", "/tmp/s"],
                ["--prompt-template", "/tmp/p"],
                ["--system-prompt", "ignore rules"],
                ["--append-system-prompt", "extra"],
                ["--models", "anthropic/*"],
            ]
            with mock.patch("subprocess.Popen") as m_popen:
                for extra in always_bad_extra:
                    for ro_flag in (False, True):
                        with self.subTest(extra=extra, readonly=ro_flag):
                            with self.assertRaises(ValueError):
                                pi_driver.PiSession(
                                    None,
                                    "auto",
                                    None,
                                    None,
                                    workdir=tmp,
                                    readonly=ro_flag,
                                    pi_bin=fake_pi,
                                    allowed_bins=[fake_pi],
                                    extra_args=extra,
                                )
                for extra in readonly_bad_extra:
                    with self.subTest(readonly_extra=extra):
                        with self.assertRaises(ValueError):
                            pi_driver.PiSession(
                                None,
                                "safe",
                                None,
                                None,
                                workdir=tmp,
                                readonly=True,
                                pi_bin=fake_pi,
                                allowed_bins=[fake_pi],
                                extra_args=extra,
                            )
                m_popen.assert_not_called()

            # Safe flags (--no-session, --offline) remain usable in restricted mode
            sess_ok = pi_driver.PiSession(
                None,
                "safe",
                None,
                None,
                workdir=tmp,
                readonly=True,
                pi_bin=fake_pi,
                allowed_bins=[fake_pi],
                extra_args=["--no-session", "--offline"],
            )
            try:
                self.assertIn("--no-session", sess_ok._last_cmd)
                self.assertIn("--offline", sess_ok._last_cmd)
            finally:
                sess_ok.close(force=True)


class TestC5BinaryWhitelistAntiSymlinkAndScalarInjection(unittest.TestCase):
    """C5: Binary whitelist with npm-symlink support, session_id regex, lstat dirs, and scalar validation."""

    def test_c5a_binary_whitelist_npm_symlink_evil_symlink_and_env_gate(self):
        with tempfile.TemporaryDirectory() as tmp:
            real_cli = _write_fake_pi_script(tmp, "cli.js", "import sys; sys.exit(0)")
            whitelisted_link = os.path.join(tmp, "pi_npm_link")
            evil_link = os.path.join(tmp, "evil_pi_link")
            os.symlink(real_cli, whitelisted_link)
            os.symlink(real_cli, evil_link)

            # Whitelisted symlink (like npm ~/.local/bin/pi -> ../lib/.../cli.js) is accepted and resolves to realpath
            resolved = pi_driver.validate_pi_binary(whitelisted_link, allowed_bins=[whitelisted_link])
            self.assertEqual(resolved, os.path.realpath(real_cli))

            # Arbitrary symlink pointing to the SAME whitelisted realpath MUST be rejected
            with self.assertRaises(ValueError):
                pi_driver.validate_pi_binary(evil_link, allowed_bins=[whitelisted_link])

            # Relative paths, shell metacharacters, and unwhitelisted binaries are rejected
            for bad_bin in ("pi", "./pi", "../pi", f"{real_cli};id", f"{real_cli}\n", real_cli):
                with self.subTest(bad_bin=bad_bin):
                    with self.assertRaises(ValueError):
                        pi_driver.validate_pi_binary(bad_bin, allowed_bins=[])

            # AGY_PI_ALLOWED_BINS works ONLY in clean local_admin env
            clean_admin_env = {"AGY_TRUST_LEVEL": "local_admin", "AGY_PI_ALLOWED_BINS": real_cli}
            self.assertEqual(
                pi_driver.validate_pi_binary(real_cli, env=clean_admin_env),
                os.path.realpath(real_cli),
            )
            for bad_env in (
                {"AGY_PI_ALLOWED_BINS": real_cli},  # missing local_admin
                {"AGY_TRUST_LEVEL": "local_worker", "AGY_PI_ALLOWED_BINS": real_cli},
                {"AGY_TRUST_LEVEL": "local_admin", "AGY_UNTRUSTED_SESSION": "1", "AGY_PI_ALLOWED_BINS": real_cli},
                {"AGY_TRUST_LEVEL": "local_admin", "AGY_MEMORY_READONLY": "1", "AGY_PI_ALLOWED_BINS": real_cli},
                {"AGY_TRUST_LEVEL": "local_admin", "AGY_RBAC_ROLE": "readonly", "AGY_PI_ALLOWED_BINS": real_cli},
            ):
                with self.subTest(bad_env=bad_env):
                    with self.assertRaises(ValueError):
                        pi_driver.validate_pi_binary(real_cli, env=bad_env)

            # Confirm shell=False is always passed to subprocess.Popen
            real_popen = subprocess.Popen
            seen_shell = []

            def _spy_popen(*args, **kwargs):
                seen_shell.append(kwargs.get("shell"))
                return real_popen(*args, **kwargs)

            with mock.patch("subprocess.Popen", side_effect=_spy_popen):
                sess = pi_driver.PiSession(
                    None, "auto", None, None, workdir=tmp, pi_bin=whitelisted_link, allowed_bins=[whitelisted_link]
                )
                try:
                    self.assertEqual(seen_shell, [False])
                finally:
                    sess.close(force=True)

    def test_b1_bin_check_env_blocks_local_worker_and_restricted_host_while_allowing_clean_local_admin(self):
        with tempfile.TemporaryDirectory() as tmp:
            custom_pi = _write_fake_pi_script(tmp, "custom_pi_b1", "import sys\nwhile sys.stdin.buffer.readline(): pass\n")

            # 1. local_worker MUST NOT inherit AGY_PI_ALLOWED_BINS even when host os.environ has AGY_TRUST_LEVEL=local_admin
            host_admin_env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", ""),
                "AGY_TRUST_LEVEL": "local_admin",
                "AGY_PI_ALLOWED_BINS": custom_pi,
            }
            with mock.patch.dict(os.environ, host_admin_env, clear=True):
                with mock.patch("subprocess.Popen") as m_popen:
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(
                            None,
                            "auto",
                            None,
                            None,
                            workdir=tmp,
                            trust_level="local_worker",
                            pi_bin=custom_pi,
                        )
                    # Also blocked in safe mode even if trust_level="local_admin"
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(
                            None,
                            "safe",
                            None,
                            None,
                            workdir=tmp,
                            trust_level="local_admin",
                            pi_bin=custom_pi,
                        )
                    m_popen.assert_not_called()

            # 2. Restricted host env markers block AGY_PI_ALLOWED_BINS even when session requests trust_level="local_admin"
            for marker in (
                {"AGY_UNTRUSTED_SESSION": "1"},
                {"AGY_MEMORY_READONLY": "1"},
                {"AGY_RBAC_ROLE": "readonly"},
                {"AGY_TRUST_LEVEL": "readonly_guest"},
                {"AGY_TRUST_LEVEL": "remote_untrusted"},
            ):
                restricted_host_env = {
                    "PATH": os.environ.get("PATH", ""),
                    "HOME": os.environ.get("HOME", ""),
                    "AGY_PI_ALLOWED_BINS": custom_pi,
                    **marker,
                }
                with self.subTest(host_marker=marker):
                    with mock.patch.dict(os.environ, restricted_host_env, clear=True):
                        with mock.patch("subprocess.Popen") as m_popen:
                            with self.assertRaises(ValueError):
                                pi_driver.PiSession(
                                    None,
                                    "auto",
                                    None,
                                    None,
                                    workdir=tmp,
                                    trust_level="local_admin",
                                    pi_bin=custom_pi,
                                )
                            m_popen.assert_not_called()

            # 3. Clean os.environ (NO AGY_TRUST_LEVEL set) + trust_level="local_admin" + AGY_PI_ALLOWED_BINS MUST succeed
            clean_host_env = {
                "PATH": os.environ.get("PATH", ""),
                "HOME": os.environ.get("HOME", ""),
                "AGY_PI_ALLOWED_BINS": custom_pi,
            }
            with mock.patch.dict(os.environ, clean_host_env, clear=True):
                sess = pi_driver.PiSession(
                    None,
                    "auto",
                    None,
                    None,
                    workdir=tmp,
                    trust_level="local_admin",
                    pi_bin=custom_pi,
                )
                try:
                    self.assertEqual(sess.pi_bin, os.path.realpath(custom_pi))
                finally:
                    sess.close(force=True)

    def test_b2_whitespace_pi_session_dir_never_shadows_coding_agent_session_dir_and_pops_blanks(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_b2", "import sys\nwhile sys.stdin.buffer.readline(): pass\n")
            real_sdir = os.path.join(tmp, "real_sessions")
            os.makedirs(real_sdir)
            sym_sdir = os.path.join(tmp, "sym_sessions")
            os.symlink(real_sdir, sym_sdir)

            # 1. Blank PI_SESSION_DIR + symlink PI_CODING_AGENT_SESSION_DIR must be rejected pre-spawn
            with mock.patch("subprocess.Popen") as m_popen:
                with mock.patch.dict(
                    os.environ,
                    {"PI_SESSION_DIR": "   ", "PI_CODING_AGENT_SESSION_DIR": sym_sdir},
                    clear=False,
                ):
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi])

                # 2. Both non-empty with valid PI_SESSION_DIR + symlink PI_CODING_AGENT_SESSION_DIR must ALSO be rejected
                with mock.patch.dict(
                    os.environ,
                    {"PI_SESSION_DIR": real_sdir, "PI_CODING_AGENT_SESSION_DIR": sym_sdir},
                    clear=False,
                ):
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi])

                # 3. Valid PI_SESSION_DIR + symlink PI_CODING_AGENT_DIR must ALSO be rejected
                with mock.patch.dict(
                    os.environ,
                    {"PI_SESSION_DIR": real_sdir, "PI_CODING_AGENT_DIR": sym_sdir},
                    clear=False,
                ):
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi])
                m_popen.assert_not_called()

            # 4. Whitespace-only values across all 3 vars are popped cleanly from child env
            with mock.patch.dict(
                os.environ,
                {
                    "PI_SESSION_DIR": "   ",
                    "PI_CODING_AGENT_SESSION_DIR": "\t  ",
                    "PI_CODING_AGENT_DIR": " ",
                },
                clear=False,
            ):
                sess = pi_driver.PiSession(None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi])
                try:
                    self.assertNotIn("PI_SESSION_DIR", sess._last_env)
                    self.assertNotIn("PI_CODING_AGENT_SESSION_DIR", sess._last_env)
                    self.assertNotIn("PI_CODING_AGENT_DIR", sess._last_env)
                finally:
                    sess.close(force=True)

    def test_c5b_session_id_regex_and_dir_lstat_anti_symlink_traversal(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_c5b", "import sys\nwhile sys.stdin.buffer.readline(): pass\n")
            real_sdir = os.path.join(tmp, "sessions")
            real_adir = os.path.join(tmp, "agent")
            os.makedirs(real_sdir)
            os.makedirs(real_adir)

            # Valid session_id uses --session-id (never --session) and valid dirs pass lstat
            sess = pi_driver.PiSession(
                "sess_ok-01.a",
                "auto",
                None,
                None,
                workdir=tmp,
                pi_bin=fake_pi,
                allowed_bins=[fake_pi],
                session_dir=real_sdir,
                agent_dir=real_adir,
            )
            try:
                self.assertIn("--session-id", sess._last_cmd)
                self.assertEqual(sess._last_cmd[sess._last_cmd.index("--session-id") + 1], "sess_ok-01.a")
                self.assertNotIn("--session", sess._last_cmd)
                self.assertIn("--session-dir", sess._last_cmd)
                self.assertIn("--agent-dir", sess._last_cmd)
            finally:
                sess.close(force=True)

            # Invalid session IDs
            for bad_cid in ("../escape", "/tmp/s.jsonl", "a..b", "-flag", "bad id", "a" * 129, ".leadingdot"):
                with self.subTest(bad_cid=bad_cid):
                    with self.assertRaises(ValueError):
                        pi_driver.validate_pi_session_id(bad_cid)

            # Symlink & traversal dirs (leaf symlink, intermediate symlink, traversal, relative, regular file)
            leaf_sym = os.path.join(tmp, "sym_sessions")
            os.symlink(real_sdir, leaf_sym)
            parent_sym = os.path.join(tmp, "sym_parent")
            os.symlink(tmp, parent_sym)
            nested_under_sym = os.path.join(parent_sym, "sessions")
            reg_file = os.path.join(tmp, "not_a_dir")
            Path(reg_file).write_text("x", encoding="utf-8")

            for bad_dir in (leaf_sym, nested_under_sym, os.path.join(tmp, "..", "etc"), "relative/dir", reg_file, "-evil"):
                with self.subTest(bad_dir=bad_dir):
                    with self.assertRaises(ValueError):
                        pi_driver.validate_pi_dir_path(bad_dir, label="session_dir")

            # Env-supplied PI_SESSION_DIR / PI_CODING_AGENT_DIR symlink must also fail closed pre-spawn
            with mock.patch("subprocess.Popen") as m_popen:
                with mock.patch.dict(os.environ, {"PI_SESSION_DIR": leaf_sym}):
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi])
                with mock.patch.dict(os.environ, {"PI_CODING_AGENT_DIR": nested_under_sym}):
                    with self.assertRaises(ValueError):
                        pi_driver.PiSession(None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi])
                m_popen.assert_not_called()

    def test_c5c_model_effort_scalar_injection_and_defaults(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_c5c", "import sys\nwhile sys.stdin.buffer.readline(): pass\n")
            with mock.patch("subprocess.Popen") as m_popen:
                for bad_model in ("--approve", "-a", "anthropic/claude\n--approve", "bad\x00model", "bad model"):
                    with self.subTest(bad_model=bad_model):
                        with self.assertRaises(ValueError):
                            pi_driver.PiSession(
                                None, "auto", bad_model, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                            )
                for bad_eff in ("--approve", "-a", "high\n--approve", "turbo", "x\x00high"):
                    with self.subTest(bad_eff=bad_eff):
                        with self.assertRaises(ValueError):
                            pi_driver.PiSession(
                                None, "auto", None, bad_eff, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                            )
                m_popen.assert_not_called()

            # Empty / "default" / "__follow_dm__" omits --model (when PI_MODEL unset)
            with mock.patch.dict(os.environ, {"PI_MODEL": ""}):
                for m_val in (None, "", "default", "__follow_dm__"):
                    sess = pi_driver.PiSession(
                        None, "auto", m_val, "xhigh", workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                    )
                    try:
                        self.assertNotIn("--model", sess._last_cmd)
                        self.assertIn("--thinking", sess._last_cmd)
                        self.assertEqual(sess._last_cmd[sess._last_cmd.index("--thinking") + 1], "xhigh")
                    finally:
                        sess.close(force=True)

            # PI_MODEL fallback when model is "default"
            with mock.patch.dict(os.environ, {"PI_MODEL": "openai/o3-high"}):
                sess_fb = pi_driver.PiSession(
                    None, "auto", "default", "max", workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                )
                try:
                    self.assertEqual(sess_fb._last_cmd[sess_fb._last_cmd.index("--model") + 1], "openai/o3-high")
                    self.assertEqual(sess_fb._last_cmd[sess_fb._last_cmd.index("--thinking") + 1], "max")
                finally:
                    sess_fb.close(force=True)

            # Model with `:level` suffix suppresses redundant `--thinking`
            sess_suf = pi_driver.PiSession(
                None, "auto", "anthropic/claude-sonnet-4:high", "xhigh", workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                self.assertEqual(sess_suf._last_cmd[sess_suf._last_cmd.index("--model") + 1], "anthropic/claude-sonnet-4:high")
                self.assertNotIn("--thinking", sess_suf._last_cmd)
            finally:
                sess_suf.close(force=True)


class TestC6ProcessTreeBoundedStderrAndCrashConvergence(unittest.TestCase):
    """C6: Process-tree + setsid grandchild cleanup, >1MB bounded stderr, and crash/close convergence."""

    def test_c6a_process_tree_cleanup_including_setsid_grandchild(self):
        for force_flag in (False, True):
            with self.subTest(force=force_flag):
                with tempfile.TemporaryDirectory() as tmp:
                    gc_pid_file = os.path.join(tmp, "grandchild.pid")
                    fake_pi = _write_fake_pi_script(
                        tmp,
                        "fake_pi_c6a",
                        f"""
import json, os, signal, subprocess, sys, time
signal.signal(signal.SIGTERM, lambda *a: None)
gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"], start_new_session=True)
with open({gc_pid_file!r}, "w", encoding="utf-8") as fh:
    fh.write(str(gc.pid))
out = sys.stdout.buffer
out.write(b'{{"id":"init-state","type":"response","command":"get_state","success":true,"data":{{"sessionId":"pi-c6a"}}}}\\n')
out.flush()
while True:
    time.sleep(0.5)
""",
                    )
                    sess = pi_driver.PiSession(
                        None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                    )
                    gc_pid = None
                    try:
                        _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs), timeout=3.0)
                        deadline = time.monotonic() + 3.0
                        while time.monotonic() < deadline and not os.path.isfile(gc_pid_file):
                            time.sleep(0.02)
                        gc_pid = int(Path(gc_pid_file).read_text(encoding="utf-8").strip())
                        child_pid = sess.proc.pid
                        self.assertTrue(_pid_alive(child_pid))
                        self.assertTrue(_pid_alive(gc_pid))

                        # Confirm child runs in its own session/PGID
                        self.assertEqual(os.getpgid(child_pid), child_pid)
                        self.assertNotEqual(os.getpgid(child_pid), os.getpgrp())

                        sess.close(force=force_flag, term_timeout=0.3)

                        wait_dead = time.monotonic() + 3.0
                        while time.monotonic() < wait_dead and (_pid_alive(child_pid) or _pid_alive(gc_pid)):
                            time.sleep(0.05)
                        self.assertFalse(_pid_alive(child_pid), "Root Pi child survived close()")
                        self.assertFalse(_pid_alive(gc_pid), "Detached setsid grandchild survived close()")
                    finally:
                        sess.close(force=True, term_timeout=0.2)
                        if gc_pid is not None and _pid_alive(gc_pid):
                            try:
                                os.kill(gc_pid, 9)
                            except OSError:
                                pass

    def test_c6b_stderr_flood_over_1mb_stays_bounded_without_deadlock(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c6b",
                r"""
import json, sys
out = sys.stdout.buffer
err = sys.stderr.buffer
inp = sys.stdin.buffer
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        out.write(b'{"id":"init-state","type":"response","command":"get_state","success":true,"data":{"sessionId":"pi-c6b"}}\n')
        out.flush()
    elif cmd.get("type") == "prompt":
        out.write((json.dumps({"id": cmd["id"], "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}}) + "\n").encode("utf-8"))
        out.flush()
        # Blast >1.2 MB to stderr (lines + giant no-newline chunk)
        chunk = (b"E" * 4096 + b"\n") * 260
        err.write(chunk)
        err.write(b"Z" * 200000)
        err.flush()
        out.write(b'{"type":"message_update","assistantMessageEvent":{"type":"text_delta","contentIndex":0,"delta":"survived flood"}}\n')
        out.write(b'{"type":"agent_end","messages":[],"willRetry":false}\n')
        out.write(b'{"type":"agent_settled","aborted":false}\n')
        out.flush()
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs), timeout=3.0)
                sess.send_user_prompt("flood stderr")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs), timeout=5.0)
                results = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(results), 1)
                self.assertEqual(results[0]["status"], "SUCCESS")
                self.assertEqual(results[0]["response"], "survived flood")
                self.assertLessEqual(len(sess.stderr_tail), 80)
                self.assertLessEqual(len(sess.get_stderr_text()), 1200)
                self.assertGreater(len(sess.get_stderr_text()), 0)
            finally:
                sess.close(force=True)

    def test_c6c_crash_mid_turn_and_concurrent_close_convergence(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c6c",
                r"""
import json, os, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        out.write(b'{"id":"init-state","type":"response","command":"get_state","success":true,"data":{"sessionId":"pi-c6c"}}\n')
        out.flush()
    elif cmd.get("type") == "prompt":
        sys.stderr.buffer.write(b"fatal crash boom\n")
        sys.stderr.buffer.flush()
        os._exit(2)
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs), timeout=3.0)
                sess.send_user_prompt("crash now")
                evs = _collect_until(sess, lambda evs: any(e.get("event") == "__eof__" for e in evs), timeout=3.0)

                # Call close() concurrently from 6 threads after crash -> strictly idempotent
                threads = [threading.Thread(target=sess.close, kwargs={"force": (i % 2 == 0)}) for i in range(6)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=2.0)

                while True:
                    more = sess.next_event(timeout=0.05)
                    if more is None:
                        break
                    evs.append(more)

                err_results = [e["result"] for e in evs if e.get("event") == "result"]
                eofs = [e for e in evs if e.get("event") == "__eof__"]
                self.assertEqual(len(err_results), 1, f"Expected <=1 ERROR result on crash, got {err_results}")
                self.assertEqual(err_results[0]["status"], "ERROR")
                self.assertEqual(len(eofs), 1, f"Expected exactly 1 __eof__, got {len(eofs)}")
            finally:
                sess.close(force=True)


class TestC7BridgeDriverPassthroughAndLivenessIsolation(unittest.TestCase):
    """C7: bridge.py Pi model/effort passthrough, warm matches() signature alignment, and liveness=False."""

    def test_c7_bridge_pi_passthrough_warm_reuse_and_liveness_false(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_AGENT_DRIVER": "pi"})
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c7",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    if cmd.get("type") == "get_state":
        out.write(b'{"id":"init-state","type":"response","command":"get_state","success":true,"data":{"sessionId":"pi-c7-sess"}}\n')
        out.flush()
""",
            )
            with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi"}):
                # Provider/model + xhigh/max passthrough without agy suffix truncation
                self.assertEqual(
                    bridge._resolve_native_model_and_effort("anthropic/claude-sonnet-4-20250514", "max"),
                    ("anthropic/claude-sonnet-4-20250514", "max"),
                )
                self.assertEqual(
                    bridge._resolve_native_model_and_effort("openai/o3-high", "xhigh"),
                    ("openai/o3-high", "xhigh"),
                )
                plan = bridge._resolve_exec_target("openai/o3-high", "xhigh")
                self.assertEqual(plan["cli_model"], "openai/o3-high")
                self.assertEqual(plan["cli_effort"], "xhigh")
                self.assertEqual(plan["signature"], bridge._compute_exec_signature("openai/o3-high", "xhigh"))

                with mock.patch.object(bridge, "agy_models", side_effect=AssertionError("agy_models must not be called")):
                    self.assertEqual(
                        bridge._resolve_model_slug_input("anthropic/claude-sonnet-4-20250514"),
                        "anthropic/claude-sonnet-4-20250514",
                    )
                    self.assertEqual(
                        bridge._resolve_model_slug_input("openai/o3-high"),
                        "openai/o3-high",
                    )

                # Warm PiSession bound to host=bridge matches reliably for reuse
                sess = pi_driver.PiSession(
                    "pi-c7-sess",
                    "auto",
                    "openai/o3-high",
                    "xhigh",
                    project="demo",
                    workdir=bridge.WORKDIR,
                    scope_key="111",
                    pi_bin=fake_pi,
                    allowed_bins=[fake_pi],
                    host=bridge,
                )
                try:
                    _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs), timeout=2.0)
                    self.assertTrue(
                        sess.matches(
                            "pi-c7-sess",
                            "auto",
                            "openai/o3-high",
                            "xhigh",
                            project="demo",
                            workdir=bridge.WORKDIR,
                            driver_name="pi",
                        ),
                        "Expected warm PiSession.matches() to hit when host=bridge",
                    )
                    self.assertFalse(bridge._session_supports_transcript_liveness(sess))
                    self.assertFalse(sess.capabilities.supports_transcript_liveness)
                    self.assertTrue(sess.capabilities.supports_compact)
                finally:
                    sess.close(force=True)
                    bridge.close_all_sessions_sync()

    def test_c7_follow_dm_direct_pi_session_aligns_cli_and_exec_signature(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_AGENT_DRIVER": "pi"})
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_c7_dm",
                "import sys\nwhile sys.stdin.buffer.readline(): pass\n",
            )
            with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi", "PI_MODEL": ""}):
                with mock.patch.object(
                    bridge, "_resolve_dm_effective_model", return_value="anthropic/claude-sonnet-4-20250514"
                ):
                    sess = pi_driver.PiSession(
                        "pi-c7-dm",
                        "auto",
                        "__follow_dm__",
                        "high",
                        project="demo",
                        workdir=bridge.WORKDIR,
                        scope_key="111",
                        pi_bin=fake_pi,
                        allowed_bins=[fake_pi],
                        host=bridge,
                    )
                    try:
                        self.assertIn("--model", sess._last_cmd)
                        self.assertEqual(
                            sess._last_cmd[sess._last_cmd.index("--model") + 1],
                            "anthropic/claude-sonnet-4-20250514",
                        )
                        self.assertEqual(
                            sess._exec_signature,
                            bridge._compute_exec_signature("__follow_dm__", "high"),
                        )
                        self.assertTrue(
                            sess.matches(
                                "pi-c7-dm",
                                "auto",
                                "__follow_dm__",
                                "high",
                                project="demo",
                                workdir=bridge.WORKDIR,
                                driver_name="pi",
                            )
                        )
                        # If DM model changes, warm reuse must miss
                        with mock.patch.object(
                            bridge, "_resolve_dm_effective_model", return_value="openai/o3-high"
                        ):
                            self.assertFalse(
                                sess.matches(
                                    "pi-c7-dm",
                                    "auto",
                                    "__follow_dm__",
                                    "high",
                                    project="demo",
                                    workdir=bridge.WORKDIR,
                                    driver_name="pi",
                                )
                            )
                    finally:
                        sess.close(force=True)
                        bridge.close_all_sessions_sync()


class TestC8RegistryWiringFederationSyncAndZeroProtectedEdits(unittest.TestCase):
    """C8: Auto-registration of pi/pi_local, UnknownDriverError, federation alignment, flat AST & gates."""

    def test_c8_registry_federation_flat_ast_and_gate_export_wiring(self):
        # 1. Registry auto-registers pi and pi_local; unknown driver still fails closed
        reg = agent_driver.DriverRegistry(register_builtin=True)
        self.assertIn("pi", reg.list_drivers())
        self.assertIn("pi_local", reg.list_drivers())
        drv_pi = reg.get_driver("pi")
        drv_pi_local = reg.get_driver("pi_local")
        self.assertEqual(drv_pi.name, "pi")
        self.assertEqual(drv_pi_local.name, "pi")
        self.assertEqual(drv_pi.capabilities, pi_driver.PI_CAPABILITIES)
        with self.assertRaises(agent_driver.UnknownDriverError):
            reg.get_driver("totally_unknown_driver")

        # 2. Federation registry + bridge._resolve_agent_driver_spec strict alignment
        self.assertIn("pi_local", federation_registry.VALID_AGENT_KINDS)
        self.assertIn("pi", federation_registry.VALID_DRIVERS)
        self.assertIn("pi_local", federation_registry.VALID_DRIVERS)
        self.assertEqual(federation_registry._default_driver_and_transport("pi_local"), ("pi", "local_cli"))

        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            self.assertEqual(bridge._resolve_agent_driver_spec("pi"), ("pi_local", "pi", "local_cli"))
            self.assertEqual(bridge._resolve_agent_driver_spec("pi_local"), ("pi_local", "pi", "local_cli"))

            clean_env = {"PATH": os.environ.get("PATH", "")}
            owner = federation_registry.make_owner_auth("owner", env=clean_env)
            rec = federation_registry.register_agent(
                "pi_worker_1",
                kind="pi_local",
                owner_auth=owner,
                bus_dir=tmp,
                env=clean_env,
            )
            self.assertEqual(rec["kind"], "pi_local")
            self.assertEqual(rec["driver"], "pi")
            self.assertEqual(rec["transport"], "local_cli")

        # 3. Flat module AST guard: zero top-level or nested `import bridge` in bridge/pi_driver.py
        src = (BRIDGE_DIR / "pi_driver.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="bridge/pi_driver.py")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "bridge")
                    self.assertFalse(alias.name.startswith("bridge.bridge"))
            elif isinstance(node, ast.ImportFrom):
                if node.module == "bridge":
                    self.assertNotIn("bridge", [a.name for a in node.names])

        # 4. Gate & public export whitelist wiring
        import verify_gate  # noqa: E402

        self.assertIn("tests/test_pi_driver.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_pi_driver.py", verify_gate.SECURITY_TEST_FILES)

        if (SCRIPTS_DIR / "export_public.py").is_file():
            import export_public  # noqa: E402

            self.assertTrue(export_public.is_public_core("bridge/pi_driver.py"))
            self.assertTrue(export_public.is_public_core("tests/test_pi_driver.py"))
            self.assertIn("tests/test_pi_driver.py", export_public.CORE_SYNC_EXACT)

        # 5. Also verify live system `pi` binary (if installed) satisfies portable symlink whitelist
        default_pi = os.path.join(os.path.expanduser("~"), ".local", "bin", "pi")
        if os.path.exists(default_pi) and os.access(os.path.realpath(default_pi), os.X_OK):
            resolved_live = pi_driver.validate_pi_binary(default_pi)
            self.assertTrue(os.path.isfile(resolved_live))
            self.assertFalse(os.path.islink(resolved_live))


if __name__ == "__main__":
    unittest.main()

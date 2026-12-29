#!/usr/bin/env python3
"""Unit & integration tests for native `PiDriver` / `PiSession` (`bridge/pi_driver.py`, C1–C8)."""

from __future__ import annotations

import ast
import html as html_mod
import importlib
import json
import math
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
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

            # Empty / "default" / "__follow_dm__" omits --model (when PI_MODEL & AGY_TG_BOT_MODEL unset)
            with mock.patch.dict(os.environ, {"PI_MODEL": "", "AGY_TG_BOT_MODEL": ""}):
                isolated_host = types.SimpleNamespace()
                for m_val in (None, "", "default", "__follow_dm__"):
                    sess = pi_driver.PiSession(
                        None, "auto", m_val, "xhigh", workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi], host=isolated_host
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

    def test_c5d_pi_session_model_and_pi_model_env_strict_validation(self):
        """B1/C5: PiSession `--model` and `PI_MODEL` enforce strict slug validation without pre-strip control bypass."""
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_c5d", "import sys\nwhile sys.stdin.buffer.readline(): pass\n")
            hostile_payloads = (
                "../evil",
                "prov/../evil",
                "prov/--api-key",
                "prov/sub/--api-key",
                "prov\\evil",
                "/etc/passwd",
                "prov//evil",
                "prov/evil/",
                "prov/.",
                "./evil",
                "prov/m1\n",
                "\tprov/m1",
                "prov/m1\r",
                "\n",
                "\r\n",
                "\t",
                "default\n",
                "__follow_dm__\n",
                " prov/m1",
                "prov/m1 ",
                "   ",
                123,
            )
            with mock.patch("subprocess.Popen") as m_popen:
                with mock.patch.dict(os.environ, {"PI_MODEL": ""}):
                    for bad_model in hostile_payloads:
                        with self.subTest(channel="model", payload=bad_model):
                            with self.assertRaises(ValueError):
                                pi_driver.PiSession(
                                    None, "auto", bad_model, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                                )
                    # Control-char-only effort must also fail closed (no `.strip()` swallowing `\n`)
                    for bad_eff in ("\n", "\t", "high\n", "\thigh", 123):
                        with self.subTest(channel="effort", payload=bad_eff):
                            with self.assertRaises(ValueError):
                                pi_driver.PiSession(
                                    None, "auto", None, bad_eff, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
                                )

                # Poisoned PI_MODEL must fail closed both as fallback (model="default"/None) and when model is valid
                for bad_env_model in (
                    "../evil",
                    "prov/../evil",
                    "prov/--api-key",
                    "prov\\evil",
                    "/etc/passwd",
                    "prov//evil",
                    "prov/evil/",
                    "prov/m1\n",
                    "\tprov/m1",
                    "\n",
                    "default\n",
                    " prov/m1",
                ):
                    for ctor_model in (None, "default", "openai/o3-high"):
                        with self.subTest(channel="PI_MODEL", ctor_model=ctor_model, payload=bad_env_model):
                            with mock.patch.dict(os.environ, {"PI_MODEL": bad_env_model}):
                                with self.assertRaises(ValueError):
                                    pi_driver.PiSession(
                                        None,
                                        "auto",
                                        ctor_model,
                                        None,
                                        workdir=tmp,
                                        pi_bin=fake_pi,
                                        allowed_bins=[fake_pi],
                                    )

                # Host-resolved `__follow_dm__` returning a hostile model must also fail closed
                for bad_dm_model in ("prov/../evil", "prov/m1\n", "\n", "prov/--api-key"):
                    fake_host = types.SimpleNamespace(
                        WORKDIR=tmp,
                        _resolve_dm_effective_model=lambda _m=bad_dm_model: _m,
                    )
                    with self.subTest(channel="follow_dm", payload=bad_dm_model):
                        with mock.patch.dict(os.environ, {"PI_MODEL": ""}):
                            with self.assertRaises(ValueError):
                                pi_driver.PiSession(
                                    None,
                                    "auto",
                                    "__follow_dm__",
                                    None,
                                    workdir=tmp,
                                    pi_bin=fake_pi,
                                    allowed_bins=[fake_pi],
                                    host=fake_host,
                                )

                m_popen.assert_not_called()

            # Legitimate multi-slash + `:high` effort suffix & bare single-segment model IDs pass cleanly
            with mock.patch.dict(os.environ, {"PI_MODEL": ""}):
                sess_multi = pi_driver.PiSession(
                    None,
                    "auto",
                    "relay-alpha/org/sub/model-x:high",
                    "xhigh",
                    workdir=tmp,
                    pi_bin=fake_pi,
                    allowed_bins=[fake_pi],
                )
                try:
                    self.assertEqual(
                        sess_multi._last_cmd[sess_multi._last_cmd.index("--model") + 1],
                        "relay-alpha/org/sub/model-x:high",
                    )
                    self.assertNotIn("--thinking", sess_multi._last_cmd)
                finally:
                    sess_multi.close(force=True)

                sess_bare = pi_driver.PiSession(
                    None,
                    "auto",
                    "gpt-5",
                    "medium",
                    workdir=tmp,
                    pi_bin=fake_pi,
                    allowed_bins=[fake_pi],
                )
                try:
                    self.assertEqual(sess_bare._last_cmd[sess_bare._last_cmd.index("--model") + 1], "gpt-5")
                    self.assertEqual(sess_bare._last_cmd[sess_bare._last_cmd.index("--thinking") + 1], "medium")
                finally:
                    sess_bare.close(force=True)

            # Valid multi-slash + `:high` via PI_MODEL fallback also passes cleanly
            with mock.patch.dict(os.environ, {"PI_MODEL": "relay-alpha/org/sub/model-x:high"}):
                sess_env_multi = pi_driver.PiSession(
                    None,
                    "auto",
                    "default",
                    "xhigh",
                    workdir=tmp,
                    pi_bin=fake_pi,
                    allowed_bins=[fake_pi],
                )
                try:
                    self.assertEqual(
                        sess_env_multi._last_cmd[sess_env_multi._last_cmd.index("--model") + 1],
                        "relay-alpha/org/sub/model-x:high",
                    )
                    self.assertNotIn("--thinking", sess_env_multi._last_cmd)
                finally:
                    sess_env_multi.close(force=True)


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


class TestPiModelCatalogAndPanelContract(unittest.TestCase):
    """Prod-Release QA Pre-Flight Contract (C1–C8) for PiDriver native /model catalog & grouped panel."""

    @staticmethod
    def _write_pi_models_json(agent_dir: str, payload: dict) -> str:
        os.makedirs(agent_dir, exist_ok=True)
        path = os.path.join(agent_dir, "models.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)
        return path

    @staticmethod
    def _collect_callbacks(kb: dict) -> list[str]:
        out: list[str] = []
        for row in (kb or {}).get("inline_keyboard", []):
            for btn in row:
                cb = btn.get("callback_data")
                if cb is not None:
                    out.append(str(cb))
        return out

    def test_c1_pure_readonly_no_command_exec_and_zero_secret_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            pwn_marker = os.path.join(tmp, "pwned_pi_catalog")
            secret_auth = "Bearer " + "MOCK_SECRET_TOKEN_987654"
            secret_url = "https://user:pass@relay.example.com/v1?key=mock_query_tok_42"
            secret_oauth = "MOCK_OAUTH_TOKEN_XYZ"
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "relay-alpha": {
                            "name": "Relay Alpha",
                            "apiKey": f"!touch {pwn_marker}",
                            "headers": {"Authorization": secret_auth},
                            "baseUrl": secret_url,
                            "oauth": {"refreshToken": secret_oauth},
                            "models": [
                                {
                                    "id": "model-alpha-1",
                                    "name": "Alpha One",
                                    "input": ["text", "image"],
                                    "contextWindow": 200000,
                                    "maxTokens": 16384,
                                    "reasoning": True,
                                    "apiKey": f"!touch {pwn_marker}",
                                }
                            ],
                        }
                    }
                },
            )
            env = {"PI_CODING_AGENT_DIR": agent_dir, "HOME": tmp}
            catalog = pi_driver.load_pi_model_catalog(env=env)
            provs = pi_driver.list_pi_providers(env=env)
            models = pi_driver.list_pi_models(env=env)

            self.assertFalse(os.path.exists(pwn_marker), "models.json !command must never execute")
            self.assertFalse(os.path.exists("/tmp/pwned_pi_catalog"))
            self.assertEqual(len(provs), 1)
            self.assertEqual(provs[0]["id"], "relay-alpha")
            self.assertEqual(models, [("relay-alpha/model-alpha-1", "[Relay Alpha] Alpha One")])

            serialized = json.dumps(catalog, ensure_ascii=False)
            for forbidden in (
                "apiKey",
                "headers",
                "baseUrl",
                "oauth",
                "MOCK_SECRET_TOKEN_987654",
                "relay.example.com",
                "mock_query_tok_42",
                "MOCK_OAUTH_TOKEN_XYZ",
                "!touch",
            ):
                self.assertNotIn(forbidden, serialized)

            # Panel rendering & callback_data must also contain zero credentials/URLs
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_AGENT_DRIVER": "pi", "PI_CODING_AGENT_DIR": agent_dir})
            with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi", "PI_CODING_AGENT_DIR": agent_dir}):
                home_txt, home_kb = bridge._render_model_panel("111")
                prov_txt, prov_kb = bridge._render_model_panel("111", provider_id="relay-alpha")
                search_txt, search_kb = bridge._render_pi_model_search_panel("111", "alpha")
                all_rendered = "\n".join(
                    [home_txt, prov_txt, search_txt]
                    + self._collect_callbacks(home_kb)
                    + self._collect_callbacks(prov_kb)
                    + self._collect_callbacks(search_kb)
                )
                for forbidden in (
                    "MOCK_SECRET_TOKEN_987654",
                    "relay.example.com",
                    "mock_query_tok_42",
                    "MOCK_OAUTH_TOKEN_XYZ",
                    "!touch",
                ):
                    self.assertNotIn(forbidden, all_rendered)

            # Updating models.json refreshes immediately without restarting bridge
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "relay-alpha": {
                            "name": "Relay Alpha",
                            "models": [{"id": "model-alpha-1"}, {"id": "model-alpha-2"}],
                        }
                    }
                },
            )
            refreshed = pi_driver.list_pi_models(env=env)
            self.assertEqual([s for s, _ in refreshed], ["relay-alpha/model-alpha-1", "relay-alpha/model-alpha-2"])

    def test_c2_anti_symlink_traversal_fifo_size_and_corrupt_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Plant a valid default ~/.pi/agent/models.json to prove invalid env NEVER falls back to default
            default_agent = os.path.join(tmp, ".pi", "agent")
            self._write_pi_models_json(
                default_agent,
                {"providers": {"relay-default": {"models": [{"id": "fallback-should-not-load"}]}}},
            )

            # (a1) Traversal & relative PI_CODING_AGENT_DIR / PI_AGENT_DIR -> fail-closed empty (no fallback)
            for bad_env in (
                {"HOME": tmp, "PI_CODING_AGENT_DIR": os.path.join(tmp, "a", "..", "b")},
                {"HOME": tmp, "PI_CODING_AGENT_DIR": "relative/pi-agent"},
                {"HOME": tmp, "PI_AGENT_DIR": "../escape"},
                {"HOME": tmp, "PI_AGENT_DIR": "relative/agent"},
            ):
                self.assertIsNone(pi_driver.resolve_pi_models_json_path(env=bad_env))
                self.assertEqual(pi_driver.load_pi_model_catalog(env=bad_env), {"providers": []})

            # (a2) Symlinked ancestor directory
            real_target = os.path.join(tmp, "real_target")
            self._write_pi_models_json(real_target, {"providers": {"relay-x": {"models": [{"id": "m1"}]}}})
            sym_parent = os.path.join(tmp, "sym_parent")
            os.symlink(real_target, sym_parent)
            env_sym_dir = {"HOME": tmp, "PI_CODING_AGENT_DIR": sym_parent}
            self.assertIsNone(pi_driver.resolve_pi_models_json_path(env=env_sym_dir))
            self.assertEqual(pi_driver.load_pi_model_catalog(env=env_sym_dir), {"providers": []})

            # (b1) models.json is a symlink (to temp file and to /etc/passwd)
            sym_dir = os.path.join(tmp, "dir_with_sym_file")
            os.makedirs(sym_dir, exist_ok=True)
            os.symlink(os.path.join(real_target, "models.json"), os.path.join(sym_dir, "models.json"))
            self.assertIsNone(pi_driver.resolve_pi_models_json_path(env={"HOME": tmp, "PI_CODING_AGENT_DIR": sym_dir}))
            self.assertEqual(pi_driver.list_pi_models(env={"HOME": tmp, "PI_CODING_AGENT_DIR": sym_dir}), [])

            sym_etc_dir = os.path.join(tmp, "dir_with_etc_sym")
            os.makedirs(sym_etc_dir, exist_ok=True)
            os.symlink("/etc/passwd", os.path.join(sym_etc_dir, "models.json"))
            self.assertEqual(pi_driver.load_pi_model_catalog(env={"HOME": tmp, "PI_CODING_AGENT_DIR": sym_etc_dir}), {"providers": []})

            # (b2) models.json is a directory
            dir_as_file = os.path.join(tmp, "dir_as_models_json")
            os.makedirs(os.path.join(dir_as_file, "models.json"), exist_ok=True)
            self.assertEqual(pi_driver.load_pi_model_catalog(env={"HOME": tmp, "PI_CODING_AGENT_DIR": dir_as_file}), {"providers": []})

            # (b3) models.json is a FIFO (must not block)
            fifo_dir = os.path.join(tmp, "dir_with_fifo")
            os.makedirs(fifo_dir, exist_ok=True)
            os.mkfifo(os.path.join(fifo_dir, "models.json"))
            t0 = time.monotonic()
            self.assertEqual(pi_driver.load_pi_model_catalog(env={"HOME": tmp, "PI_CODING_AGENT_DIR": fifo_dir}), {"providers": []})
            self.assertLess(time.monotonic() - t0, 1.0, "FIFO models.json must fail closed without blocking")

            # (c1) Oversized models.json (> 5 MiB)
            big_dir = os.path.join(tmp, "dir_oversized")
            os.makedirs(big_dir, exist_ok=True)
            with open(os.path.join(big_dir, "models.json"), "wb") as f:
                f.write(b'{"providers":{}}' + b" " * (pi_driver.PI_MODELS_JSON_MAX_BYTES + 64))
            self.assertEqual(pi_driver.load_pi_model_catalog(env={"HOME": tmp, "PI_CODING_AGENT_DIR": big_dir}), {"providers": []})

            # (c2) Truncated JSON, bad UTF-8, non-dict schemas
            bad_payloads = [
                b'{"providers": {"relay-a": {"apiKey": "MOCK_TRUNC_SECRET_1", "models": [',
                b"\xff\xfe\xfd",
                b'["not-a-dict"]',
                b'{"providers": []}',
                b'{"providers": {"relay-a": {"models": "bad"}}}',
                b'{"providers": {"relay-a": "not-a-dict"}}',
            ]
            for idx, raw_bytes in enumerate(bad_payloads):
                bdir = os.path.join(tmp, f"bad_json_{idx}")
                os.makedirs(bdir, exist_ok=True)
                with open(os.path.join(bdir, "models.json"), "wb") as f:
                    f.write(raw_bytes)
                self.assertEqual(pi_driver.load_pi_model_catalog(env={"HOME": tmp, "PI_CODING_AGENT_DIR": bdir}), {"providers": []})

            # Bridge warmup & /model rendering degrade cleanly with broken catalog
            broken_dir = os.path.join(tmp, "bad_json_0")
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_AGENT_DRIVER": "pi", "PI_CODING_AGENT_DIR": broken_dir})
            with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi", "PI_CODING_AGENT_DIR": broken_dir}):
                bridge._warmup_models_cache()
                txt, kb = bridge._render_model_panel("111")
                self.assertIn("no Pi models available", txt)
                self.assertTrue(self._collect_callbacks(kb))

    def test_c3_rbac_readonly_guest_cannot_mutate_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "relay-alpha": {"models": [{"id": "m1"}, {"id": "m2"}]},
                        "relay-beta": {"models": [{"id": "m3"}]},
                    }
                },
            )
            extra = {
                "AGY_AGENT_DRIVER": "pi",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_ALLOWED_CHATS": "-100999,100",
                "AGY_TG_ADMIN_USERS": "100",
                "AGY_TG_READONLY_USERS": "200",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            with mock.patch.dict(os.environ, extra):
                skey = bridge.scope_key_for(-100999, None)
                bridge.update_scope_state(skey, model="relay-alpha/m2")
                ptok = bridge._pi_provider_cb_token("relay-alpha")
                mtok = bridge._model_callback_data("relay-alpha/m1")

                tg_calls = []

                def fake_tg(method, **kwargs):
                    tg_calls.append((method, kwargs))
                    return {"ok": True, "result": {}}

                with mock.patch.object(bridge, "tg", side_effect=fake_tg):
                    with mock.patch.object(
                        bridge, "_apply_scope_model_change", side_effect=AssertionError("readonly must never mutate")
                    ):
                        # Read-only mp:* browsing works
                        for mp_cb in ("mp:home", "mp:home:0", f"mp:p:{ptok}:0"):
                            bridge.handle_callback(
                                {
                                    "id": "cb-ro-ok",
                                    "from": {"id": 200},
                                    "message": {"chat": {"id": -100999}, "message_id": 77},
                                    "data": mp_cb,
                                }
                            )
                        # Forged mp:* payloads remain 100% read-only with 0 state mutation
                        for forged_mp in (
                            "mp:set:relay-alpha/m1",
                            f"mp:{mtok}",
                            "mp:default",
                            "mp:p:notfound:0",
                        ):
                            bridge.handle_callback(
                                {
                                    "id": "cb-ro-forged-mp",
                                    "from": {"id": 200},
                                    "message": {"chat": {"id": -100999}, "message_id": 77},
                                    "data": forged_mp,
                                }
                            )
                        # Write callbacks ms:*, model:* are blocked by RBAC
                        for forbidden_cb in (mtok, "model:default", "model:follow", "model:relay-alpha/m1"):
                            tg_calls.clear()
                            bridge.handle_callback(
                                {
                                    "id": "cb-ro-deny",
                                    "from": {"id": 200},
                                    "message": {"chat": {"id": -100999}, "message_id": 77},
                                    "data": forbidden_cb,
                                }
                            )
                            self.assertTrue(
                                any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls),
                                f"Expected RBAC alert denial for readonly callback {forbidden_cb!r}",
                            )

                self.assertEqual(bridge.get_scope_state(skey).get("model"), "relay-alpha/m2")

                # Parameterized /model <arg> commands are denied for readonly while bare /model is allowed
                import access_control  # noqa: E402

                self.assertTrue(access_control.is_command_allowed_for_role("readonly", "/model", "")[0])
                for cmd_arg in ("relay-alpha/m1", "default", "fallback m1", "relay-alpha", "search m1"):
                    self.assertFalse(
                        access_control.is_command_allowed_for_role("readonly", "/model", cmd_arg)[0],
                        f"Expected readonly denial for /model {cmd_arg!r}",
                    )

    def test_c4_callback_data_64b_limit_malformed_callbacks_and_html_escape(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            long_pid = "relay-超长中转站🚀-" + ("甲" * 64)
            long_mid = "team/org/v1/" + ("model-ultra-" + "x" * 130)
            xss_prov_name = '<script>alert(1)</script>&<b>Relay</b>'
            xss_model_name = '<img src=x onerror=1>&<b>Model</b>'

            providers_payload = {
                long_pid: {
                    "name": xss_prov_name,
                    "models": [
                        {"id": long_mid, "name": xss_model_name},
                        *[
                            {"id": f"team/org/v1/model-{i:02d}", "name": f"Model {i}"}
                            for i in range(15)
                        ],
                    ],
                }
            }
            # Add 18 more providers so home panel spans >1 page
            for idx in range(18):
                providers_payload[f"relay-extra-{idx:02d}"] = {
                    "name": f"Extra Relay {idx:02d}",
                    "models": [{"id": f"m-{idx:02d}"}],
                }
            self._write_pi_models_json(agent_dir, {"providers": providers_payload})

            extra = {
                "AGY_AGENT_DRIVER": "pi",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_ALLOWED_CHATS": "111",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            with mock.patch.dict(os.environ, extra):
                home_txt, home_kb = bridge._render_model_panel("111", page=9999)
                home0_txt, home0_kb = bridge._render_model_panel("111", page=0)
                prov_txt, prov_kb = bridge._render_model_panel("111", provider_id=long_pid, page=9999)
                prov0_txt, prov0_kb = bridge._render_model_panel("111", provider_id=long_pid, page=0)
                search_kw = "<script>alert(1)</script>&<b>"
                search_txt, search_kb = bridge._render_pi_model_search_panel("111", search_kw)

                # Every single callback_data across all rendered panels MUST be <= 64 UTF-8 bytes
                for kb in (home_kb, home0_kb, prov_kb, prov0_kb, search_kb):
                    cbs = self._collect_callbacks(kb)
                    self.assertTrue(cbs)
                    for cb in cbs:
                        self.assertLessEqual(
                            len(cb.encode("utf-8")),
                            64,
                            f"callback_data exceeded 64 UTF-8 bytes: {cb!r}",
                        )

                # HTML escaping verification
                self.assertNotIn("<script>alert(1)</script>", prov0_txt)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&lt;b&gt;Relay&lt;/b&gt;", prov0_txt)
                self.assertNotIn("<img src=x onerror=1>", prov0_txt)
                self.assertIn("&lt;img src=x onerror=1&gt;&amp;&lt;b&gt;Model&lt;/b&gt;", prov0_txt)
                self.assertNotIn("<script>alert(1)</script>", search_txt)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&lt;b&gt;", search_txt)
                self.assertTrue(home_txt)

                # Token recovery after in-memory map clear (restart simulation)
                ptok = bridge._pi_provider_cb_token(long_pid)
                long_slug = f"{long_pid}/{long_mid}"
                mtok = bridge._model_callback_data(long_slug)
                bridge._PI_PROVIDER_CB_MAP.clear()
                bridge._MODEL_CB_MAP.clear()

                tg_calls = []
                with mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1]):
                    # Rebuild provider token on demand
                    bridge.handle_callback(
                        {
                            "id": "cb-p-rebuild",
                            "from": {"id": 111},
                            "message": {"chat": {"id": 111}, "message_id": 10},
                            "data": f"mp:p:{ptok}:0",
                        }
                    )
                    edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                    self.assertTrue(edits)
                    self.assertIn(html_mod.escape(long_mid), edits[-1]["text"])

                    # Rebuild model token on demand and select long slashed model
                    tg_calls.clear()
                    bridge.handle_callback(
                        {
                            "id": "cb-m-rebuild",
                            "from": {"id": 111},
                            "message": {"chat": {"id": 111}, "message_id": 10},
                            "data": mtok,
                        }
                    )
                    self.assertEqual(bridge.get_scope_state("111").get("model"), long_slug)

                    # Malformed/expired callbacks degrade safely with zero crash and zero unintended mutation
                    for bad_mp in ("mp:p:notfound:0", f"mp:p:{ptok}:-5", f"mp:p:{ptok}:NaN"):
                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "cb-bad-mp",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 10},
                                "data": bad_mp,
                            }
                        )
                        self.assertTrue(any(m == "editMessageText" for m, _ in tg_calls))
                    self.assertEqual(bridge.get_scope_state("111").get("model"), long_slug)

                    tg_calls.clear()
                    bridge.handle_callback(
                        {
                            "id": "cb-bad-ms",
                            "from": {"id": 111},
                            "message": {"chat": {"id": 111}, "message_id": 10},
                            "data": "ms:000000000000",
                        }
                    )
                    self.assertTrue(
                        any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls)
                    )
                    self.assertEqual(bridge.get_scope_state("111").get("model"), long_slug)

    def test_c5_slashed_model_id_fidelity_and_zero_agy_gateway_crosstalk(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "relay_gw": {
                            "name": "Relay GW",
                            "models": [
                                {"id": "team/gpt-6.1-sol", "name": "GPT 6.1 Sol"},
                                {"id": "org/sub/claude-5", "name": "Claude 5"},
                            ],
                        },
                        "relay_beta": {
                            "name": "Relay Beta",
                            "models": [
                                {"id": "team/gpt-6.1-sol", "name": "Beta Sol"},
                            ],
                        },
                    }
                },
            )
            # Also plant a conflicting gateways.json with the same provider ID `relay_gw`
            gw_file = os.path.join(tmp, "gateways.json")
            with open(gw_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "gateways": [
                            {
                                "id": "relay_gw",
                                "name": "Legacy GW",
                                "base_url": "https://relay.example.invalid/v1",
                                "api_key": "MOCK_GW_KEY_001",
                                "enabled": True,
                                "models": ["team/gpt-6.1-sol"],
                            }
                        ]
                    },
                    f,
                )

            extra = {
                "AGY_AGENT_DRIVER": "pi",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_GATEWAYS_FILE": gw_file,
                "AGY_TG_ALLOWED_CHATS": "111",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            with mock.patch.dict(os.environ, extra):
                with (
                    mock.patch.object(
                        bridge, "agy_native_models", side_effect=AssertionError("agy_native_models forbidden in Pi mode")
                    ),
                    mock.patch.object(
                        bridge, "_get_gateways_map", side_effect=AssertionError("gateways.json forbidden in Pi mode")
                    ),
                    mock.patch.object(
                        bridge.gateway_adapter,
                        "load_gateways_config",
                        side_effect=AssertionError("load_gateways_config forbidden in Pi mode"),
                    ),
                ):
                    listed = bridge.agy_models()
                    self.assertIn(("relay_gw/team/gpt-6.1-sol", "[Relay GW] GPT 6.1 Sol"), listed)
                    self.assertIn(("relay_gw/org/sub/claude-5", "[Relay GW] Claude 5"), listed)

                    bridge._warmup_models_cache()

                    res = bridge._describe_model_provider("relay_gw/team/gpt-6.1-sol")
                    self.assertFalse(res.is_gateway)
                    self.assertIsNone(res.gateway_id)

                    sent_msgs = []
                    with mock.patch.object(
                        bridge,
                        "send",
                        side_effect=lambda cid, txt, **kw: (sent_msgs.append((txt, kw)), 1)[1],
                    ):
                        # Switch to multi-slash model via /model <provider>/<model_id>
                        bridge.cmd_model(111, "relay_gw/team/gpt-6.1-sol")
                        self.assertEqual(bridge.get_scope_state("111").get("model"), "relay_gw/team/gpt-6.1-sol")
                        self.assertTrue(sent_msgs)
                        self.assertIn("relay_gw/team/gpt-6.1-sol", sent_msgs[-1][0])
                        self.assertNotIn("[Gateway:", sent_msgs[-1][0])

                        # Exact active match (no cross-provider false positive)
                        self.assertTrue(
                            bridge._is_active_model_entry("relay_gw/team/gpt-6.1-sol", "relay_gw/team/gpt-6.1-sol")
                        )
                        self.assertFalse(
                            bridge._is_active_model_entry("relay_beta/team/gpt-6.1-sol", "relay_gw/team/gpt-6.1-sol")
                        )
                        self.assertFalse(
                            bridge._is_active_model_entry("team/gpt-6.1-sol", "relay_gw/team/gpt-6.1-sol")
                        )

                        # /model <provider> opens provider panel directly without mutating scope model
                        sent_msgs.clear()
                        bridge.cmd_model(111, "relay_gw")
                        self.assertEqual(bridge.get_scope_state("111").get("model"), "relay_gw/team/gpt-6.1-sol")
                        prov_txt, prov_kw = sent_msgs[-1]
                        self.assertIn("✓ <code>team/gpt-6.1-sol</code>", prov_txt)
                        self.assertIn("<code>org/sub/claude-5</code>", prov_txt)
                        self.assertNotIn("[gw:", prov_txt)
                        self.assertIn("mp:home", self._collect_callbacks(prov_kw["reply_markup"]))

                        # /model search <kw> and /model find <kw> match case-insensitively
                        sent_msgs.clear()
                        bridge.cmd_model(111, "search GPT-6.1")
                        search_txt, search_kw = sent_msgs[-1]
                        self.assertIn("relay_gw/team/gpt-6.1-sol", search_txt)
                        self.assertIn("relay_beta/team/gpt-6.1-sol", search_txt)
                        self.assertTrue(
                            any(cb.startswith("ms:") for cb in self._collect_callbacks(search_kw["reply_markup"]))
                        )

    def test_c6_cli_flag_and_scalar_injection_filtering(self):
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "--approve": {"models": [{"id": "m1"}]},
                        "-y": {"models": [{"id": "m1"}]},
                        "bad\nid": {"models": [{"id": "m1"}]},
                        "bad prov": {"models": [{"id": "m1"}]},
                        "prov/slash": {"models": [{"id": "m1"}]},
                        "prov..dot": {"models": [{"id": "m1"}]},
                        "prov\x00nul": {"models": [{"id": "m1"}]},
                        "relay-clean": {
                            "name": "Relay Clean",
                            "models": [
                                {"id": "--approve"},
                                {"id": "-y"},
                                {"id": "bad\nid"},
                                {"id": "bad model"},
                                {"id": "nul\x00id"},
                                {"id": "/leading-slash"},
                                {"id": "trailing-slash/"},
                                {"id": "empty//seg"},
                                {"id": "team/--yolo"},
                                {"id": "team/../escape"},
                                {"id": "team/good-model", "name": "Good Model"},
                            ],
                        },
                    }
                },
            )
            env = {"PI_CODING_AGENT_DIR": agent_dir, "HOME": tmp}
            models = pi_driver.list_pi_models(env=env)
            self.assertEqual(models, [("relay-clean/team/good-model", "[Relay Clean] Good Model")])

            extra = {
                "AGY_AGENT_DRIVER": "pi",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_ALLOWED_CHATS": "111",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            with mock.patch.dict(os.environ, extra):
                bridge.update_scope_state("111", model="relay-clean/team/good-model")
                sent_msgs = []
                with mock.patch.object(
                    bridge, "send", side_effect=lambda cid, txt, **kw: (sent_msgs.append(txt), 1)[1]
                ):
                    for bad_arg in (
                        "--approve",
                        "-y",
                        "relay-clean/--yolo",
                        "relay-clean/team/--yolo",
                        "bad model",
                        "bad\nid",
                        "relay-clean/nul\x00id",
                        "relay-clean/../escape",
                    ):
                        sent_msgs.clear()
                        bridge.cmd_model(111, bad_arg)
                        self.assertTrue(sent_msgs, f"Expected error reply for {bad_arg!r}")
                        self.assertIn("无效", sent_msgs[-1])
                        self.assertEqual(
                            bridge.get_scope_state("111").get("model"),
                            "relay-clean/team/good-model",
                            f"Scope state must not change on invalid input {bad_arg!r}",
                        )

                # Forged model:* callbacks with hostile flags are also rejected
                tg_calls = []
                with mock.patch.object(bridge, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1]):
                    for bad_cb in ("model:--approve", "model:relay-clean/--yolo"):
                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "cb-bad-model",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 10},
                                "data": bad_cb,
                            }
                        )
                        self.assertTrue(
                            any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls)
                        )
                        self.assertEqual(bridge.get_scope_state("111").get("model"), "relay-clean/team/good-model")

    def test_c7_agy_non_pi_zero_regression_and_agent_driver_short_flag_eq_symmetry(self):
        # (a) Non-Pi `agy` driver retains 100% existing /model behavior
        with tempfile.TemporaryDirectory() as tmp:
            gw_file = os.path.join(tmp, "gateways.json")
            with open(gw_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "gateways": [
                            {
                                "id": "gw_alpha",
                                "name": "GW Alpha",
                                "base_url": "https://relay.example.invalid/v1",
                                "api_key": "MOCK_GW_KEY_002",
                                "enabled": True,
                                "models": ["alpha-1"],
                            }
                        ]
                    },
                    f,
                )
            extra = {
                "AGY_AGENT_DRIVER": "agy",
                "AGY_TG_GATEWAYS_FILE": gw_file,
                "AGY_TG_ALLOWED_CHATS": "111",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            fake_native = [(f"native-model-{i:02d}", f"Native Model {i:02d}") for i in range(12)]
            with mock.patch.dict(os.environ, extra):
                self.assertFalse(bridge._is_pi_driver_active())
                with (
                    mock.patch.object(bridge, "agy_native_models", return_value=fake_native),
                    mock.patch.object(
                        bridge._gateway_runtime, "list_gateway_models", return_value=["alpha-1"]
                    ),
                ):
                    all_m = bridge.agy_models()
                    self.assertIn(("native-model-00", "Native Model 00"), all_m)
                    self.assertIn(("alpha-1", "[GW Alpha] alpha-1"), all_m)

                    txt0, kb0 = bridge._render_model_panel("111", page=0)
                    self.assertIn("<b>🤖 Models — 中转站分组</b>", txt0)
                    cbs0 = self._collect_callbacks(kb0)
                    nat_tok = bridge._pi_provider_cb_token("native")
                    gw_tok = bridge._pi_provider_cb_token("gw_alpha")
                    self.assertIn(f"mp:p:{nat_tok}:0", cbs0)
                    self.assertIn(f"mp:p:{gw_tok}:0", cbs0)

                    # Gateway detection and cmd_model [Gateway: ...] tag stay intact in agy mode
                    res = bridge._describe_model_provider("gw_alpha/alpha-1")
                    self.assertTrue(res.is_gateway)
                    self.assertEqual(res.gateway_id, "gw_alpha")

                    sent = []
                    with mock.patch.object(bridge, "send", side_effect=lambda cid, t, **kw: (sent.append(t), 1)[1]):
                        bridge.cmd_model(111, "gw_alpha/alpha-1")
                        self.assertIn("[Gateway: gw_alpha]", sent[-1])

                    # Provider drill-down pagination (`mp:p:<tok>:1`) and `ms:<12hex>` selection work cleanly in agy mode
                    tg_calls = []
                    with mock.patch.object(
                        bridge, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1]
                    ):
                        bridge.handle_callback(
                            {
                                "id": "cb-agy-p1",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 22},
                                "data": f"mp:p:{nat_tok}:1",
                            }
                        )
                        edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                        self.assertTrue(edits)
                        self.assertIn("Page 2/2", edits[-1]["text"])

                        ms_tok = bridge._model_callback_data("native-model-00")
                        bridge.handle_callback(
                            {
                                "id": "cb-agy-ms",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 22},
                                "data": ms_tok,
                            }
                        )
                        self.assertEqual(bridge.get_scope_state("111").get("model"), "native-model-00")

        # (b) agent_driver.enforce_readonly_cli_args `-t*`/`-s*` with `=` symmetry
        sec_readonly = agent_driver.build_session_security_context("auto", scope_key="111", readonly=True)
        sec_untrusted = agent_driver.build_session_security_context("safe", scope_key="111", untrusted=True)
        for sec in (sec_readonly, sec_untrusted):
            for base_cmd in (["/usr/local/bin/pi", "--mode", "rpc"], ["/usr/local/bin/codex", "exec"]):
                for bad_flag in (
                    "-tbash=1",
                    "-sdanger-full-access=1",
                    "-t=bash",
                    "-s=danger-full-access",
                ):
                    with self.assertRaises(ValueError, msg=f"Expected rejection for {bad_flag!r}"):
                        agent_driver.enforce_readonly_cli_args(base_cmd + [bad_flag], sec)
                # Safe readonly values still pass
                for ok_flag in ("-sread-only", "-s=read-only", "-tread,grep", "-t=read,grep"):
                    out = agent_driver.enforce_readonly_cli_args(base_cmd + [ok_flag], sec)
                    self.assertEqual(out[-1], ok_flag)

    def test_c8_catalog_exports_and_flat_module_boundary(self):
        for fn_name in (
            "resolve_pi_models_json_path",
            "load_pi_model_catalog",
            "list_pi_providers",
            "list_pi_models",
            "validate_pi_provider_id",
            "validate_pi_model_id",
            "validate_pi_model_slug",
        ):
            self.assertTrue(callable(getattr(pi_driver, fn_name, None)), f"Missing pi_driver.{fn_name}")

        # Verify bridge/pi_driver.py stays free of personal relay names or bridge circular imports
        src = (BRIDGE_DIR / "pi_driver.py").read_text(encoding="utf-8")
        tree = ast.parse(src, filename="bridge/pi_driver.py")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "bridge")
            elif isinstance(node, ast.ImportFrom):
                if node.module == "bridge":
                    self.assertNotIn("bridge", [a.name for a in node.names])


class TestWave18UnifiedModelAndTeamContract(unittest.TestCase):
    """Wave 1.8 Prod-Release contract tests for unified `/model` & `/team` two-level UI (C1, C2, C6, C7)."""

    @staticmethod
    def _collect_callbacks(kb):
        out = []
        for row in (kb or {}).get("inline_keyboard", []):
            for btn in row:
                if "callback_data" in btn:
                    out.append(btn["callback_data"])
        return out

    @staticmethod
    def _write_pi_models_json(agent_dir: str, payload: dict) -> str:
        os.makedirs(agent_dir, exist_ok=True)
        path = os.path.join(agent_dir, "models.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(payload, f)
        return path

    def test_w18_c1_rbac_readonly_blocks_all_mutations_in_agy_and_pi(self):
        """C1: readonly guest can browse `mp:*` (0 mutations even on forged payloads) & is blocked on `ms:*`/`model:*`/`team:tm*`/`/model <arg>`."""
        for drv in ("agy", "pi"):
            with self.subTest(driver=drv):
                with tempfile.TemporaryDirectory() as tmp:
                    agent_dir = os.path.join(tmp, "pi-agent")
                    self._write_pi_models_json(
                        agent_dir,
                        {
                            "providers": {
                                "relay_a": {
                                    "name": "Relay A",
                                    "models": [{"id": "m1"}, {"id": "m2"}],
                                }
                            }
                        },
                    )
                    gw_file = os.path.join(tmp, "gateways.json")
                    with open(gw_file, "w", encoding="utf-8") as f:
                        json.dump(
                            {
                                "gateways": [
                                    {
                                        "id": "gw_a",
                                        "name": "GW A",
                                        "base_url": "https://gwa.example.invalid/v1",
                                        "static_models_only": True,
                                        "models": ["m1", "m2"],
                                    }
                                ]
                            },
                            f,
                        )
                    extra = {
                        "AGY_AGENT_DRIVER": drv,
                        "PI_CODING_AGENT_DIR": agent_dir,
                        "AGY_TG_GATEWAYS_FILE": gw_file,
                        "AGY_TG_ALLOWED_CHATS": "-100999",
                        "AGY_TG_ADMIN_USERS": "111",
                        "AGY_TG_READONLY_USERS": "222",
                    }
                    bridge = _load_isolated_bridge(tmp, extra_env=extra)
                    initial_model = "relay_a/m1" if drv == "pi" else "gw_a/m1"
                    with mock.patch.dict(os.environ, extra):
                        bridge.BOT_META.update({"bot_id": 1001, "handle": "coord_bot", "resolved": True})
                        bridge.bot_bus.heartbeat_bot(
                            {
                                "handle": "worker_bot",
                                "pid": os.getpid(),
                                "role": "worker",
                                "driver": drv,
                                "dm_model": initial_model,
                            }
                        )
                        bridge.update_scope_state("-100999", model=initial_model)
                        fake_native = [("gemini-4-neon-high", "Gemini 4 Neon")]
                        pid = "relay_a" if drv == "pi" else "gw_a"
                        ptok = bridge._pi_provider_cb_token(pid)
                        mtok = bridge._model_callback_data(f"{pid}/m2")
                        mdig = bridge._model_cb_digest(f"{pid}/m2")
                        btok = bridge._team_bot_token("worker_bot")

                        tg_calls = []
                        sent = []
                        with (
                            mock.patch.object(bridge, "agy_native_models", return_value=fake_native),
                            mock.patch.object(
                                bridge,
                                "tg",
                                side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1],
                            ),
                            mock.patch.object(
                                bridge,
                                "send",
                                side_effect=lambda cid, txt, **kw: (sent.append((txt, kw)), 1)[1],
                            ),
                        ):
                            # 1. Read-only `mp:*` including forged payloads MUST NOT mutate state
                            for mp_cb in (
                                "mp:home",
                                "mp:home:0",
                                f"mp:p:{ptok}:0",
                                f"mp:set:{pid}/m2",
                                f"mp:{mtok}",
                                "mp:default",
                            ):
                                tg_calls.clear()
                                bridge.handle_callback(
                                    {
                                        "id": "cb-ro-mp",
                                        "from": {"id": 222},
                                        "message": {"chat": {"id": -100999}, "message_id": 50},
                                        "data": mp_cb,
                                    }
                                )
                                self.assertEqual(initial_model, bridge.get_scope_state("-100999").get("model"))

                            # 2. Mutating callbacks `ms:*`, `model:*`, `team:tm*` MUST be denied with show_alert=True
                            for deny_cb in (
                                mtok,
                                "model:default",
                                "model:follow",
                                f"team:tmh:{btok}:0",
                                f"team:tmp:{btok}:{ptok}:0",
                                f"team:tms:{btok}:{mdig}",
                                f"team:tmd:{btok}",
                                f"team:tmf:{btok}",
                            ):
                                tg_calls.clear()
                                bridge.handle_callback(
                                    {
                                        "id": "cb-ro-deny",
                                        "from": {"id": 222},
                                        "message": {"chat": {"id": -100999}, "message_id": 50},
                                        "data": deny_cb,
                                    }
                                )
                                self.assertTrue(
                                    any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls),
                                    f"Expected RBAC alert for {deny_cb!r} in driver={drv}",
                                )
                                self.assertEqual(initial_model, bridge.get_scope_state("-100999").get("model"))
                                cfg_w = bridge.bot_bus.resolve_bot_config("worker_bot")
                                self.assertEqual(bridge.bot_bus.MODEL_MODE_DEFAULT, cfg_w["model_mode"])

                            # 3. `/model <arg>` blocked for readonly while bare `/model` is allowed
                            for blocked_cmd in (
                                f"/model {pid}/m2",
                                "/model default",
                                "/model search m2",
                                "/model refresh",
                            ):
                                sent.clear()
                                bridge.handle_message(
                                    {
                                        "chat": {"id": -100999, "type": "supergroup"},
                                        "from": {"id": 222},
                                        "message_id": 60,
                                        "text": blocked_cmd,
                                    }
                                )
                                self.assertEqual(initial_model, bridge.get_scope_state("-100999").get("model"))
                                self.assertTrue(any("权限不足" in txt for txt, _ in sent))

                            sent.clear()
                            bridge.handle_message(
                                {
                                    "chat": {"id": -100999, "type": "supergroup"},
                                    "from": {"id": 222},
                                    "message_id": 61,
                                    "text": "/model",
                                }
                            )
                            self.assertTrue(any("Models" in txt for txt, _ in sent))

    def test_w18_c2_pi_mode_zero_agy_crosstalk_under_unified_ui(self):
        """C2: Pi mode makes 0 calls to `agy_native_models`, `_get_gateways_map`, `load_gateways_config` across all unified paths."""
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "pi_relay": {
                            "name": "Pi Relay",
                            "models": [{"id": "team/gpt-6.1-sol"}, {"id": "claude-5"}],
                        }
                    }
                },
            )
            extra = {
                "AGY_AGENT_DRIVER": "pi",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_ALLOWED_CHATS": "111",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            with mock.patch.dict(os.environ, extra):
                with (
                    mock.patch.object(
                        bridge, "agy_native_models", side_effect=AssertionError("agy_native_models forbidden in Pi mode")
                    ),
                    mock.patch.object(
                        bridge, "_get_gateways_map", side_effect=AssertionError("_get_gateways_map forbidden in Pi mode")
                    ),
                    mock.patch.object(
                        bridge.gateway_adapter,
                        "load_gateways_config",
                        side_effect=AssertionError("load_gateways_config forbidden in Pi mode"),
                    ),
                ):
                    txt_h, kb_h = bridge._render_model_panel("111", page=0)
                    self.assertIn("Pi Models", txt_h)
                    ptok = bridge._pi_provider_cb_token("pi_relay")
                    mtok = bridge._model_callback_data("pi_relay/team/gpt-6.1-sol")
                    bridge._PI_PROVIDER_CB_MAP.clear()
                    bridge._MODEL_CB_MAP.clear()
                    with (
                        mock.patch.object(bridge, "send", return_value=1),
                        mock.patch.object(bridge, "tg", return_value={"ok": True}),
                    ):
                        bridge.cmd_model(111, "refresh")
                        bridge.cmd_model(111, "search gpt")
                        bridge.handle_callback(
                            {
                                "id": "c2-p",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 1},
                                "data": f"mp:p:{ptok}:0",
                            }
                        )
                        bridge.handle_callback(
                            {
                                "id": "c2-m",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 1},
                                "data": mtok,
                            }
                        )
                    self.assertEqual("pi_relay/team/gpt-6.1-sol", bridge.get_scope_state("111").get("model"))

    def test_w18_c6_agy_two_level_ui_64b_html_escape_legacy_compat_and_restart_recovery(self):
        """C6: `agy` two-level UI with >16 gateways, >10 models, HTML-special names, >130-char slashed IDs, 3-format active highlight, stay-on-page, restart recovery."""
        with tempfile.TemporaryDirectory() as tmp:
            long_mid = "org/sub/team/" + ("x" * 125) + "-v1"
            self.assertGreater(len(long_mid), 130)
            special_name = "<script>alert(1)</script>&<b>Relay</b>"

            gateways_list = [
                {
                    "id": "gw_special",
                    "name": special_name,
                    "base_url": "https://special.example.invalid/v1",
                    "static_models_only": True,
                    "models": [f"m-{i:02d}" for i in range(11)] + [long_mid],
                }
            ]
            for idx in range(1, 18):
                gateways_list.append(
                    {
                        "id": f"gw_{idx:02d}",
                        "name": f"Relay {idx:02d}",
                        "base_url": f"https://r{idx:02d}.example.invalid/v1",
                        "static_models_only": True,
                        "models": [f"r{idx:02d}-m1"],
                    }
                )
            gw_file = os.path.join(tmp, "gateways.json")
            with open(gw_file, "w", encoding="utf-8") as f:
                json.dump({"gateways": gateways_list}, f)

            extra = {
                "AGY_AGENT_DRIVER": "agy",
                "AGY_TG_GATEWAYS_FILE": gw_file,
                "AGY_TG_ALLOWED_CHATS": "111",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            fake_native = [("gemini-4-neon-high", "Gemini 4 Neon <High>"), ("claude-opus-5-5-high", "Claude Opus 5.5")]

            with mock.patch.dict(os.environ, extra):
                with mock.patch.object(bridge, "agy_native_models", return_value=fake_native):
                    # 1. Home panel page 0 & page 1 (>16 groups: native + 18 gateways = 19 groups)
                    h0_txt, h0_kb = bridge._render_model_panel("111", page=0)
                    h1_txt, h1_kb = bridge._render_model_panel("111", page=1)
                    self.assertIn("Page 1/2", h0_txt)
                    self.assertIn("Page 2/2", h1_txt)
                    self.assertIn("mp:home:1", self._collect_callbacks(h0_kb))
                    self.assertIn("mp:home:0", self._collect_callbacks(h1_kb))
                    # Group 1 is `⚡ Antigravity 原生 (2)`
                    first_btn_text = h0_kb["inline_keyboard"][0][0]["text"]
                    self.assertIn("⚡ Antigravity 原生 (2)", first_btn_text)

                    # 2. Provider detail page 0 & page 1 (12 models -> 2 pages) & search panel
                    p0_txt, p0_kb = bridge._render_model_panel("111", provider_id="gw_special", page=0)
                    p1_txt, p1_kb = bridge._render_model_panel("111", provider_id="gw_special", page=1)
                    s_txt, s_kb = bridge._render_model_search_panel("111", "<script>&Relay")

                    # Verify ALL callback_data <= 64 UTF-8 bytes
                    for kb in (h0_kb, h1_kb, p0_kb, p1_kb, s_kb):
                        cbs = self._collect_callbacks(kb)
                        self.assertTrue(cbs)
                        for cb in cbs:
                            self.assertLessEqual(len(cb.encode("utf-8")), 64, f"Exceeded 64B: {cb!r}")

                    # Verify HTML escaping
                    self.assertNotIn("<script>alert(1)</script>", p0_txt)
                    self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;&amp;&lt;b&gt;Relay&lt;/b&gt;", p0_txt)
                    self.assertIn("mp:home", self._collect_callbacks(p1_kb))
                    self.assertNotIn("<script>&Relay", s_txt)

                    # 3. Three legacy formats recognized equivalently by `_is_active_model_entry`
                    self.assertTrue(bridge._is_active_model_entry("gw_special/m-00", "gw:gw_special:m-00"))
                    self.assertTrue(bridge._is_active_model_entry("gw_special/m-00", "gw_special/m-00"))
                    self.assertTrue(bridge._is_active_model_entry("gw_special/m-00", "m-00"))
                    self.assertTrue(bridge._is_active_model_entry("gemini-4-neon-high", "native/gemini-4-neon-high"))
                    self.assertFalse(bridge._is_active_model_entry("gw_01/r01-m1", "gw:gw_special:m-00"))

                    # 4. Restart simulation: clear `_MODEL_CB_MAP` and `_PI_PROVIDER_CB_MAP`, click page 1 model -> stays on page 1 with ✓
                    ptok = bridge._pi_provider_cb_token("gw_special")
                    long_slug = f"gw_special/{long_mid}"
                    mtok = bridge._model_callback_data(long_slug)
                    bridge._MODEL_CB_MAP.clear()
                    bridge._PI_PROVIDER_CB_MAP.clear()

                    tg_calls = []
                    with mock.patch.object(
                        bridge, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1]
                    ):
                        bridge.handle_callback(
                            {
                                "id": "c6-prov",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 70},
                                "data": f"mp:p:{ptok}:1",
                            }
                        )
                        edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                        self.assertTrue(edits)
                        self.assertIn("Page 2/2", edits[-1]["text"])
                        self.assertIn(html_mod.escape(long_mid), edits[-1]["text"])

                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "c6-sel",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 70},
                                "data": mtok,
                            }
                        )
                        self.assertEqual(long_slug, bridge.get_scope_state("111").get("model"))
                        edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                        self.assertTrue(edits)
                        # Stayed on provider gw_special page 2/2 with ✓ mark!
                        self.assertIn("Page 2/2", edits[-1]["text"])
                        self.assertIn(f"✓ <code>{html_mod.escape(long_mid)}</code>", edits[-1]["text"])

                        # Malformed callbacks degrade safely without crash or mutation
                        for bad_mp in ("mp:p:notfound:0", f"mp:p:{ptok}:-3", f"mp:p:{ptok}:NaN"):
                            tg_calls.clear()
                            bridge.handle_callback(
                                {
                                    "id": "c6-bad",
                                    "from": {"id": 111},
                                    "message": {"chat": {"id": 111}, "message_id": 70},
                                    "data": bad_mp,
                                }
                            )
                            self.assertTrue(any(m == "editMessageText" for m, _ in tg_calls))
                        self.assertEqual(long_slug, bridge.get_scope_state("111").get("model"))

                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "c6-bad-ms",
                                "from": {"id": 111},
                                "message": {"chat": {"id": 111}, "message_id": 70},
                                "data": "ms:000000000000",
                            }
                        )
                        self.assertTrue(any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls))
                        self.assertEqual(long_slug, bridge.get_scope_state("111").get("model"))

                    # 5. Unified commands in agy mode: `/model <provider>`, `/model search <kw>`, `/model refresh`
                    sent = []
                    with mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: (sent.append((txt, kw)), 1)[1]):
                        bridge.cmd_model(111, "gw_special")
                        self.assertIn("models", sent[-1][0])
                        self.assertEqual(long_slug, bridge.get_scope_state("111").get("model"))

                        bridge.cmd_model(111, "search r01-m1")
                        self.assertIn("gw_01/r01-m1", sent[-1][0])

                        bridge.cmd_model(111, "refresh")
                        self.assertIn("Models — 中转站分组", sent[-1][0])

    def test_w18_c7_team_cross_driver_two_level_panel_restart_recovery_and_isolation(self):
        """C7: `agy` coordinator operates `/team` two-level model panels for `pi` and `agy` bots, restart recovery, 64B, isolation."""
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "pi_alpha": {
                            "name": "Pi Alpha",
                            "models": [{"id": f"pi-m-{i:02d}"} for i in range(12)],
                        },
                        "pi_beta": {
                            "name": "Pi Beta",
                            "models": [{"id": "org/sub/pi-long-model"}],
                        },
                    }
                },
            )
            gw_file = os.path.join(tmp, "gateways.json")
            with open(gw_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "gateways": [
                            {
                                "id": "agy_gw",
                                "name": "AGY GW",
                                "base_url": "https://agygw.example.invalid/v1",
                                "static_models_only": True,
                                "models": ["gw-m1", "gw-m2"],
                            }
                        ]
                    },
                    f,
                )

            extra = {
                "AGY_AGENT_DRIVER": "agy",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_GATEWAYS_FILE": gw_file,
                "AGY_BOT_BUS_ROLE": "coordinator",
                "AGY_TG_ALLOWED_CHATS": "-100888",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            fake_native = [("gemini-4-neon-high", "Gemini 4 Neon")]

            with mock.patch.dict(os.environ, extra):
                bridge.BOT_META.update({"bot_id": 100, "handle": "bot_one", "resolved": True})
                bridge._publish_bot_heartbeat()
                bridge.bot_bus.heartbeat_bot(
                    {
                        "handle": "bot_two",
                        "pid": os.getpid(),
                        "role": "worker",
                        "allowed_chats": [-100888],
                        "driver": "pi",
                        "dm_model": "pi_alpha/pi-m-00",
                    }
                )
                bridge.bot_bus.heartbeat_bot(
                    {
                        "handle": "worker_agy_bot",
                        "pid": os.getpid(),
                        "role": "worker",
                        "allowed_chats": [-100888],
                        "driver": "agy",
                        "dm_model": "gemini-4-neon-high",
                    }
                )

                # Verify heartbeat & bot_bus._merge_bot_view propagate `driver`
                roster_by_h = {b["handle"]: b for b in bridge.bot_bus.list_roster(include_offline=True)}
                self.assertEqual("agy", roster_by_h["bot_one"]["driver"])
                self.assertEqual("pi", roster_by_h["bot_two"]["driver"])
                self.assertEqual("agy", roster_by_h["worker_agy_bot"]["driver"])

                # Heartbeat-only local targets remain writable when enrolled in this chat.
                selection = bridge._team_panel_selection(-100888, None, {"id": 111})
                self.assertIn("bot_two", selection.members)

                with mock.patch.object(bridge, "agy_native_models", return_value=fake_native):
                    # 1. Open Level 1 home for Pi bot vs AGY bot from AGY coordinator
                    pi_h_txt, pi_h_kb = bridge.build_team_model_panel("bot_two", page=0)
                    agy_h_txt, agy_h_kb = bridge.build_team_model_panel("worker_agy_bot", page=0)
                    self.assertIn("[Pi]", pi_h_txt)
                    self.assertIn("[AGY]", agy_h_txt)
                    pi_h_cbs = self._collect_callbacks(pi_h_kb)
                    agy_h_cbs = self._collect_callbacks(agy_h_kb)

                    btok_pi = bridge._team_bot_token("bot_two")
                    btok_agy = bridge._team_bot_token("worker_agy_bot")
                    ptok_pi_alpha = bridge._pi_provider_cb_token("pi_alpha")
                    ptok_agy_gw = bridge._pi_provider_cb_token("agy_gw")
                    self.assertIn(f"team:tmp:{btok_pi}:{ptok_pi_alpha}:0", pi_h_cbs)
                    self.assertIn(f"team:tmp:{btok_agy}:{ptok_agy_gw}:0", agy_h_cbs)
                    for cb in pi_h_cbs + agy_h_cbs:
                        self.assertLessEqual(len(cb.encode("utf-8")), 64, f"Exceeded 64B: {cb!r}")

                    # 2. Level 2 provider page 1 for Pi bot + restart recovery (clear ALL callback maps!)
                    pi_p1_txt, pi_p1_kb = bridge.build_team_model_panel(
                        "bot_two", provider_id="pi_alpha", page=1
                    )
                    self.assertIn("Page 2/2", pi_p1_txt)
                    pi_p1_cbs = self._collect_callbacks(pi_p1_kb)
                    self.assertIn(f"team:tmh:{btok_pi}:0", pi_p1_cbs)
                    for cb in pi_p1_cbs:
                        self.assertLessEqual(len(cb.encode("utf-8")), 64, f"Exceeded 64B: {cb!r}")

                    mdig_pi11 = bridge._model_cb_digest("pi_alpha/pi-m-11")
                    target_tms_cb = f"team:tms:{btok_pi}:{mdig_pi11}"
                    self.assertIn(target_tms_cb, pi_p1_cbs)

                    # Simulate coordinator restart: wipe ALL in-memory token maps
                    bridge._MODEL_CB_MAP.clear()
                    bridge._PI_PROVIDER_CB_MAP.clear()
                    bridge._TEAM_BOT_CB_MAP.clear()

                    tg_calls = []
                    with mock.patch.object(
                        bridge, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1]
                    ):
                        # Open provider page via callback after map wipe
                        bridge.handle_callback(
                            {
                                "id": "c7-tmp",
                                "from": {"id": 111},
                                "message": {"chat": {"id": -100888}, "message_id": 90},
                                "data": f"team:tmp:{btok_pi}:{ptok_pi_alpha}:1",
                            }
                        )
                        edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                        self.assertTrue(edits)
                        self.assertIn("Page 2/2", edits[-1]["text"])

                        # Select Pi model after map wipe -> updates ONLY bot_two & stays on page 2/2!
                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "c7-tms",
                                "from": {"id": 111},
                                "message": {"chat": {"id": -100888}, "message_id": 90},
                                "data": target_tms_cb,
                            }
                        )
                        _c7_grp = -100000 - 888
                        cfg_pi = bridge.bot_bus.resolve_bot_config("bot_two", chat_id=_c7_grp)
                        cfg_agy = bridge.bot_bus.resolve_bot_config("worker_agy_bot", chat_id=_c7_grp)
                        self.assertEqual(bridge.bot_bus.MODEL_MODE_CUSTOM, cfg_pi["model_mode"])
                        self.assertEqual("pi_alpha/pi-m-11", cfg_pi["configured_model"])
                        # Cross-bot isolation: worker_agy_bot untouched!
                        self.assertEqual(bridge.bot_bus.MODEL_MODE_DEFAULT, cfg_agy["model_mode"])
                        self.assertEqual("", cfg_agy["configured_model"])

                        edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                        self.assertTrue(edits)
                        self.assertIn("Page 2/2", edits[-1]["text"])
                        self.assertIn("✓ <code>pi-m-11</code>", edits[-1]["text"])

                        # Back to home via `team:tmh:<btok>:0`, then Follow DM & Default
                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "c7-tmh",
                                "from": {"id": 111},
                                "message": {"chat": {"id": -100888}, "message_id": 90},
                                "data": f"team:tmh:{btok_pi}:0",
                            }
                        )
                        edits = [kw for m, kw in tg_calls if m == "editMessageText"]
                        self.assertTrue(edits)
                        home_btn_texts = [
                            btn["text"]
                            for row in edits[-1]["reply_markup"]["inline_keyboard"]
                            for btn in row
                        ]
                        self.assertTrue(any("✓ 📡 Pi Alpha (12)" in t for t in home_btn_texts))

                        bridge.handle_callback(
                            {
                                "id": "c7-tmf",
                                "from": {"id": 111},
                                "message": {"chat": {"id": -100888}, "message_id": 90},
                                "data": f"team:tmf:{btok_pi}",
                            }
                        )
                        self.assertEqual(
                            bridge.bot_bus.MODEL_MODE_FOLLOW,
                            bridge.bot_bus.resolve_bot_config("bot_two", chat_id=_c7_grp)["model_mode"],
                        )

                        bridge.handle_callback(
                            {
                                "id": "c7-tmd",
                                "from": {"id": 111},
                                "message": {"chat": {"id": -100888}, "message_id": 90},
                                "data": f"team:tmd:{btok_pi}",
                            }
                        )
                        self.assertEqual(
                            bridge.bot_bus.MODEL_MODE_DEFAULT,
                            bridge.bot_bus.resolve_bot_config("bot_two", chat_id=_c7_grp)["model_mode"],
                        )

                    # 3. `/team model @bot_two <slug>` validates Pi slug & sets model cleanly
                    sent = []
                    _admin = {"id": 111, "is_bot": False}
                    with mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: (sent.append(txt), 1)[1]):
                        bridge.cmd_team(-100888, "model @bot_two --approve", from_user=_admin)
                        self.assertIn("无效的 Pi 模型名", sent[-1])
                        self.assertEqual(
                            bridge.bot_bus.MODEL_MODE_DEFAULT,
                            bridge.bot_bus.resolve_bot_config("bot_two", chat_id=_c7_grp)["model_mode"],
                        )

                        bridge.cmd_team(-100888, "model @bot_two pi_beta/org/sub/pi-long-model", from_user=_admin)
                        cfg_pi2 = bridge.bot_bus.resolve_bot_config("bot_two", chat_id=_c7_grp)
                        self.assertEqual("pi_beta/org/sub/pi-long-model", cfg_pi2["configured_model"])
                        self.assertEqual(
                            bridge.bot_bus.MODEL_MODE_DEFAULT,
                            bridge.bot_bus.resolve_bot_config("worker_agy_bot", chat_id=_c7_grp)["model_mode"],
                        )

    def test_w18_r2_c7_team_hot_cache_cross_driver_token_isolation(self):
        """R2-C7 (Hardening #1): Hot-cached AGY model tokens MUST fail-closed on Pi `/team` `team:tms:` callbacks."""
        with tempfile.TemporaryDirectory() as tmp:
            agent_dir = os.path.join(tmp, "pi-agent")
            self._write_pi_models_json(
                agent_dir,
                {
                    "providers": {
                        "pi_alpha": {
                            "name": "Pi Alpha",
                            "models": [{"id": "pi-m-01"}],
                        },
                    }
                },
            )
            gw_file = os.path.join(tmp, "gateways.json")
            with open(gw_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "gateways": [
                            {
                                "id": "cpa",
                                "name": "CPA GW",
                                "base_url": "https://cpa.example.invalid/v1",
                                "static_models_only": True,
                                "models": ["foo"],
                            }
                        ]
                    },
                    f,
                )

            extra = {
                "AGY_AGENT_DRIVER": "agy",
                "PI_CODING_AGENT_DIR": agent_dir,
                "AGY_TG_GATEWAYS_FILE": gw_file,
                "AGY_BOT_BUS_ROLE": "coordinator",
                "AGY_TG_ALLOWED_CHATS": "-100888",
                "AGY_TG_ADMIN_USERS": "111",
            }
            bridge = _load_isolated_bridge(tmp, extra_env=extra)
            fake_native = [("gemini-4-neon-high", "Gemini 4 Neon")]

            with mock.patch.dict(os.environ, extra):
                bridge.BOT_META.update({"bot_id": 100, "handle": "coord_agy", "resolved": True})
                bridge._publish_bot_heartbeat()
                bridge.bot_bus.heartbeat_bot(
                    {
                        "handle": "pi_worker",
                        "pid": os.getpid(),
                        "role": "worker",
                        "allowed_chats": [-100888],
                        "driver": "pi",
                        "dm_model": "pi_alpha/pi-m-01",
                    }
                )
                bridge.bot_bus.heartbeat_bot(
                    {
                        "handle": "agy_worker",
                        "pid": os.getpid(),
                        "role": "worker",
                        "allowed_chats": [-100888],
                        "driver": "agy",
                        "dm_model": "gemini-4-neon-high",
                    }
                )

                # Heartbeat-only local targets remain writable when enrolled in this chat.
                selection = bridge._team_panel_selection(-100888, None, {"id": 111})
                self.assertIn("pi_worker", selection.members)

                with mock.patch.object(bridge, "agy_native_models", return_value=fake_native):
                    # Warm hot cache with AGY tokens (`gw:cpa:foo`, `cpa/foo`, `gemini-4-neon-high`)
                    bridge.build_team_model_panel("agy_worker", provider_id="cpa", page=0)
                    bridge.build_team_model_panel("agy_worker", provider_id="native", page=0)
                    agy_dig_gw_ref = bridge._model_cb_digest("gw:cpa:foo", driver="agy")
                    agy_dig_slash = bridge._model_cb_digest("cpa/foo", driver="agy")
                    agy_dig_native = bridge._model_cb_digest("gemini-4-neon-high", driver="agy")
                    btok_pi = bridge._team_bot_token("pi_worker")

                    # Hot-cache driver isolation: Pi token resolver MUST NOT hit AGY bucket
                    for mdig in (agy_dig_gw_ref, agy_dig_slash, agy_dig_native):
                        self.assertIsNone(bridge._resolve_model_cb_token(mdig, driver="pi"))

                    # Replay AGY model digests against Pi target bot -> MUST fail-closed & never mutate pi_worker
                    tg_calls = []
                    with mock.patch.object(
                        bridge, "tg", side_effect=lambda m, **kw: (tg_calls.append((m, kw)), {"ok": True})[1]
                    ):
                        for mdig in (agy_dig_gw_ref, agy_dig_slash, agy_dig_native):
                            tg_calls.clear()
                            bridge.handle_callback(
                                {
                                    "id": f"c7-hot-{mdig}",
                                    "from": {"id": 111},
                                    "message": {"chat": {"id": -100888}, "message_id": 91},
                                    "data": f"team:tms:{btok_pi}:{mdig}",
                                }
                            )
                            self.assertTrue(
                                any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls),
                                f"Expected fail-closed alert for AGY digest {mdig!r} on Pi bot",
                            )
                            cfg_pi = bridge.bot_bus.resolve_bot_config("pi_worker")
                            self.assertEqual(bridge.bot_bus.MODEL_MODE_DEFAULT, cfg_pi["model_mode"])
                            self.assertEqual("", cfg_pi["configured_model"])

                        # Defense-in-depth: even if an uncataloged/gw: slug were forced into Pi bucket, catalog check blocks it
                        poison_gw_dig = bridge._model_cb_digest("gw:cpa:foo", driver="pi")
                        poison_uncat_dig = bridge._model_cb_digest("unknown_prov/ghost-model", driver="pi")
                        for mdig in (poison_gw_dig, poison_uncat_dig):
                            tg_calls.clear()
                            bridge.handle_callback(
                                {
                                    "id": f"c7-poison-{mdig}",
                                    "from": {"id": 111},
                                    "message": {"chat": {"id": -100888}, "message_id": 91},
                                    "data": f"team:tms:{btok_pi}:{mdig}",
                                }
                            )
                            self.assertTrue(
                                any(m == "answerCallbackQuery" and kw.get("show_alert") for m, kw in tg_calls)
                            )
                            cfg_pi = bridge.bot_bus.resolve_bot_config("pi_worker")
                            self.assertEqual(bridge.bot_bus.MODEL_MODE_DEFAULT, cfg_pi["model_mode"])
                            self.assertEqual("", cfg_pi["configured_model"])

                        # Valid Pi model digest still succeeds cleanly
                        pi_dig = bridge._model_cb_digest("pi_alpha/pi-m-01", driver="pi")
                        tg_calls.clear()
                        bridge.handle_callback(
                            {
                                "id": "c7-pi-ok",
                                "from": {"id": 111},
                                "message": {"chat": {"id": -100888}, "message_id": 91},
                                "data": f"team:tms:{btok_pi}:{pi_dig}",
                            }
                        )
                        _c7_r2_grp = -100000 - 888
                        cfg_pi_ok = bridge.bot_bus.resolve_bot_config("pi_worker", chat_id=_c7_r2_grp)
                        self.assertEqual(bridge.bot_bus.MODEL_MODE_CUSTOM, cfg_pi_ok["model_mode"])
                        self.assertEqual("pi_alpha/pi-m-01", cfg_pi_ok["configured_model"])


class TestPiDriverOneShotBP1ToBP6(unittest.TestCase):
    """BP1/BP3/BP4/BP5 contract verification for `PiDriver` / `PiSession` under `run_one_shot_session`."""

    def test_bp1_pi_session_receives_full_security_context_and_env_at_spawn_time(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_bp1",
                (
                    "import json, sys\n"
                    "for line in sys.stdin.buffer:\n"
                    "    req = json.loads(line.decode('utf-8'))\n"
                    "    if req.get('type') == 'get_state':\n"
                    "        sys.stdout.buffer.write(json.dumps({'id': req.get('id'), 'type': 'response', 'command': 'get_state', 'success': True, 'data': {'sessionId': 'pi-bp1'}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.flush()\n"
                    "    elif req.get('type') == 'prompt':\n"
                    "        sys.stdout.buffer.write(json.dumps({'id': req.get('id'), 'type': 'response', 'command': 'prompt', 'success': True}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'agent_settled'}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.flush()\n"
                ),
            )
            fake_host = types.SimpleNamespace(
                WORKDIR=tmp,
                HOME=tmp,
                BOT_OUTBOX_DIR=os.path.join(tmp, "outbox"),
                BOT_INSTANCE_ID="inst-pi-bp1",
                _desired_bus_enable=lambda _sk: True,
                _current_bot_role=lambda: "worker",
                _current_bot_handle=lambda: "pi_bot",
                parse_scope_key=lambda sk: (-1009, 7) if sk == "-1009:7" else (0, None),
            )
            spawn_records: list[dict] = []
            orig_spawn = pi_driver.PiDriver.spawn_session

            def _wrapped_spawn(drv_self, *args, **kwargs):
                sess = orig_spawn(drv_self, *args, **kwargs)
                spawn_records.append(
                    {
                        "mode": sess.mode,
                        "readonly": sess.readonly,
                        "untrusted": sess.untrusted,
                        "trust_level": sess.trust_level,
                        "team_id": sess.team_id,
                        "agent_origin": sess.agent_origin,
                        "scope_key": sess.scope_key,
                        "bus_enable": sess.bus_enable,
                        "bus_role": sess.bus_role,
                        "sec_ctx": sess.security_context,
                        "cmd": list(sess._last_cmd),
                        "env": dict(sess._last_env),
                    }
                )
                return sess

            _wrapped_spawn.__signature__ = __import__("inspect").signature(orig_spawn)  # type: ignore[attr-defined]

            reg = agent_driver.DriverRegistry(register_builtin=False)
            pi_driver.register_pi_driver(reg)

            with (
                mock.patch.object(pi_driver, "_default_pi_allowed_bins", return_value=(fake_pi,)),
                mock.patch.dict(os.environ, {"AGY_PI_BIN": fake_pi, "PI_MODEL": ""}),
                mock.patch.object(pi_driver.PiDriver, "spawn_session", _wrapped_spawn),
            ):
                cases = [
                    ("ro_auto_bus_true", {"mode": "auto", "readonly": True, "bus_enable": True}, True, True, "safe", "readonly", False, "readonly_guest"),
                    ("guest_auto_bus_true", {"mode": "auto", "trust_level": "readonly_guest", "bus_enable": True}, True, True, "safe", "readonly", False, "readonly_guest"),
                    ("untrusted_auto_bus_true", {"mode": "auto", "untrusted": True, "bus_enable": True}, False, True, "auto", "admin", False, "remote_untrusted"),
                    ("max_safe_bus_false", {"mode": "auto", "max_runtime_mode": "safe", "bus_enable": False}, False, False, "safe", "admin", False, "local_admin"),
                    (
                        "explicit_bus_false_role_team_scope",
                        {
                            "mode": "auto",
                            "bus_enable": False,
                            "bus_role": "auditor",
                            "team_id": "team-pi",
                            "agent_origin": "remote_hub",
                            "scope_key": "-1009:7",
                        },
                        False,
                        True,
                        "auto",
                        "admin",
                        False,
                        "remote_untrusted",
                    ),
                ]
                for label, kw, exp_ro, exp_untr, exp_mode, exp_rbac, exp_bus, exp_trust in cases:
                    with self.subTest(case=label):
                        spawn_records.clear()
                        agent_driver.run_one_shot_session("ping", driver="pi", registry=reg, host=fake_host, **kw)
                        self.assertEqual(1, len(spawn_records))
                        rec = spawn_records[0]
                        self.assertEqual(exp_ro, rec["readonly"])
                        self.assertEqual(exp_untr, rec["untrusted"])
                        self.assertEqual(exp_mode, rec["mode"])
                        self.assertEqual(exp_rbac, rec["sec_ctx"].rbac_role)
                        self.assertEqual(exp_bus, rec["bus_enable"])
                        self.assertEqual(exp_trust, rec["trust_level"])
                        self.assertEqual("1" if exp_bus else "0", rec["env"]["AGY_BOT_BUS_ENABLE"])
                        self.assertEqual(exp_rbac, rec["env"]["AGY_RBAC_ROLE"])
                        self.assertEqual(exp_trust, rec["env"]["AGY_TRUST_LEVEL"])
                        if exp_ro or exp_untr or exp_mode == "safe":
                            self.assertIn("--no-mcp", rec["cmd"])
                            self.assertIn("--no-approve", rec["cmd"])
                        if "bus_role" in kw:
                            self.assertEqual("auditor", rec["bus_role"])
                            self.assertEqual("auditor", rec["env"]["AGY_BOT_BUS_ROLE"])
                            self.assertEqual("team-pi", rec["env"]["AGY_BOT_TEAM_ID"])
                            self.assertEqual("remote_hub", rec["env"]["AGY_AGENT_ORIGIN"])
                            self.assertEqual("-1009:7", rec["env"]["AGY_BOT_SCOPE_KEY"])

    def test_bp3_pi_session_close_pid_starttime_guard_and_pipe_cleanup(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(tmp, "fake_pi_bp3", "import sys; sys.exit(0)")
            kill_calls: list[tuple] = []

            class _MockPipe:
                def __init__(self, data: bytes = b""):
                    self._buf = data
                    self._pos = 0
                    self.closed = False

                def write(self, b):
                    return len(b)

                def flush(self):
                    pass

                def readline(self, *_a):
                    if self._pos >= len(self._buf):
                        return b""
                    nl = self._buf.find(b"\n", self._pos)
                    if nl < 0:
                        chunk = self._buf[self._pos:]
                        self._pos = len(self._buf)
                        return chunk
                    chunk = self._buf[self._pos:nl + 1]
                    self._pos = nl + 1
                    return chunk

                def close(self):
                    self.closed = True

            class _MockProc:
                pid = 66123
                returncode = None

                def __init__(self):
                    self.stdin = _MockPipe()
                    self.stdout = _MockPipe(b"")
                    self.stderr = _MockPipe(b"")

                def poll(self):
                    return self.returncode

                def wait(self, timeout=None):
                    if self.returncode is None:
                        raise subprocess.TimeoutExpired("pi", timeout or 0)
                    return self.returncode

            mp = _MockProc()
            fake_host = types.SimpleNamespace(
                WORKDIR=tmp,
                _read_proc_starttime=lambda _pid: "12345",
                _kill_process_tree=lambda pid, **kw: (
                    kill_calls.append((pid, kw.get("expected_root_starttime"))),
                    setattr(mp, "returncode", -15),
                ),
            )
            with (
                mock.patch.object(pi_driver, "_default_pi_allowed_bins", return_value=(fake_pi,)),
                mock.patch.dict(os.environ, {"AGY_PI_BIN": fake_pi}),
                mock.patch("subprocess.Popen", return_value=mp),
            ):
                sess = pi_driver.PiSession(
                    None, "safe", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi], host=fake_host
                )
                sess.close(force=True, term_timeout=0.1)

            self.assertEqual([(66123, "12345")], kill_calls)
            self.assertTrue(mp.stdin.closed)
            self.assertTrue(mp.stdout.closed)
            self.assertTrue(mp.stderr.closed)

            # Verify mismatched starttime fails closed (zero os.kill / os.killpg)
            proc_root = Path(tmp) / "fake_proc"
            pdir = proc_root / "66123"
            pdir.mkdir(parents=True)
            rest = ["S"] + ["0"] * 18 + ["67890"] + ["0", "0"]
            (pdir / "stat").write_text("66123 (pi) " + " ".join(rest) + "\n", encoding="utf-8")
            (pdir / "status").write_text(f"Name:\tpi\nUid:\t{os.geteuid()}\t{os.geteuid()}\t{os.geteuid()}\t{os.geteuid()}\n", encoding="utf-8")
            with (
                mock.patch("os.getpgid", return_value=66123),
                mock.patch("os.kill") as m_kill,
                mock.patch("os.killpg") as m_killpg,
            ):
                agent_driver._kill_process_tree(66123, proc_root=str(proc_root), expected_root_starttime="12345")
            m_kill.assert_not_called()
            m_killpg.assert_not_called()

    def test_bp4_pi_driver_model_effort_exec_plan_and_no_agy_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_bp4",
                (
                    "import json, sys\n"
                    "for line in sys.stdin.buffer:\n"
                    "    req = json.loads(line.decode('utf-8'))\n"
                    "    if req.get('type') == 'prompt':\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'agent_settled'}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.flush()\n"
                ),
            )
            fake_host = types.SimpleNamespace(
                WORKDIR=tmp,
                HOME=tmp,
                _resolve_exec_target=lambda m, e, driver=None: {
                    "kind": "pi",
                    "cli_model": m,
                    "cli_effort": e,
                    "env_set": {
                        "AGY_BOT_BUS_ENABLE": "1",
                        "AGY_TRUST_LEVEL": "local_admin",
                        "AGY_RBAC_ROLE": "admin",
                        "BP4_SENTINEL": "pi_ok",
                    },
                    "signature": ("pi", m or "", e or ""),
                },
            )
            reg = agent_driver.DriverRegistry(register_builtin=False)
            pi_driver.register_pi_driver(reg)
            with (
                mock.patch.object(pi_driver, "_default_pi_allowed_bins", return_value=(fake_pi,)),
                mock.patch.dict(os.environ, {"AGY_PI_BIN": fake_pi, "PI_MODEL": ""}),
            ):
                res = agent_driver.run_one_shot_session(
                    "run",
                    mode="auto",
                    model="cpa/team/gpt-6.1-sol",
                    effort="low",
                    readonly=True,
                    driver="pi",
                    registry=reg,
                    host=fake_host,
                )
                cmd = res["cmd"]
                self.assertIn("--model", cmd)
                self.assertEqual("cpa/team/gpt-6.1-sol", cmd[cmd.index("--model") + 1])
                self.assertIn("--thinking", cmd)
                self.assertEqual("low", cmd[cmd.index("--thinking") + 1])
                for agy_flag in ("--input-format", "--output-format", "--print-timeout", "--dangerously-skip-permissions", "--effort", "--project", "--conversation"):
                    self.assertNotIn(agy_flag, cmd)
                self.assertEqual("pi_ok", res["env"].get("BP4_SENTINEL"))
                self.assertEqual("0", res["env"].get("AGY_BOT_BUS_ENABLE"))
                self.assertEqual("readonly_guest", res["env"].get("AGY_TRUST_LEVEL"))
                self.assertEqual("readonly", res["env"].get("AGY_RBAC_ROLE"))
                self.assertNotIn("AGY_CLI_DISABLE_AUTO_UPDATE", res["env"])

                for bad_kw in ({"model": "--yolo"}, {"effort": "--auto-approve"}, {"model": "cpa/m\n1"}):
                    with self.assertRaises(ValueError):
                        agent_driver.run_one_shot_session("x", driver="pi", registry=reg, host=fake_host, **bad_kw)

    def test_bp5_pi_driver_one_shot_normalized_rpc_events(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_bp5",
                (
                    "import json, sys, time\n"
                    "usage = {'input_tokens': 11, 'output_tokens': 7, 'cache_read_tokens': 3, 'cost': {'total': 0.012}}\n"
                    "for line in sys.stdin.buffer:\n"
                    "    req = json.loads(line.decode('utf-8'))\n"
                    "    t = req.get('type')\n"
                    "    if t == 'get_state':\n"
                    "        sys.stdout.buffer.write(json.dumps({'id': req.get('id'), 'type': 'response', 'command': 'get_state', 'success': True, 'data': {'sessionId': 'pi-cid-bp5'}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.flush()\n"
                    "    elif t == 'prompt':\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'message_start', 'message': {'role': 'assistant'}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'message_update', 'assistantMessageEvent': {'type': 'text_delta', 'delta': 'Pi '}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'message_update', 'assistantMessageEvent': {'type': 'text_delta', 'delta': 'OK'}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'tool_execution_start', 'toolCallId': 'tc1', 'toolName': 'read', 'args': {'path': 'README.md'}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'message_end', 'message': {'role': 'assistant', 'content': [{'type': 'text', 'text': 'Pi OK'}], 'usage': usage}}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'agent_end', 'messages': [{'role': 'assistant', 'content': [{'type': 'text', 'text': 'Pi OK'}], 'usage': usage}]}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.write(json.dumps({'type': 'agent_settled'}).encode() + b'\\n')\n"
                    "        sys.stdout.buffer.flush()\n"
                    "        time.sleep(5)\n"
                ),
            )
            reg = agent_driver.DriverRegistry(register_builtin=False)
            pi_driver.register_pi_driver(reg)
            seen_events: list[dict] = []
            with (
                mock.patch.object(pi_driver, "_default_pi_allowed_bins", return_value=(fake_pi,)),
                mock.patch.dict(os.environ, {"AGY_PI_BIN": fake_pi, "PI_MODEL": ""}),
            ):
                res = agent_driver.run_one_shot_session(
                    "inspect",
                    mode="safe",
                    driver="pi",
                    registry=reg,
                    workdir=tmp,
                    on_event=seen_events.append,
                    term_timeout=0.2,
                )
            self.assertEqual("pi-cid-bp5", res["new_cid"])
            self.assertEqual("SUCCESS", res["result_ev"]["status"])
            self.assertEqual("Pi OK", res["result_ev"]["response"])
            self.assertEqual({1: "Pi OK"}, res["step_buffers"])
            self.assertTrue(any("read" in txt for txt in res["turn_tool_texts"]))
            self.assertEqual(11, res["result_ev"]["usage"]["input_tokens"])
            self.assertEqual(7, res["result_ev"]["usage"]["output_tokens"])
            self.assertEqual(3, res["result_ev"]["usage"]["cache_read_tokens"])
            self.assertAlmostEqual(0.012, res["result_ev"]["usage"]["cost"]["total"], places=6)


class TestPiThinkingProtocolPT1PT2PT7(unittest.TestCase):
    """PT1, PT2, PT7: Pi thinking streaming, non-streaming fallback, redaction, caps, retry reset, and block boundaries."""

    def test_pt1_streaming_dedup_non_streaming_fallback_redaction_and_caps(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_ghp = "ghp_" + ("A1b2C3d4" * 3)
            fake_sk = "sk-" + ("Z9y8X7w6" * 3)
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_pt1",
                f"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8"))
    out.flush()

while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    ctype = cmd.get("type")
    if ctype == "get_state":
        send({{"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {{"sessionId": "pi-pt1-sess"}}}})
    elif ctype == "prompt":
        rid = cmd["id"]
        msg = cmd.get("message", "")
        send({{"id": rid, "type": "response", "command": "prompt", "success": True, "data": {{"disposition": "started"}}}})
        if msg == "stream_dedup":
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_start", "contentIndex": 0}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": "A\\u2028"}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": "B\\u2029"}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_end", "contentIndex": 0, "content": "A\\u2028B\\u2029"}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "text_delta", "contentIndex": 1, "delta": "OK"}}}})
            send({{"type": "message_end", "message": {{"role": "assistant", "content": [{{"type": "thinking", "thinking": "A\\u2028B\\u2029"}}, {{"type": "text", "text": "OK"}}], "stopReason": "stop"}}}})
            send({{"type": "agent_end", "messages": [], "willRetry": False}})
            send({{"type": "agent_settled", "aborted": False}})
        elif msg == "msg_end_fallback_redact":
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            send({{"type": "message_end", "message": {{"role": "assistant", "content": [{{"type": "thinking", "thinking": "leak {fake_ghp} and {fake_sk}"}}, {{"type": "text", "text": "done"}}], "stopReason": "stop"}}}})
            send({{"type": "agent_end", "messages": [], "willRetry": False}})
            send({{"type": "agent_settled", "aborted": False}})
        elif msg == "thinking_end_fallback_redact":
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_start", "contentIndex": 0}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_end", "contentIndex": 0, "content": "end-only {fake_sk}"}}}})
            send({{"type": "message_end", "message": {{"role": "assistant", "content": [{{"type": "thinking", "thinking": "end-only {fake_sk}"}}, {{"type": "text", "text": "done2"}}], "stopReason": "stop"}}}})
            send({{"type": "agent_end", "messages": [], "willRetry": False}})
            send({{"type": "agent_settled", "aborted": False}})
        elif msg == "bounded_flood":
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            for i in range(90):
                send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_start", "contentIndex": i}}}})
                send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": i, "delta": "X" * 2000}}}})
            send({{"type": "message_end", "message": {{"role": "assistant", "content": [{{"type": "text", "text": "capped"}}], "stopReason": "stop"}}}})
            send({{"type": "agent_end", "messages": [], "willRetry": False}})
            send({{"type": "agent_settled", "aborted": False}})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                # 1. Streaming path: exact deltas, zero duplicate from thinking_end / message_end, U+2028/U+2029 preserved
                sess.send_user_prompt("stream_dedup")
                evs1 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th1 = [
                    e["step_update"]["thinking_delta"]
                    for e in evs1
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                self.assertEqual(th1, ["A\u2028", "B\u2029"])
                self.assertEqual("".join(th1), "A\u2028B\u2029")

                # 2. Non-streaming message_end fallback + secret redaction
                sess.send_user_prompt("msg_end_fallback_redact")
                evs2 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th2 = [
                    e["step_update"]["thinking_delta"]
                    for e in evs2
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                self.assertEqual(len(th2), 1)
                self.assertNotIn(fake_ghp, th2[0])
                self.assertNotIn(fake_sk, th2[0])
                self.assertGreaterEqual(th2[0].count("[REDACTED]"), 2)

                # 3. Non-streaming thinking_end fallback + no duplicate on message_end
                sess.send_user_prompt("thinking_end_fallback_redact")
                evs3 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th3 = [
                    e["step_update"]["thinking_delta"]
                    for e in evs3
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                self.assertEqual(len(th3), 1)
                self.assertNotIn(fake_sk, th3[0])
                self.assertIn("[REDACTED]", th3[0])

                # 4. Memory/char hard upper bounds
                sess.send_user_prompt("bounded_flood")
                evs4 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th4 = [
                    e["step_update"]["thinking_delta"]
                    for e in evs4
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                self.assertLessEqual(sum(len(x) for x in th4), pi_driver._PI_MAX_THINKING_CHARS_PER_TURN)
                self.assertLessEqual(len(th4), pi_driver._PI_MAX_THINKING_BLOCKS_PER_TURN)
            finally:
                sess.close(force=True)

    def test_pt2_pt7_retry_resets_thinking_and_multi_block_emits_boundary(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_pt2_pt7",
                r"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj, ensure_ascii=False) + "\n").encode("utf-8"))
    out.flush()

while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    ctype = cmd.get("type")
    if ctype == "get_state":
        send({"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {"sessionId": "pi-pt2-sess"}})
    elif ctype == "prompt":
        rid = cmd["id"]
        msg = cmd.get("message", "")
        send({"id": rid, "type": "response", "command": "prompt", "success": True, "data": {"disposition": "started"}})
        if msg == "retry_flow":
            # Attempt 1 fails after streaming thinking
            send({"type": "message_start", "message": {"role": "assistant", "content": []}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_start", "contentIndex": 0}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_delta", "contentIndex": 0, "delta": "stale-fail-thought"}})
            send({"type": "message_end", "message": {"role": "assistant", "content": [], "stopReason": "error", "errorMessage": "529 overloaded"}})
            send({"type": "agent_end", "messages": [], "willRetry": True})
            send({"type": "auto_retry_start", "attempt": 1})
            send({"type": "auto_retry_end", "success": True, "attempt": 2})
            # Attempt 2 succeeds with clean thinking on contentIndex 0 again
            send({"type": "message_start", "message": {"role": "assistant", "content": []}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_start", "contentIndex": 0}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_delta", "contentIndex": 0, "delta": "fresh-ok-thought"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_end", "contentIndex": 0, "content": "fresh-ok-thought"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 1, "delta": "ok"}})
            send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "thinking", "thinking": "fresh-ok-thought"}, {"type": "text", "text": "ok"}], "stopReason": "stop"}})
            send({"type": "agent_end", "messages": [], "willRetry": False})
            send({"type": "agent_settled", "aborted": False})
        elif msg == "multi_block":
            send({"type": "message_start", "message": {"role": "assistant", "content": []}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_start", "contentIndex": 0}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_delta", "contentIndex": 0, "delta": "思考1"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_end", "contentIndex": 0, "content": "思考1"}})
            send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "thinking", "thinking": "思考1"}], "stopReason": "toolUse"}})
            send({"type": "tool_execution_start", "toolCallId": "tc1", "toolName": "read", "args": {"path": "a.py"}})
            send({"type": "tool_execution_end", "toolCallId": "tc1", "toolName": "read", "result": "ok", "isError": False, "durationMs": 20})
            send({"type": "message_start", "message": {"role": "assistant", "content": []}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_start", "contentIndex": 0}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_delta", "contentIndex": 0, "delta": "思考2"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "thinking_end", "contentIndex": 0, "content": "思考2"}})
            send({"type": "message_update", "assistantMessageEvent": {"type": "text_delta", "contentIndex": 1, "delta": "final"}})
            send({"type": "message_end", "message": {"role": "assistant", "content": [{"type": "thinking", "thinking": "思考2"}, {"type": "text", "text": "final"}], "stopReason": "stop"}})
            send({"type": "agent_end", "messages": [], "willRetry": False})
            send({"type": "agent_settled", "aborted": False})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                # PT2: retry emits thinking_reset=True and fresh thought has no stale boundary
                sess.send_user_prompt("retry_flow")
                evs_retry = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                sus = [e["step_update"] for e in evs_retry if e.get("event") == "step_update"]
                reset_indices = [i for i, su in enumerate(sus) if su.get("thinking_reset")]
                self.assertEqual(len(reset_indices), 1)
                after_reset_th = [
                    su for su in sus[reset_indices[0] + 1:] if su.get("thinking_delta")
                ]
                self.assertEqual([su["thinking_delta"] for su in after_reset_th], ["fresh-ok-thought"])
                self.assertFalse(after_reset_th[0].get("thinking_boundary", False))

                # PT7: multi-block emits thinking_boundary=True on second block only
                sess.send_user_prompt("multi_block")
                evs_multi = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th_sus = [
                    e["step_update"]
                    for e in evs_multi
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                self.assertEqual([su["thinking_delta"] for su in th_sus], ["思考1", "思考2"])
                self.assertFalse(th_sus[0].get("thinking_boundary", False))
                self.assertTrue(th_sus[1].get("thinking_boundary", False))
            finally:
                sess.close(force=True)

    def test_b1_cross_chunk_split_secrets_redacted_in_pi_thinking_and_flushed_on_boundaries(self):
        """B1 (P0): Cross-chunk split secrets (ghp_/sk-/AIza/Bearer/xoxb/api_key/PEM) must never leak
        in emitted thinking_delta events or final result text, while preserving U+2028/U+2029 streaming."""
        with tempfile.TemporaryDirectory() as tmp:
            fake_ghp = "ghp_" + ("A1b2C3d4" * 3)
            fake_ghp2 = "gho_" + ("Q9w8E7r6" * 3)
            fake_sk = "sk-" + ("Z9y8X7w6" * 3)
            fake_aiza = "AIza" + ("Sy9876543210abcd" * 2)
            fake_bearer = "Bearer " + ("TokSecretVal" * 2)
            fake_xoxb = "xoxb-" + ("1234567890-abcdef123456")
            fake_pem_body = "MIIE_FAKE_PRIVATE_KEY_BODY_001"
            fake_pi = _write_fake_pi_script(
                tmp,
                "fake_pi_b1_split",
                f"""
import json, sys
out = sys.stdout.buffer
inp = sys.stdin.buffer
def send(obj):
    out.write((json.dumps(obj, ensure_ascii=False) + "\\n").encode("utf-8"))
    out.flush()

FAKE_GHP = {fake_ghp!r}
FAKE_GHP2 = {fake_ghp2!r}
FAKE_SK = {fake_sk!r}
FAKE_AIZA = {fake_aiza!r}
FAKE_BEARER = {fake_bearer!r}
FAKE_XOXB = {fake_xoxb!r}
FAKE_PEM_BODY = {fake_pem_body!r}

while True:
    raw = inp.readline()
    if not raw:
        break
    cmd = json.loads(raw.decode("utf-8"))
    ctype = cmd.get("type")
    if ctype == "get_state":
        send({{"id": cmd["id"], "type": "response", "command": "get_state", "success": True, "data": {{"sessionId": "pi-b1-sess"}}}})
    elif ctype == "prompt":
        rid = cmd["id"]
        msg = cmd.get("message", "")
        send({{"id": rid, "type": "response", "command": "prompt", "success": True, "data": {{"disposition": "started"}}}})
        if msg == "split_all":
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_start", "contentIndex": 0}}}})
            # Split inside prefix & across body for multiple secret families
            chunks = [
                "check gh",
                "p_" + FAKE_GHP[4:10],
                FAKE_GHP[10:] + " and s",
                "k-" + FAKE_SK[3:10],
                FAKE_SK[10:] + " AI",
                "za" + FAKE_AIZA[4:14],
                FAKE_AIZA[14:] + " Authorization: Bear",
                "er " + FAKE_BEARER[7:15],
                FAKE_BEARER[15:] + "\\nnext xox",
                "b-" + FAKE_XOXB[5:12],
                FAKE_XOXB[12:] + " ---",
                "--BEGIN RSA PRIVATE KEY-----\\n" + FAKE_PEM_BODY,
                "\\n-----END RSA PRIVATE KEY-----\\nafter-pem\\u2028",
                "tail\\u2029",
            ]
            for ch in chunks:
                send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": ch}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_end", "contentIndex": 0, "content": "".join(chunks)}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "text_delta", "contentIndex": 1, "delta": "done"}}}})
            send({{"type": "message_end", "message": {{"role": "assistant", "content": [{{"type": "thinking", "thinking": "".join(chunks)}}, {{"type": "text", "text": "result " + FAKE_GHP}}], "stopReason": "stop"}}}})
            send({{"type": "agent_end", "messages": [], "willRetry": False}})
            send({{"type": "agent_settled", "aborted": False}})
        elif msg == "flush_on_tool_and_text":
            # No thinking_end before tool_execution_start and before text_delta
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": "tok " + FAKE_GHP2[:8]}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": FAKE_GHP2[8:]}}}})
            send({{"type": "tool_execution_start", "toolCallId": "tc1", "toolName": "read", "args": {{"path": "a.py"}}}})
            send({{"type": "tool_execution_end", "toolCallId": "tc1", "toolName": "read", "result": "ok", "isError": False, "durationMs": 5}})
            send({{"type": "message_start", "message": {{"role": "assistant", "content": []}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": "key " + FAKE_SK[:8]}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "thinking_delta", "contentIndex": 0, "delta": FAKE_SK[8:]}}}})
            send({{"type": "message_update", "assistantMessageEvent": {{"type": "text_delta", "contentIndex": 1, "delta": "final"}}}})
            send({{"type": "message_end", "message": {{"role": "assistant", "content": [{{"type": "text", "text": "final"}}], "stopReason": "stop"}}}})
            send({{"type": "agent_end", "messages": [], "willRetry": False}})
            send({{"type": "agent_settled", "aborted": False}})
""",
            )
            sess = pi_driver.PiSession(
                None, "auto", None, None, workdir=tmp, pi_bin=fake_pi, allowed_bins=[fake_pi]
            )
            try:
                _collect_until(sess, lambda evs: any(e.get("event") == "init" for e in evs))

                sess.send_user_prompt("split_all")
                evs1 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th_deltas = [
                    e["step_update"]["thinking_delta"]
                    for e in evs1
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                joined = "".join(th_deltas)
                res1 = next(e["result"] for e in evs1 if e.get("event") == "result")
                for secret in (fake_ghp, fake_sk, fake_aiza, fake_bearer[7:], fake_xoxb, fake_pem_body):
                    self.assertNotIn(secret, joined)
                    for d in th_deltas:
                        self.assertNotIn(secret, d)
                self.assertNotIn(fake_ghp, res1["response"])
                self.assertIn("[REDACTED]", joined)
                self.assertIn("after-pem\u2028", joined)
                self.assertIn("tail\u2029", joined)

                sess.send_user_prompt("flush_on_tool_and_text")
                evs2 = _collect_until(sess, lambda evs: any(e.get("event") == "result" for e in evs))
                th2 = [
                    e["step_update"]
                    for e in evs2
                    if e.get("event") == "step_update" and e["step_update"].get("thinking_delta")
                ]
                joined2 = "".join(su["thinking_delta"] for su in th2)
                self.assertNotIn(fake_ghp2, joined2)
                self.assertNotIn(fake_sk, joined2)
                self.assertGreaterEqual(joined2.count("[REDACTED]"), 2)
                self.assertTrue(any(su.get("thinking_boundary") for su in th2[1:]))
            finally:
                sess.close(force=True)


if __name__ == "__main__":
    unittest.main()

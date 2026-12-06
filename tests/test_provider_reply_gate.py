#!/usr/bin/env python3
"""Synthetic offline contract tests; never use live transcripts/providers/processes."""
from __future__ import annotations

from contextlib import ExitStack
import errno
import json
import os
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "bridge"))
sys.path.insert(0, str(ROOT / "tests"))
import provider_reply_gate as gate
from test_model_failover import _load_isolated_bridge


def encoded(entries):
    return b"".join(json.dumps(e).encode() + b"\n" for e in entries)


def planners(n):
    return [{"type": "PLANNER_RESPONSE", "content": "fixture", "tool_calls": [1, 2, 3, 4, 5]} for _ in range(n)]


def checkpoint(**kw):
    return {"type": "CHECKPOINT", "status": "DONE", "content": "synthetic summary", **kw}


class FakeSession:
    def __init__(self, cid, *, on_compact=None, result=None, route="relay", task_results=None):
        self.cid = cid
        self._route_kind = "gateway"
        self._gateway_id = route
        self._upstream_model = "same-model"
        self.capabilities = SimpleNamespace(supports_compact=True, supports_transcript_liveness=True)
        self.readonly = False
        self.trust_level = "remote_untrusted"
        self.untrusted = True
        self.agent_origin = "remote_test"
        self.turn_taint_only = False
        self.driver_name = "agy"
        self.sent = []
        self.events = []
        self.on_compact = on_compact
        self.compact_result = result if result is not None else {"status": None, "conversation_id": cid}
        self.task_results = list(task_results or [{"status": "SUCCESS", "response": "fixture answer", "conversation_id": cid}])
        self.last_used = 0
        self.proc = SimpleNamespace(returncode=0)
        self.closed = False

    def send_user_prompt(self, prompt, raw_slash=False):
        self.sent.append((prompt, raw_slash))
        if raw_slash:
            if self.on_compact:
                self.on_compact()
            self.events.append({"event": "result", "result": self.compact_result})
        else:
            result = self.task_results.pop(0)
            self.events.append({"event": "result", "result": result})

    def next_event(self, timeout=0.25):
        return self.events.pop(0) if self.events else {"event": "__eof__"}

    def is_alive(self):
        return not self.closed

    def close(self, force=False):
        self.closed = True

    def get_stderr_text(self):
        return ""

    def peek_immediate_result(self, timeout=0.065):
        return None, "more_steps"


class PolicyTests(unittest.TestCase):
    def test_strict_positive_integers_and_generic_invalid_config(self):
        for raw in ('{"relay":true}', '{"relay":0}', '{"relay":-1}', '{"relay":80.0}',
                    '{"relay":"80"}', '{"relay":NaN}', '[80]', 'null', 'bad',
                    '{"relay":80,"relay":90}', '{"":80}'):
            with self.subTest(raw=raw):
                policy = gate.parse_policy(raw)
                self.assertTrue(policy.enabled)
                with self.assertRaises(gate.GateError):
                    policy.limit_for("gateway", "relay", "m")
        self.assertIsNone(gate.parse_policy().limit_for("unknown", None, None))
        self.assertTrue(gate.parse_policy('{}', '{"m":"unconfigured"}').error)

    def test_authoritative_route_not_model_name_guess_and_native_mapping(self):
        policy = gate.parse_policy('{"relay":80}', '{"exact":"relay"}')
        self.assertEqual(80, policy.limit_for("gateway", "relay", "any"))
        self.assertIsNone(policy.limit_for("gateway", "other", "relay/exact"))
        self.assertIsNone(policy.limit_for("native", None, "looks-like-relay"))
        self.assertEqual(80, policy.limit_for("native", None, "exact"))
        with self.assertRaises(gate.GateError):
            policy.limit_for("gateway", None, "exact")

    def test_count_tool_rounds_summary_reserve_and_other_models(self):
        cid = str(uuid.uuid4())
        entries = [checkpoint(), {"type": "USER_INPUT"}] + planners(78)
        entries += [{"type": "GENERIC", "role": "tool"}] * 5
        h = gate.inspect_history(encoded(entries), cid=cid)
        self.assertEqual(79, h.replies)
        entries.append({"type": "GENERIC", "role": "assistant", "content": "synthetic"})
        self.assertEqual(80, gate.inspect_history(encoded(entries), cid=cid).replies)
        entries.append({"type": "CHECKPOINT", "status": "RUNNING", "content": "half"})
        self.assertEqual(80, gate.inspect_history(encoded(entries), cid=cid).replies)

    def test_error_checkpoint_never_resets_and_later_valid_checkpoint_recovers(self):
        cid = str(uuid.uuid4())
        original = encoded(planners(80))
        before = gate.inspect_history(original, cid=cid)
        failed = encoded([checkpoint(error="fixture-native-error")])
        after = gate.inspect_history(original + failed, cid=cid, prefix_size=len(original))
        self.assertEqual(80, after.replies)
        self.assertEqual(0, after.checkpoint_line)
        self.assertEqual(81, after.last_error_line)
        with self.assertRaises(gate.GateError):
            gate.verify_compaction(before, after, limit=80)
        recovered = gate.inspect_history(original + failed + encoded([checkpoint()]),
                                         cid=cid, prefix_size=len(original))
        gate.verify_compaction(before, recovered, limit=80)
        self.assertEqual(1, recovered.replies)

    def test_malformed_or_empty_history_never_becomes_zero(self):
        for data in (b'', b'[]\n', b'"x"\n', b'{}\n', b'bad\n', b'{"type":"USER_INPUT"}',
                     encoded([checkpoint(content=" ")]), encoded([checkpoint(conversation_id="wrong")])):
            with self.subTest(data=data), self.assertRaises(gate.GateError):
                gate.inspect_history(data, cid="fixture")


class BridgeGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.tmp = self.temp.name
        self.bridge, _ = _load_isolated_bridge(self.tmp, {
            "HOME": self.tmp, "AGY_TG_PROVIDER_MAX_REPLIES": '{"relay":80}',
            "AGY_TG_NATIVE_MODEL_PROVIDERS": "{}", "AGY_TG_GATEWAYS_JSON": "{}",
        })
        self.b = self.bridge
        self.b.BRAIN_ROOT = str(Path(self.tmp) / "brain")
        self.cid = str(uuid.uuid4())
        self.skey = "-1001234567890"
        self.b.update_scope_state(self.skey, conversation_id=self.cid, model="fixture-model", auto_compact=True)
        self.path = Path(self.b.BRAIN_ROOT) / self.cid / ".system_generated/logs/transcript.jsonl"
        self.path.parent.mkdir(parents=True)
        self.path.write_bytes(encoded(planners(80)))
        self.invalid = self.enterContext(mock.patch.object(self.b, "invalidate_session"))
        self.enterContext(mock.patch.object(self.b, "_is_turn_gen_preempted", return_value=False))
        self.enterContext(mock.patch.object(self.b.requests, "post", side_effect=AssertionError("offline test")))
        self.enterContext(mock.patch.object(self.b, "_acquire_session", side_effect=AssertionError("guard must keep actual session")))

    def reload_bridge(self):
        import importlib
        with mock.patch.dict(os.environ, {
            "HOME": self.tmp, "AGY_TG_STATE_FILE": str(Path(self.tmp) / "state.json"),
            "AGY_TG_PROVIDER_MAX_REPLIES": '{"relay":80}', "AGY_TG_NATIVE_MODEL_PROVIDERS": "{}",
            "AGY_TG_ENV_FILE": str(Path(self.tmp) / "missing.env"),
            "AGY_TG_WORKDIR": str(Path(self.tmp) / "workdir"),
            "AGY_BOT_BUS_DIR": str(Path(self.tmp) / "bus"),
            "AGY_BOT_PROFILES_DIR": str(Path(self.tmp) / "bot_profiles"),
            "AGY_TG_LOCK_DIR": str(Path(self.tmp) / "locks"),
        }):
            importlib.reload(self.b)
        self.b.BRAIN_ROOT = str(Path(self.tmp) / "brain")
        self.enterContext(mock.patch.object(self.b, "_acquire_session", side_effect=AssertionError("no reacquisition")))
        self.enterContext(mock.patch.object(self.b, "invalidate_session"))
        self.enterContext(mock.patch.object(self.b, "_is_turn_gen_preempted", return_value=False))

    def append(self, entries):
        with self.path.open("ab") as stream:
            stream.write(encoded(entries))

    def reset_gate_receipts(self, **scope_updates):
        """Start a fresh synthetic matrix case after rewriting its fixture history."""
        with self.b.state_lock:
            self.b.state["provider_reply_gate_by_cid"].pop(self.cid, None)
        self.b.update_scope_state(self.skey, provider_reply_gate=None, **scope_updates)

    def guard(self, session, **kw):
        return self.b._guard_provider_reply_task(session, conv=kw.pop("conv", self.cid),
            scope_key=kw.pop("scope_key", self.skey), model="fixture-model", **kw)

    def run_turn(self, sessions, *, override_model=None, recover=True, **turn_kw):
        calls, errors, web_events = [], [], []
        def acquire(*args, **kwargs):
            calls.append((args, kwargs))
            return sessions[len(calls)-1], False
        with ExitStack() as stack:
            for name in ("tg", "tg_send_in_route", "send_rich", "_record_and_relay_bot_group_msg", "_maybe_post_turn_auto_compact",
                         "push_step_images"):
                stack.enter_context(mock.patch.object(self.b, name, return_value=(1, "ok") if name == "send_rich" else None))
            stack.enter_context(mock.patch.object(self.b, "snapshot_workspace_files", return_value={}))
            stack.enter_context(mock.patch.object(self.b, "send", side_effect=lambda *a, **k: errors.append(a[1]) or 1))
            stack.enter_context(mock.patch.object(self.b, "_acquire_session", side_effect=acquire))
            stack.enter_context(mock.patch.object(self.b, "_inspect_recovered_attempt_error", return_value=(recover, "stale success must not win" if recover else "")))
            self.b.run_agy(-1001234567890, "fixture task", scope_key=self.skey, override_model=override_model, **turn_kw)
        return calls, errors, web_events

    def test_c1_history79_allows_once_no_compact_and_history80_compacts_then_task(self):
        for count in (79, 80):
            with self.subTest(count=count):
                self.path.write_bytes(encoded(planners(count)))
                self.reset_gate_receipts()
                sess = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
                self.run_turn([sess])
                self.assertEqual([True, False] if count == 80 else [False], [raw for _, raw in sess.sent])
                if count == 80:
                    self.assertEqual(("/compact", True), sess.sent[0])
                self.assertIn("fixture task", sess.sent[-1][0])

    def test_token_threshold_below_reply_limit_compacts_same_session_before_task(self):
        for count in (1, 79):
            with self.subTest(count=count):
                self.path.write_bytes(encoded(planners(count)))
                self.reset_gate_receipts()
                sess = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
                route = SimpleNamespace(kind="gateway", gateway_id="relay", upstream_model="same-model")
                with mock.patch.object(self.b, "_describe_model_provider", return_value=route), \
                        mock.patch.object(self.b, "_active_driver_supports_transcript_liveness", return_value=True), \
                        mock.patch.object(self.b, "should_auto_compact", return_value=(True, {"raw_ctx_tokens": 200000})):
                    calls, _, _ = self.run_turn([sess])
                self.assertEqual(1, len(calls), "token preflight must not reacquire the session")
                self.assertEqual([True, False], [raw for _, raw in sess.sent])
                self.assertEqual(("/compact", True), sess.sent[0])
                self.assertIn("fixture task", sess.sent[1][0])

    def test_token_threshold_failed_compact_blocks_task_below_reply_limit(self):
        for extra in ([], [checkpoint(error="fixture-private-native-error")]):
            with self.subTest(extra=extra):
                self.path.write_bytes(encoded(planners(79)))
                self.reset_gate_receipts()
                sess = FakeSession(self.cid, on_compact=lambda: self.append(extra))
                route = SimpleNamespace(kind="gateway", gateway_id="relay", upstream_model="same-model")
                with mock.patch.object(self.b, "_describe_model_provider", return_value=route), \
                        mock.patch.object(self.b, "_active_driver_supports_transcript_liveness", return_value=True), \
                        mock.patch.object(self.b, "should_auto_compact", return_value=(True, {"raw_ctx_tokens": 200000})):
                    _, errors, _ = self.run_turn([sess])
                self.assertEqual([("/compact", True)], sess.sent)
                self.assertTrue(any("门禁" in error for error in errors), errors)
                self.assertTrue(all("fixture-private" not in error for error in errors))

    def test_token_threshold_below_reply_limit_preserves_readonly_and_disabled(self):
        for case in ("readonly", "guest", "disabled"):
            with self.subTest(case=case):
                self.path.write_bytes(encoded(planners(79)))
                self.reset_gate_receipts(auto_compact=case != "disabled")
                sess = FakeSession(self.cid)
                sess.readonly = case == "readonly"
                if case == "guest":
                    sess.trust_level = "readonly_guest"
                with mock.patch.object(self.b, "should_auto_compact", return_value=(True, {"raw_ctx_tokens": 200000})):
                    self.assertIsNone(self.guard(sess)[2])
                self.assertEqual([], sess.sent)

    def test_c2_false_success_matrix_never_sends_task_or_success_mark(self):
        cases = {
            "null_no_checkpoint": (None, []),
            "success_no_checkpoint": ({"status":"SUCCESS"}, []),
            "planner_only": ({"status":"SUCCESS"}, planners(1)),
            "running": ({"status":"SUCCESS"}, [checkpoint(status="RUNNING")]),
            "empty": ({"status":"SUCCESS"}, [checkpoint(content=" ")]),
            "wrong_cid": ({"status":"SUCCESS", "conversation_id":str(uuid.uuid4())}, [checkpoint()]),
            "cross_cid_checkpoint": ({"status":"SUCCESS"}, [checkpoint(conversation_id=str(uuid.uuid4()))]),
            "error_after_checkpoint": ({"status":"SUCCESS"}, [checkpoint(), {"type":"ERROR_MESSAGE", "content":"fixture"}]),
            "error_in_checkpoint": ({"status":"SUCCESS"}, [checkpoint(error="fixture-private-native-error")]),
            "not_reduced": ({"status":"SUCCESS"}, [checkpoint()] + planners(79)),
        }
        for name, (result, extra) in cases.items():
            with self.subTest(name=name):
                original = encoded(planners(80))
                self.path.write_bytes(original)
                self.reset_gate_receipts(conversation_id=self.cid)
                self.b._last_compacted_line.clear()
                sess = FakeSession(self.cid, result=result, on_compact=lambda: self.append(extra))
                _, errors, _ = self.run_turn([sess])
                self.assertEqual([("/compact", True)], sess.sent)
                self.assertTrue(any("门禁" in error for error in errors), errors)
                self.assertNotIn(self.cid, self.b._last_compacted_line)
                self.assertTrue(self.path.read_bytes().startswith(original))

    def test_c3_exception_error_eof_timeout_cancel_block_and_preserve_bytes(self):
        for case in ("exception", "error", "eof", "timeout", "cancel"):
            with self.subTest(case=case):
                self.path.write_bytes(encoded(planners(80)))
                original = self.path.read_bytes()
                self.reset_gate_receipts()
                sess = FakeSession(self.cid)
                patches = []
                if case == "exception":
                    sess.on_compact = lambda: (_ for _ in ()).throw(RuntimeError("secret-like fixture must not appear"))
                elif case == "error":
                    sess.compact_result = {"status":"ERROR", "error":"HTTP 403 fixture-private-url"}
                elif case == "eof":
                    sess.next_event = lambda **kw: {"event":"__eof__"}
                elif case == "timeout":
                    patches.append(mock.patch.object(self.b.time, "monotonic", side_effect=[0, 121]))
                else:
                    sess.on_compact = lambda: setattr(self.b, "cancel_requested", True)
                with ExitStack() as stack:
                    for patch in patches:
                        stack.enter_context(patch)
                    _, compacted, error = self.guard(sess)
                self.b.cancel_requested = False
                self.assertFalse(compacted)
                self.assertTrue(error["provider_reply_gate_blocked"])
                self.assertNotIn("fixture-private", error["error"])
                self.assertNotIn("secret-like", error["error"])
                self.assertEqual(original, self.path.read_bytes())
                self.assertEqual([("/compact", True)], sess.sent)

    def test_c3_failed_checkpoint_cannot_unblock_next_attempt_or_reload(self):
        sess = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]), result={"status":"ERROR"})
        self.assertIsNotNone(self.guard(sess)[2])
        self.b._last_compacted_line.clear()
        self.reload_bridge()
        retry = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(retry)[2])
        self.assertEqual([], retry.sent)
        # A later independently completed native compact can repair the baseline.
        self.append([checkpoint()])
        self.assertIsNone(self.guard(retry)[2])

    def test_c3_failed_checkpoint_stays_fenced_across_scopes_and_reload(self):
        sess = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]), result={"status": "ERROR"})
        self.assertIsNotNone(self.guard(sess)[2])
        other_scope = "web:fixture-session"
        retry = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(retry, scope_key=other_scope)[2])
        self.reload_bridge()
        self.assertIsNotNone(self.guard(retry, scope_key=other_scope)[2])
        self.assertEqual([], retry.sent)
        self.append([checkpoint()])
        self.assertIsNone(self.guard(retry, scope_key=other_scope)[2])
        self.assertIsNone(self.guard(FakeSession(self.cid))[2])

    def test_c8_pending_is_shared_and_manual_repair_unlocks_same_cid_scopes(self):
        before = self.b._reply_gate_history(self.cid)
        self.b._reply_gate_remember(self.skey, self.cid, before, failure_line=before.lines, pending=True)
        self.append([checkpoint()])
        self.reload_bridge()
        other_scope = "web:fixture-session"
        retry = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(retry, scope_key=other_scope)[2])
        self.assertIsNotNone(self.guard(retry, scope_key=other_scope)[2])
        self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])
        self.assertEqual([], retry.sent)
        repair = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
        with mock.patch.object(self.b, "_acquire_session", return_value=(repair, True)):
            ok, _, _ = self.b._execute_compact_on_session(
                other_scope, self.cid, "safe", "fixture-model", None, None, self.tmp)
        self.assertTrue(ok)
        self.assertEqual([("/compact", True)], repair.sent)
        self.reload_bridge()
        self.assertIsNone(self.guard(FakeSession(self.cid))[2])
        self.assertIsNone(self.guard(retry, scope_key=other_scope)[2])

    def test_c8_failed_cid_survives_scope_rebinding_and_reload(self):
        failed = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]), result={"status": "ERROR"})
        self.assertIsNotNone(self.guard(failed)[2])
        other_cid = str(uuid.uuid4())
        other_path = Path(self.b.BRAIN_ROOT) / other_cid / ".system_generated/logs/transcript.jsonl"
        other_path.parent.mkdir(parents=True)
        other_path.write_bytes(encoded(planners(1)))
        self.b.update_scope_state(self.skey, conversation_id=other_cid)
        self.assertIsNone(self.guard(FakeSession(other_cid), conv=other_cid)[2])
        self.reload_bridge()
        retry = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(retry, scope_key="web:fixture-session")[2])
        self.assertEqual([], retry.sent)

    def test_c8_legacy_scope_only_failure_migrates_without_losing_fence(self):
        failed = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]), result={"status": "ERROR"})
        self.assertIsNotNone(self.guard(failed)[2])
        legacy_state = json.loads(Path(self.b.STATE_FILE).read_text())
        del legacy_state["provider_reply_gate_by_cid"]
        Path(self.b.STATE_FILE).write_text(json.dumps(legacy_state))
        self.reload_bridge()
        other_scope = "web:fixture-session"
        self.assertIsNotNone(self.guard(FakeSession(self.cid), scope_key=other_scope)[2])
        other_cid = str(uuid.uuid4())
        other_path = Path(self.b.BRAIN_ROOT) / other_cid / ".system_generated/logs/transcript.jsonl"
        other_path.parent.mkdir(parents=True)
        other_path.write_bytes(encoded(planners(1)))
        for scope in (self.skey, other_scope):
            self.b.update_scope_state(scope, conversation_id=other_cid)
            self.assertIsNone(self.guard(FakeSession(other_cid), conv=other_cid, scope_key=scope)[2])
        self.reload_bridge()
        retry = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(retry)[2])
        self.assertEqual([], retry.sent)

    def test_c8_legacy_conflicting_scope_receipts_keep_strongest_fence(self):
        for pending in (False, True):
            with self.subTest(pending=pending):
                cid = str(uuid.uuid4())
                path = Path(self.b.BRAIN_ROOT) / cid / ".system_generated/logs/transcript.jsonl"
                path.parent.mkdir(parents=True)
                path.write_bytes(encoded(planners(79)))
                successful = self.b._reply_gate_history(cid)
                failed_scope = "web:legacy-%s" % pending
                history = successful.evidence(cid)
                self.b.update_scope_state(self.skey, conversation_id=cid,
                    provider_reply_gate={"cid": cid, "history": history, "failure_line": 0, "pending": False})
                with path.open("ab") as stream:
                    stream.write(encoded([checkpoint()]))
                failed_history = self.b._reply_gate_history(cid)
                self.b.update_scope_state(failed_scope, conversation_id=cid,
                    provider_reply_gate={"cid": cid, "history": failed_history.evidence(cid),
                                         "failure_line": failed_history.lines, "pending": pending})
                self.b.save_state()
                legacy_state = json.loads(Path(self.b.STATE_FILE).read_text())
                del legacy_state["provider_reply_gate_by_cid"]
                Path(self.b.STATE_FILE).write_text(json.dumps(legacy_state))
                self.reload_bridge()
                other_cid = str(uuid.uuid4())
                other_path = Path(self.b.BRAIN_ROOT) / other_cid / ".system_generated/logs/transcript.jsonl"
                other_path.parent.mkdir(parents=True)
                other_path.write_bytes(encoded(planners(1)))
                for scope in (self.skey, failed_scope):
                    self.b.update_scope_state(scope, conversation_id=other_cid)
                    self.assertIsNone(self.guard(FakeSession(other_cid), conv=other_cid, scope_key=scope)[2])
                self.reload_bridge()
                retry = FakeSession(cid)
                self.assertIsNotNone(self.guard(retry, conv=cid)[2])
                self.assertEqual([], retry.sent)

    def test_c8_invalid_canonical_evidence_survives_reload_and_blocks(self):
        for invalid in (None, [], {self.cid: None}, {self.cid: {"cid": "different", "history": {}}},
                        {self.cid: {"cid": self.cid, "history": {"cid": "different"}}}):
            with self.subTest(invalid=invalid):
                self.b.state["provider_reply_gate_by_cid"] = invalid
                self.b.save_state()
                self.reload_bridge()
                retry = FakeSession(self.cid)
                self.assertIsNotNone(self.guard(retry)[2])
                self.assertEqual([], retry.sent)

    def test_c8_continuity_receipt_is_shared_across_scopes(self):
        self.path.write_bytes(encoded(planners(79)))
        self.assertIsNone(self.guard(FakeSession(self.cid))[2])
        self.path.write_bytes(encoded([checkpoint()]))
        retry = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(retry, scope_key="web:fixture-session")[2])
        self.assertEqual([], retry.sent)

    def test_c4_default_off_unmapped_and_invalid_config(self):
        self.b.PROVIDER_REPLY_POLICY = gate.parse_policy()
        sess = FakeSession("not-a-real-cid")
        self.assertIsNone(self.guard(sess)[2])
        self.b.PROVIDER_REPLY_POLICY = gate.parse_policy('{"relay":80}')
        sess._gateway_id = "other"
        self.assertIsNone(self.guard(sess)[2])
        self.b.PROVIDER_REPLY_POLICY = gate.parse_policy('{"relay":true}')
        self.assertIsNotNone(self.guard(sess)[2])
        self.assertEqual([], sess.sent)

    def test_c5_c6_unsupported_unknown_readonly_disabled_no_probe_or_evict(self):
        for case in ("transcript", "compact", "unknown", "readonly", "guest", "disabled"):
            with self.subTest(case=case):
                self.reset_gate_receipts(auto_compact=case != "disabled")
                sess = FakeSession(self.cid)
                if case == "transcript":
                    sess.capabilities.supports_transcript_liveness = False
                if case == "compact":
                    sess.capabilities.supports_compact = False
                if case == "unknown":
                    sess.capabilities = None
                if case == "readonly":
                    sess.readonly = True
                if case == "guest":
                    sess.trust_level = "readonly_guest"
                self.assertIsNotNone(self.guard(sess)[2])
                self.assertEqual([], sess.sent)
        self.invalid.assert_not_called()

    def test_c6_actual_readonly_cid_not_parent_owner_history(self):
        child = str(uuid.uuid4())
        child_path = Path(self.b.BRAIN_ROOT) / child / ".system_generated/logs/transcript.jsonl"
        child_path.parent.mkdir(parents=True)
        child_path.write_bytes(encoded(planners(79)))
        owner = self.path.read_bytes()
        sess = FakeSession(child)
        sess.readonly = True
        self.assertIsNone(self.guard(sess, scope_key=self.skey+":ro:7", readonly=True)[2])
        self.assertEqual(owner, self.path.read_bytes())
        self.assertIsNone(self.b.get_scope_value(self.skey, "provider_reply_gate"))

    def test_c7_fallback_into_limited_route_guards_before_send(self):
        self.b.update_scope_state(self.skey, fallback_models=["fallback-model"])
        first = FakeSession(self.cid, route="other", task_results=[{"status":"ERROR", "error":"429 RESOURCE_EXHAUSTED"}])
        second = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
        calls, _, _ = self.run_turn([first, second], recover=False)
        self.assertEqual(2, len(calls))
        self.assertEqual([False], [raw for _, raw in first.sent])
        self.assertEqual([True, False], [raw for _, raw in second.sent])

    def test_c7_continuation_is_guarded_on_current_session(self):
        sess = FakeSession(self.cid)
        text, result = self.b._attempt_empty_reply_continuation(sess, conv=self.cid, exec_skey=self.skey,
            mode="safe", active_model="fixture-model", effort=None, project=None, workdir=self.tmp,
            readonly=False, untrusted=True, is_worktree=True, my_turn_gen=None)
        self.assertEqual("", text)
        self.assertTrue(result["provider_reply_gate_blocked"])
        self.assertEqual([("/compact", True)], sess.sent)

    def test_c8_reload_recounts_and_detects_truncation_replacement(self):
        self.path.write_bytes(encoded([checkpoint()] + planners(78)))
        sess = FakeSession(self.cid)
        self.assertIsNone(self.guard(sess)[2])
        self.b._last_compacted_line.clear()
        self.reload_bridge()
        self.append(planners(1))
        sess.on_compact = lambda: self.append([checkpoint()])
        self.assertTrue(self.guard(sess)[1])
        self.assertIsNone(self.guard(sess)[2])
        self.path.write_bytes(encoded([checkpoint()]))
        self.assertIsNotNone(self.guard(sess)[2])

    def test_c8_missing_malformed_symlink_history_and_new_session(self):
        for raw in (b'', b'[]\n', b'"string"\n', b'{"type":"PLANNER_RESPONSE"}', b'bad\n'):
            with self.subTest(raw=raw):
                self.path.write_bytes(raw)
                self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])
        self.path.unlink()
        self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])
        target = Path(self.tmp) / "outside.jsonl"
        target.write_bytes(encoded(planners(1)))
        self.path.symlink_to(target)
        self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])
        self.assertIsNone(self.guard(FakeSession(None), conv=None)[2])
        self.assertIsNotNone(self.guard(FakeSession(None))[2])

    def test_pending_crash_fences_checkpoint_until_later_manual_compact(self):
        before = self.b._reply_gate_history(self.cid)
        self.b._reply_gate_remember(self.skey, self.cid, before, failure_line=before.lines, pending=True)
        self.append([checkpoint()])  # completed checkpoint but no surviving result proof
        self.reload_bridge()
        sess = FakeSession(self.cid)
        self.assertIsNotNone(self.guard(sess)[2])
        self.assertIsNotNone(self.guard(sess)[2])
        self.append([checkpoint()])
        self.assertIsNone(self.guard(sess)[2])
        self.assertEqual([], sess.sent)

    def test_manual_and_token_compact_strict_only_for_configured_route(self):
        for valid in (False, True):
            with self.subTest(valid=valid):
                self.path.write_bytes(encoded(planners(80)))
                self.reset_gate_receipts()
                self.b._last_compacted_line.clear()
                sess = FakeSession(self.cid, on_compact=(lambda: self.append([checkpoint()])) if valid else None)
                with mock.patch.object(self.b, "_acquire_session", return_value=(sess, True)):
                    ok, _, _ = self.b._execute_compact_on_session(self.skey, self.cid, "safe", "fixture-model", None, None, self.tmp)
                self.assertEqual(valid, ok)
                self.assertEqual(valid, self.cid in self.b._last_compacted_line)
                self.assertEqual([("/compact", True)], sess.sent)
                if not valid:
                    self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])

    def test_manual_compact_transport_identity_failures_stay_generic_and_fenced(self):
        cases = ("send_exception", "event_exception", "invalid_event", "foreign_init",
                 "foreign_event", "changed_cid", "cancel", "timeout")
        for case in cases:
            with self.subTest(case=case):
                self.path.write_bytes(encoded(planners(80)))
                self.reset_gate_receipts()
                self.b._last_compacted_line.clear()
                self.invalid.reset_mock()
                sess = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
                patches = []
                if case == "send_exception":
                    def fail_send():
                        self.append([checkpoint()])
                        raise RuntimeError("fixture-private-upstream-details")
                    sess.on_compact = fail_send
                elif case == "event_exception":
                    sess.next_event = mock.Mock(side_effect=RuntimeError("fixture-private-upstream-details"))
                elif case == "invalid_event":
                    sess.next_event = mock.Mock(return_value=["fixture-private-upstream-details"])
                elif case in ("foreign_init", "foreign_event"):
                    sess.events.append({"event": "init" if case == "foreign_init" else "step",
                                        "conversation_id": str(uuid.uuid4())})
                elif case == "changed_cid":
                    def change_cid():
                        self.append([checkpoint()])
                        sess.cid = str(uuid.uuid4())
                    sess.on_compact = change_cid
                elif case == "cancel":
                    def cancel():
                        self.append([checkpoint()])
                        self.b.cancel_requested = True
                    sess.on_compact = cancel
                elif case == "timeout":
                    patches.append(mock.patch.object(self.b.time, "monotonic", side_effect=[0, 121]))
                with ExitStack() as stack:
                    for patch in patches:
                        stack.enter_context(patch)
                    acquire = stack.enter_context(mock.patch.object(self.b, "_acquire_session", return_value=(sess, True)))
                    ok, _, error = self.b._execute_compact_on_session(
                        self.skey, self.cid, "safe", "fixture-model", None, None, self.tmp)
                self.b.cancel_requested = False
                self.assertFalse(ok)
                self.assertNotIn("fixture-private", error)
                self.assertNotIn(self.cid, self.b._last_compacted_line)
                self.assertEqual([("/compact", True)], sess.sent)
                acquire.assert_called_once()
                self.invalid.assert_called_once()
                retry = FakeSession(self.cid)
                self.assertIsNotNone(self.guard(retry)[2])
                self.assertEqual([], retry.sent)
                self.append([checkpoint()])
                self.assertIsNone(self.guard(retry)[2])

    def test_manual_compact_rejects_bad_checkpoint_and_never_uses_legacy_recovery(self):
        cases = {
            "error_with_checkpoint": ({"status": "ERROR", "error": "fixture-private-url"}, [checkpoint()]),
            "error_after_checkpoint": ({"status": "SUCCESS"}, [checkpoint(), {"type": "ERROR_MESSAGE"}]),
            "error_in_checkpoint": ({"status": "SUCCESS"}, [checkpoint(error="fixture-private-native-error")]),
            "no_reduction": ({"status": "SUCCESS"}, [checkpoint()] + planners(79)),
            "still_over_limit": ({"status": "SUCCESS"}, [checkpoint()] + planners(85)),
            "foreign_checkpoint": ({"status": "SUCCESS"}, [checkpoint(conversation_id=str(uuid.uuid4()))]),
        }
        for name, (result, extra) in cases.items():
            with self.subTest(name=name):
                self.path.write_bytes(encoded(planners(80)))
                self.reset_gate_receipts()
                self.b._last_compacted_line.clear()
                sess = FakeSession(self.cid, result=result, on_compact=lambda: self.append(extra))
                with mock.patch.object(self.b, "_acquire_session", return_value=(sess, True)) as acquire, \
                        mock.patch.object(self.b, "_is_recovered_attempt_error", return_value=True) as recovery:
                    ok, _, error = self.b._execute_compact_on_session(
                        self.skey, self.cid, "safe", "fixture-model", None, None, self.tmp)
                self.assertFalse(ok)
                self.assertNotIn("fixture-private", error)
                self.assertNotIn(self.cid, self.b._last_compacted_line)
                acquire.assert_called_once()
                recovery.assert_not_called()
                retry = FakeSession(self.cid)
                self.assertIsNotNone(self.guard(retry)[2])
                self.assertEqual([], retry.sent)

    def test_manual_compact_checks_configured_route_capabilities_before_sending(self):
        for case in ("unknown_transcript", "missing_capabilities", "foreign_session"):
            with self.subTest(case=case):
                self.reset_gate_receipts()
                sess = FakeSession(self.cid)
                if case == "unknown_transcript":
                    sess.capabilities.supports_transcript_liveness = None
                elif case == "missing_capabilities":
                    sess.capabilities = None
                else:
                    sess.cid = str(uuid.uuid4())
                with mock.patch.object(self.b, "_acquire_session", return_value=(sess, True)):
                    ok, _, _ = self.b._execute_compact_on_session(
                        self.skey, self.cid, "safe", "fixture-model", None, None, self.tmp)
                self.assertFalse(ok)
                self.assertEqual([], sess.sent)

    def test_same_model_retry_rechecks_changed_history_before_task(self):
        self.path.write_bytes(encoded(planners(79)))
        class AppendOnResult(FakeSession):
            def next_event(inner, timeout=0.25):
                ev = super().next_event(timeout)
                if ev.get("event") == "result":
                    self.append(planners(1))
                return ev
        first = AppendOnResult(self.cid, task_results=[{"status":"ERROR", "error":"oauth2: token refresh failed"}])
        second = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
        with mock.patch.object(self.b, "_sleep_interruptible", return_value=True):
            calls, _, _ = self.run_turn([first, second], recover=False)
        self.assertEqual(2, len(calls))
        self.assertTrue(calls[1][1]["force_new"])
        self.assertEqual([False], [raw for _, raw in first.sent])
        self.assertEqual([True, False], [raw for _, raw in second.sent])

    def test_warm_actual_cid_override_and_same_session_security_preserved(self):
        original = self.path.read_bytes()
        other_cid = str(uuid.uuid4())
        self.b.update_scope_state(self.skey, conversation_id=other_cid)
        sess = FakeSession(self.cid, on_compact=lambda: self.append([checkpoint()]))
        calls, _, _ = self.run_turn([sess], override_model="override-model",
                                  untrusted=True, trust_level="remote_untrusted", agent_origin="remote_test")
        self.assertEqual(1, len(calls))
        self.assertEqual("override-model", calls[0][0][3])
        self.assertEqual("remote_untrusted", calls[0][1]["trust_level"])
        self.assertEqual("remote_test", calls[0][1]["agent_origin"])
        self.assertTrue(calls[0][1]["untrusted"])
        self.assertEqual([True, False], [raw for _, raw in sess.sent])
        self.assertTrue(self.path.read_bytes().startswith(original))
        self.assertEqual("remote_untrusted", sess.trust_level)

    def test_continuation_block_propagates_as_error_instead_of_success_summary(self):
        self.path.write_bytes(encoded(planners(79)))
        class EmptyReply(FakeSession):
            def next_event(inner, timeout=0.25):
                event = super().next_event(timeout)
                if not inner.sent[-1][1]:
                    # No reply text in the appended planner entry to recover.
                    self.append([{"type":"PLANNER_RESPONSE", "tool_calls":[1]}])
                return event
        sess = EmptyReply(self.cid, task_results=[{"status":"SUCCESS", "response":"", "conversation_id":self.cid}])
        events = []
        with mock.patch.object(self.b, "_recover_turn_reply_from_transcript", return_value=""):
            self.run_turn([sess], event_sink=lambda kind, data: events.append((kind, data)))
        self.assertEqual([False, True], [raw for _, raw in sess.sent])
        terminal = [(kind, data) for kind, data in events if kind in ("done", "error")]
        self.assertEqual("error", terminal[-1][0])
        self.assertIn("门禁", terminal[-1][1]["error"])

    def _assert_continuation_failure(self, mode, *, configured=True):
        self.path.write_bytes(encoded(planners(1)))
        if not configured:
            self.b.PROVIDER_REPLY_POLICY = gate.parse_policy()
        owner = self
        class BrokenContinuation(FakeSession):
            def send_user_prompt(inner, prompt, raw_slash=False):
                if inner.sent and not raw_slash:
                    inner.sent.append((prompt, False))
                    if mode == "send_error":
                        raise OSError("fixture-private-transport")
                    if mode == "error_result":
                        inner.events.append({"event": "result", "result": {
                            "status": "ERROR", "error": "fixture-private-provider",
                            "response": "stale partial response", "conversation_id": owner.cid}})
                    return
                return super().send_user_prompt(prompt, raw_slash)
            def next_event(inner, timeout=0.25):
                if len(inner.sent) > 1:
                    if mode == "read_error":
                        raise OSError("fixture-private-read")
                    if mode == "timeout":
                        inner.expired = True
                        return None
                return super().next_event(timeout)
        sess = BrokenContinuation(self.cid, task_results=[{
            "status": "SUCCESS", "response": "", "conversation_id": self.cid}])
        sess.expired = False
        real_time = self.b.time.time
        events = []
        with mock.patch.object(self.b, "_recover_turn_reply_from_transcript", return_value=""), \
                mock.patch.object(self.b.time, "time", side_effect=lambda: real_time() + (600 if sess.expired else 0)), \
                mock.patch.object(self.b, "_build_empty_success_fallback_summary", return_value="legacy summary") as summary:
            self.run_turn([sess], event_sink=lambda k, d: events.append((k, d)))
        terminal = [(k, d) for k, d in events if k in ("done", "error")]
        self.assertEqual(1, len(terminal), terminal)
        if configured:
            self.assertEqual("error", terminal[0][0])
            self.assertNotIn("fixture-private", terminal[0][1]["error"])
            self.assertNotIn("stale partial", terminal[0][1]["error"])
            summary.assert_not_called()
            self.assertEqual("ERROR", self.b.get_scope_value(self.skey, "last_turn")["status"])
        else:
            self.assertEqual(("done", "SUCCESS"), (terminal[0][0], terminal[0][1]["status"]))

    def test_continuation_send_exception_propagates_error(self):
        self._assert_continuation_failure("send_error")

    def test_continuation_eof_propagates_error(self):
        self._assert_continuation_failure("eof")

    def test_continuation_timeout_propagates_error(self):
        self._assert_continuation_failure("timeout")

    def test_continuation_error_result_propagates_error(self):
        self._assert_continuation_failure("error_result")

    def test_continuation_read_exception_propagates_error(self):
        self._assert_continuation_failure("read_error")

    def test_unconfigured_continuation_retains_legacy_behavior(self):
        for mode in ("send_error", "eof", "timeout", "error_result"):
            with self.subTest(mode=mode):
                self._assert_continuation_failure(mode, configured=False)

    def test_save_failure_preserves_durable_fence_and_cleans_temporary_file(self):
        before = self.b._reply_gate_history(self.cid)
        self.b._reply_gate_remember(self.skey, self.cid, before, failure_line=before.lines, pending=True)
        path = Path(self.b.STATE_FILE)
        durable = path.read_bytes()
        self.append([checkpoint()])
        after = self.b._reply_gate_history(self.cid, before.evidence(self.cid))
        for stage in ("write", "fsync", "replace"):
            with self.subTest(stage=stage):
                durable = path.read_bytes()
                with ExitStack() as patches:
                    if stage == "write":
                        real_dump = json.dump
                        def failing_dump(value, stream, **kw):
                            if stream.name == str(path) + ".tmp":
                                stream.write('{"partial":')
                                raise OSError(errno.ENOSPC, "fixture no space")
                            return real_dump(value, stream, **kw)
                        patches.enter_context(mock.patch.object(self.b.json, "dump", side_effect=failing_dump))
                    else:
                        patches.enter_context(mock.patch.object(self.b.os, stage, side_effect=OSError(errno.ENOSPC, "fixture no space")))
                    with self.assertRaises(OSError):
                        self.b._reply_gate_remember(self.skey, self.cid, after, failure_line=after.lines)
                self.assertEqual(durable, path.read_bytes())
                self.assertFalse(Path(str(path) + ".tmp").exists())
                self.reload_bridge()
                self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])

    def test_corrupt_state_reload_fails_closed_and_survives_unrelated_save(self):
        path = Path(self.b.STATE_FILE)
        for raw in (b"", b"{bad", b"[]", b"null"):
            with self.subTest(raw=raw):
                path.write_bytes(raw)
                self.reload_bridge()
                self.path.write_bytes(encoded(planners(1)))
                retry = FakeSession(self.cid)
                self.assertIsNotNone(self.guard(retry)[2])
                self.assertIsNotNone(self.guard(FakeSession(None), conv=None)[2])
                self.assertEqual([], retry.sent)
                self.b.save_state()
                self.reload_bridge()
                self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])
                self.assertIsNone(self.guard(FakeSession(self.cid, route="other"))[2])

    def test_unreadable_state_reload_fails_closed(self):
        import builtins
        real_open = builtins.open
        def deny_state(name, *args, **kw):
            if str(name) == self.b.STATE_FILE and "w" not in (args[0] if args else kw.get("mode", "r")):
                raise PermissionError("fixture unreadable state")
            return real_open(name, *args, **kw)
        with mock.patch("builtins.open", side_effect=deny_state):
            self.reload_bridge()
        self.assertIsNotNone(self.guard(FakeSession(self.cid))[2])

    def test_c8_file_replacement_same_bytes_blocks_on_stable_receipt(self):
        self.path.write_bytes(encoded(planners(79)))
        sess = FakeSession(self.cid)
        self.assertIsNone(self.guard(sess)[2])
        swapped = self.path.with_suffix(".replacement")
        swapped.write_bytes(self.path.read_bytes())
        swapped.replace(self.path)
        self.assertIsNotNone(self.guard(sess)[2])

    def test_runtime_gate_export_registration(self):
        sys.path.insert(0, str(ROOT / "scripts"))
        import cli
        import verify_gate
        self.assertIn("provider_reply_gate.py", cli.RUNTIME_BRIDGE_FILES)
        self.assertIn("tests/test_provider_reply_gate.py", verify_gate.BRIDGE_TEST_FILES)


if __name__ == "__main__":
    unittest.main()

"""Wave 1 producer contract: no real browser, account or live service."""
from pathlib import Path
import json
import sys
import subprocess
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bridge"))
import studio_ipc


class TestWave1Producer(unittest.TestCase):
    def buffer(self, **kwargs):
        buf = studio_ipc.TurnEventBuffer(**kwargs)
        buf.create_turn("turn", owner_user_id=17)
        return buf

    def test_round2_package_import_create_and_append(self):
        # A fresh interpreter avoids the flat bridge.py imported by other test fixtures.
        result = subprocess.run([sys.executable, "-c", (
            "from bridge import studio_ipc; "
            "b=studio_ipc.TurnEventBuffer(); b.create_turn('t',owner_user_id=1); "
            "b.append('t','text_delta',{'delta':'hello'}); "
            "b.append('t','done',{'response':'hello'}); "
            "assert b.snapshot('t',1)['content']=='hello'"
        )], cwd=Path(__file__).resolve().parents[1], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_c2_empty_epoch_future_equal_and_evicted(self):
        buf = self.buffer()
        for after, epoch, reason in ((0, "old", "epoch_mismatch"), (1, buf.epoch, "future_cursor")):
            frame = next(buf.iter_events("turn", after_seq=after, epoch=epoch))
            self.assertEqual(frame["data"]["reason"], reason)
            self.assertEqual(frame["data"]["current_epoch"], buf.epoch)
            self.assertEqual(frame["data"]["current_seq"], 0)
        result = []
        thread = threading.Thread(target=lambda: result.extend(buf.iter_events("turn", epoch=buf.epoch)))
        thread.start()
        buf.append("turn", "done", {"response": "ok"})
        thread.join(1)
        self.assertFalse(thread.is_alive())
        self.assertEqual([f["event"] for f in result], ["done"])
        self.assertEqual(next(buf.iter_events("missing"))["data"]["reason"], "turn_evicted")

    def test_c3_frame_byte_edges_and_slow_consumer(self):
        for kwargs, payload in (({"max_events_per_turn": 3}, {"message": "x"}),
                                ({"max_bytes_per_turn": 1024}, {"message": "x" * 320})):
            buf = self.buffer(**kwargs)
            for _ in range(8):
                buf.append("turn", "status", payload)
            rec = buf.get_turn_info("turn")
            dropped = rec["dropped_before_seq"]
            self.assertGreater(dropped, 0)
            self.assertEqual(next(buf.iter_events("turn", after_seq=dropped - 1))["data"]["reason"], "buffer_overflow")
            self.assertEqual(next(buf.iter_events("turn", after_seq=dropped))["seq"], dropped + 1)
            consumer = buf.iter_events("turn", after_seq=dropped)
            next(consumer)
            for _ in range(8):
                buf.append("turn", "status", payload)
            for _ in range(rec["buffered_events"] - 1):
                next(consumer)
            self.assertEqual(next(consumer)["data"]["reason"], "buffer_overflow")
            self.assertLessEqual(buf.get_turn_info("turn")["buffered_bytes"], buf.max_bytes_per_turn)

    def test_c3_snapshot_atomic_watermark_with_concurrent_producer(self):
        buf = self.buffer(max_events_per_turn=4)
        barrier = threading.Barrier(2)
        def produce():
            barrier.wait()
            for _ in range(40):
                buf.append("turn", "text_delta", {"delta": "normal text " * 70})
            buf.append("turn", "done", {"response": ""})
        producer = threading.Thread(target=produce)
        producer.start()
        barrier.wait()
        snapshot = buf.snapshot("turn", 17)
        producer.join(2)
        replay = list(buf.iter_events("turn", after_seq=snapshot["snapshot_seq"], epoch=snapshot["epoch"]))
        if replay and replay[0]["event"] == "resync_required":
            snapshot = buf.snapshot("turn", 17)
            replay = list(buf.iter_events("turn", after_seq=snapshot["snapshot_seq"], epoch=snapshot["epoch"]))
        final = snapshot["content"] + "".join(f["data"].get("delta", "") for f in replay if f["event"] == "text_delta")
        self.assertEqual(final, "normal text " * 70 * 40)
        self.assertIsNone(buf.snapshot("turn", 18))
        snapshot["tool_calls"].append({"name": "not shared"})
        self.assertEqual(buf.snapshot("turn", 17)["tool_calls"], [])

    def test_c4_every_delivered_cursor_replays_identical_redacted_sequence(self):
        buf = self.buffer()
        secret = "ghp_" + "EXAMPLE_ONLY_SYNTHETIC_SECRET_12345"
        script = [
            ("text_delta", {"delta": "ordinary prefix " * 50 + secret[:9]}),
            ("thinking", {"delta": "thinking start " * 50}),
            ("tool_use", {"tool_name": "example"}),
            ("text_delta", {"delta": secret[9:] + " ordinary tail"}),
            ("tool_result", {"tool_name": "example"}),
            ("thinking", {"delta": "thinking tail"}),
            ("done", {"response": "complete"}),
        ]
        for kind, data in script:
            buf.append("turn", kind, data)
        baseline = list(buf.iter_events("turn"))
        seqs = [f["seq"] for f in baseline]
        self.assertEqual(seqs, sorted(set(seqs)))
        self.assertNotIn(secret, json.dumps(baseline))
        self.assertIn("[REDACTED]", json.dumps(baseline))
        for i, frame in enumerate(baseline):
            replay = list(buf.iter_events("turn", after_seq=frame["seq"], epoch=buf.epoch))
            self.assertEqual(baseline[:i+1] + replay, baseline)
        text = "".join(f["data"].get("delta", "") for f in baseline if f["event"] == "text_delta")
        self.assertEqual(text, "ordinary prefix " * 50 + "[REDACTED] ordinary tail")
        self.assertEqual(buf.snapshot("turn", 17)["content"], text)
        self.assertEqual([f["event"] for f in baseline].count("done"), 1)
        self.assertEqual([f["event"] for f in baseline].count("tool_use"), 1)

    def test_c8_frame_byte_turn_and_snapshot_bounds_fail_explicitly(self):
        buf = self.buffer(max_turns=2, max_events_per_turn=8, max_bytes_per_turn=1024)
        buf.append("turn", "status", {"message": "x" * 20000})
        frames = list(buf.iter_events("turn"))
        self.assertEqual(frames[-1]["event"], "error")
        self.assertEqual(frames[-1]["data"]["error"], "turn_frame_limit")
        self.assertLessEqual(buf.get_turn_info("turn")["buffered_bytes"], 1024)
        for i in range(10):
            buf.create_turn(str(i), owner_user_id=17)
        self.assertLessEqual(len(buf._turns), 2)
        self.assertIsNone(buf.snapshot("turn", 17))

    def test_c8_snapshot_and_tools_cap_and_large_unicode_delta(self):
        buf = self.buffer()
        with mock.patch.object(studio_ipc, "MAX_TURN_SNAPSHOT_BYTES", 1024):
            buf.append("turn", "text_delta", {"delta": "🙂" * 600})
        self.assertEqual(buf.snapshot("turn", 17)["terminal"]["error"], "turn_snapshot_limit")
        buf = self.buffer()
        buf.append("turn", "text_delta", {"delta": "🙂" * 10000})
        buf.append("turn", "done", {"response": ""})
        frames = list(buf.iter_events("turn"))
        self.assertEqual("".join(f["data"].get("delta", "") for f in frames), "🙂" * 10000)
        for frame in frames:
            self.assertLessEqual(len(json.dumps(frame, ensure_ascii=False).encode()), studio_ipc.MAX_TURN_FRAME_BYTES)
        buf = self.buffer()
        for _ in range(257):
            buf.append("turn", "tool_use", {"tool_name": "tool"})
        self.assertEqual(buf.snapshot("turn", 17)["terminal"]["error"], "turn_tool_limit")

    def test_c8_large_real_producer_terminal_uses_authoritative_snapshot(self):
        text = "answer🙂" * 3500
        for kind, key in (("done", "response"), ("aborted", "partial_text")):
            for with_delta in (False, True):
                with self.subTest(kind=kind, with_delta=with_delta):
                    buf = self.buffer()
                    if with_delta:
                        buf.append("turn", "text_delta", {"delta": "partial draft"})
                    buf.append("turn", kind, {key: text, "conversation_id": "conv"})
                    frames = list(buf.iter_events("turn"))
                    self.assertEqual(frames[-1]["event"], kind)
                    self.assertTrue(frames[-1]["data"]["snapshot_required"])
                    self.assertNotIn(key, frames[-1]["data"])
                    snap = buf.snapshot("turn", 17)
                    self.assertEqual(snap["status"], kind)
                    self.assertEqual(snap["content"], text)
                    self.assertEqual(snap["snapshot_seq"], frames[-1]["seq"])
                    self.assertLessEqual(len(json.dumps(frames[-1]).encode()), studio_ipc.MAX_TURN_FRAME_BYTES)
        buf = self.buffer()
        with mock.patch.object(studio_ipc, "MAX_TURN_SNAPSHOT_BYTES", 1024):
            buf.append("turn", "done", {"response": "x" * 20000})
        self.assertEqual(buf.snapshot("turn", 17)["terminal"]["error"], "turn_snapshot_limit")

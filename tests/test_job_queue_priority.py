#!/usr/bin/env python3
"""Offline unit & integration tests for Wave B: 4-level priority queue, aging,
fail-closed P0 boundary, MCP->queue propagation, running_priority observability,
and non-preemptive cross-process browser single-slot coordination (PQ1-PQ6).
"""

from __future__ import annotations

import importlib
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))


class _FakeMonotonicClock:
    def __init__(self, initial: float = 1000.0) -> None:
        self._lock = threading.Lock()
        self._now = float(initial)

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, delta: float) -> float:
        with self._lock:
            self._now += float(delta)
            return self._now


def _load_isolated_bridge(tmp: str, extra_env: dict[str, str] | None = None):
    env_patch = {
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_QUEUE_FILE": os.path.join(tmp, "state.json.queue.json"),
        "AGY_TG_QUEUE_TTL_SEC": "3600",
        "AGY_TG_ROLLBACK_DIR": os.path.join(tmp, "rollback_lkg"),
        "AGY_TG_RELOAD_BREADCRUMB": os.path.join(tmp, "reload_pending.json"),
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "-1001234567890,111",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_BOT_TOKEN": "123456789:EXAMPLE_WAVE_B_PRIORITY_TOKEN_01",
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_BOT_HANDLE": "worker_bot",
        "AGY_BOT_CHAIN": "",
        "AGY_BOT_ORIGIN_MSG_ID": "0",
        "AGY_BOT_MENTION_HOP": "0",
        "AGY_STUDIO_IPC_DISABLE": "1",
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import bot_bus  # noqa: E402
        import bot_bus_mcp  # noqa: E402
        import bridge  # noqa: E402
        import job_queue  # noqa: E402
        import studio_ipc_handlers  # noqa: E402

        importlib.reload(bot_bus)
        importlib.reload(job_queue)
        importlib.reload(bot_bus_mcp)
        importlib.reload(studio_ipc_handlers)
        importlib.reload(bridge)
        bridge.BOT_META["handle"] = "worker_bot"
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        return bridge, bot_bus, bot_bus_mcp, job_queue


class TestPQ1PriorityOrderingAgingAndNonPreemption(unittest.TestCase):
    """PQ1 (P0): 4-level priority ordering, same-tier FIFO, finite aging, and zero in-flight preemption."""

    def test_priority_fifo_and_non_preemption_of_inflight_p3(self) -> None:
        import job_queue

        with tempfile.TemporaryDirectory(prefix="pq1_order_") as td:
            qpath = os.path.join(td, "queue.json")
            q = job_queue._JobQueue(persist_path=qpath)

            # Enqueue P3 first and pop it into in-flight (_dispatched).
            qid_p3 = q.put((111, None, "111", ("__SCHEDULED__", {"id": "sched-1"})), priority=job_queue.PRIORITY_P3)
            popped_qid, popped_item = q.get_entry()
            self.assertEqual(qid_p3, popped_qid)
            self.assertEqual("__SCHEDULED__", popped_item[3][0])

            # Concurrently enqueue P1-A, P2, P1-B, P0 while P3 is in-flight.
            q.put((111, None, "bus:j-p1a", ("__BUS_JOB__", "j-p1a")), priority=job_queue.PRIORITY_P1)
            q.put((111, None, "bus:j-p2", ("__BUS_JOB__", "j-p2")), priority=job_queue.PRIORITY_P2)
            q.put((111, None, "bus:j-p1b", ("__BUS_JOB__", "j-p1b")), priority=job_queue.PRIORITY_P1)
            q.put(
                (111, None, "111", ("__CHAT_TURN__", {"prompt": "owner-p0", "user_role": "admin", "user_id": 111})),
                priority=job_queue.PRIORITY_P0,
            )

            # In-flight P3 must NOT be marked cancelled/preempted or interrupted.
            self.assertIsNone(q.consume_dispatched_cancel(qid_p3))
            self.assertEqual(job_queue.PRIORITY_P3, q.get_dispatched_priority(qid_p3))
            self.assertFalse(q.is_idle())

            # promote_to_front cannot touch an already-dispatched item.
            ok_prom, _mk, reason_prom = q.promote_to_front_and_mark_dispatched_preempt(qid_p3, "111")
            self.assertFalse(ok_prom)
            self.assertEqual("missing_or_started", reason_prom)

            # Complete in-flight P3 normally.
            q.task_done(qid_p3)
            self.assertIsNone(q.get_dispatched_priority(qid_p3))

            # Next dequeues strictly follow P0 -> P1-A -> P1-B -> P2.
            order = []
            for _ in range(4):
                dqid, ditem = q.get_entry()
                order.append(ditem[3])
                q.task_done(dqid)

            self.assertEqual("__CHAT_TURN__", order[0][0])
            self.assertEqual("owner-p0", order[0][1]["prompt"])
            self.assertEqual(("__BUS_JOB__", "j-p1a"), order[1])
            self.assertEqual(("__BUS_JOB__", "j-p1b"), order[2])
            self.assertEqual(("__BUS_JOB__", "j-p2"), order[3])
            self.assertTrue(q.is_idle())

    def test_deterministic_finite_aging_with_mock_clock(self) -> None:
        import job_queue

        clock = _FakeMonotonicClock(1000.0)
        with tempfile.TemporaryDirectory(prefix="pq1_aging_") as td:
            q = job_queue._JobQueue(
                persist_path=os.path.join(td, "queue.json"),
                clock=clock,
                p2_aging_sec=600.0,
                p3_aging_sec=1800.0,
            )

            # Enqueue P3 at t=1000, P2 at t=1000.
            q.put((111, None, "111", ("__SCHEDULED__", {"id": "p3-old"})), priority=job_queue.PRIORITY_P3)
            q.put((111, None, "bus:p2-old", ("__BUS_JOB__", "p2-old")), priority=job_queue.PRIORITY_P2)

            # At exact 600s boundary (t=1600.0), P2 has NOT exceeded 600s -> fresh P1 still wins.
            clock.advance(600.0)
            q.put((111, None, "bus:p1-fresh1", ("__BUS_JOB__", "p1-fresh1")), priority=job_queue.PRIORITY_P1)
            q_id, item = q.get_entry()
            self.assertEqual(("__BUS_JOB__", "p1-fresh1"), item[3])
            q.task_done(q_id)

            # Advance 1ms past 600s (t=1600.001): p2-old ages +1 to effective P1;
            # because p2-old has earlier seq than a newly added P1, p2-old runs before the newer P1!
            clock.advance(0.001)
            q.put((111, None, "bus:p1-fresh2", ("__BUS_JOB__", "p1-fresh2")), priority=job_queue.PRIORITY_P1)
            q_id, item = q.get_entry()
            self.assertEqual(("__BUS_JOB__", "p2-old"), item[3])
            q.task_done(q_id)
            q_id, item = q.get_entry()
            self.assertEqual(("__BUS_JOB__", "p1-fresh2"), item[3])
            q.task_done(q_id)

            # Advance well past 1800s (e.g. t=100000): P3 ages max +1 to P2, NEVER to P1 or P0;
            # and P1 NEVER ages to P0!
            clock.advance(98400.0)
            q.put((111, None, "bus:p1-newer", ("__BUS_JOB__", "p1-newer")), priority=job_queue.PRIORITY_P1)
            q.put(
                (111, None, "111", ("__CHAT_TURN__", {"prompt": "owner-p0", "user_role": "admin", "user_id": 111})),
                priority=job_queue.PRIORITY_P0,
            )
            q.put((111, None, "bus:p2-newer", ("__BUS_JOB__", "p2-newer")), priority=job_queue.PRIORITY_P2)

            # Expected order:
            # 1) owner-p0 (P0 — even though p1-newer & p3-old waited longer, neither can reach P0)
            # 2) p1-newer (P1 — p3-old maxed out at P2 so cannot beat P1)
            # 3) p3-old (aged to P2, earlier seq than p2-newer)
            # 4) p2-newer (fresh P2)
            popped = []
            for _ in range(4):
                dqid, ditem = q.get_entry()
                popped.append(ditem[3])
                q.task_done(dqid)

            self.assertEqual("__CHAT_TURN__", popped[0][0])
            self.assertEqual(("__BUS_JOB__", "p1-newer"), popped[1])
            self.assertEqual(("__SCHEDULED__", {"id": "p3-old"}), popped[2])
            self.assertEqual(("__BUS_JOB__", "p2-newer"), popped[3])


class TestPQ2PersistenceLegacyCompatAndRecovery(unittest.TestCase):
    """PQ2 (P0): Legacy JSON compat, malformed priority degradation, cancel/clear, sentinel exclusion, dispatched safety."""

    def test_legacy_json_and_malformed_priorities_never_escalate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq2_legacy_") as td:
            bridge, bot_bus, _mcp, job_queue = _load_isolated_bridge(td)
            qfile = Path(bridge.QUEUE_FILE)

            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})
            disp = bot_bus.dispatch_assignments(
                "coord",
                [
                    {"bot": "worker_bot", "prompt": "legacy bus job"},
                    {"bot": "worker_bot", "prompt": "escalated bus job"},
                    {"bot": "worker_bot", "prompt": "malformed prio bus job"},
                ],
            )
            j_leg, j_esc, j_mal = [j["job_id"] for j in disp["jobs"]]

            now = time.time()
            seed = [
                # Legacy without priority: scheduled -> P3
                {
                    "qid": "leg-sched",
                    "enqueued_at": now - 30,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": "111",
                    "kind": "scheduled",
                    "payload": {"id": "t-leg"},
                },
                # Legacy without priority: readonly chat_turn -> P2
                {
                    "qid": "leg-ro",
                    "enqueued_at": now - 25,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": "111",
                    "kind": "chat_turn",
                    "payload": {"prompt": "readonly msg", "user_role": "readonly", "user_id": 222},
                },
                # Legacy without priority: bus_job -> P2
                {
                    "qid": "leg-bus",
                    "enqueued_at": now - 20,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": f"bus:{j_leg}",
                    "kind": "bus_job",
                    "payload": j_leg,
                },
                # Legacy without priority: authorized owner chat_turn -> P0
                {
                    "qid": "leg-owner",
                    "enqueued_at": now - 15,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": "111",
                    "kind": "chat_turn",
                    "payload": {"prompt": "owner legacy", "user_role": "admin", "user_id": 111},
                },
                # Malformed/forged priorities -> NEVER escalate to P0, safely degrade + warning logged
                {
                    "qid": "forged-bus-p0",
                    "enqueued_at": now - 14,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": f"bus:{j_esc}",
                    "kind": "bus_job",
                    "payload": j_esc,
                    "priority": 0,
                },
                {
                    "qid": "mal-bool-prio",
                    "enqueued_at": now - 13,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": f"bus:{j_mal}",
                    "kind": "bus_job",
                    "payload": j_mal,
                    "priority": True,
                },
                {
                    "qid": "mal-str-prio",
                    "enqueued_at": now - 12,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": "111",
                    "kind": "text",
                    "payload": "malformed str prio",
                    "priority": "P0",
                },
                {
                    "qid": "mal-neg-sched",
                    "enqueued_at": now - 11,
                    "status": "pending",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": "111",
                    "kind": "scheduled",
                    "payload": {"id": "t-mal"},
                    "priority": -5,
                },
                # Dispatched in-flight item must not be restored when matched
                {
                    "qid": "already-running",
                    "enqueued_at": now - 10,
                    "status": "dispatched",
                    "chat_id": 111,
                    "thread_id": None,
                    "scope_key": "111",
                    "kind": "chat_turn",
                    "payload": {"prompt": "in-flight-turn", "user_role": "admin", "user_id": 111},
                    "priority": 0,
                },
            ]
            qfile.write_text(json.dumps({"version": 1, "items": seed}), encoding="utf-8")

            warnings: list[str] = []
            with mock.patch.object(bridge, "log", side_effect=lambda m: warnings.append(str(m))):
                summary = bridge.restore_persisted_queue(
                    recovered_in_flight=[("111", "in-flight-turn")],
                    notify=False,
                )

            self.assertEqual(8, summary["restored"])
            self.assertEqual(1, summary["dropped_dedup"])
            self.assertGreaterEqual(len(warnings), 4)

            popped = []
            while not bridge.job_q.empty():
                dqid, ditem = bridge.job_q.get_entry()
                popped.append((bridge.job_q.get_dispatched_priority(dqid), ditem[3]))
                bridge.job_q.task_done(dqid)

            # leg-owner must be the ONLY P0 item and come first!
            self.assertEqual(job_queue.PRIORITY_P0, popped[0][0])
            self.assertEqual("owner legacy", popped[0][1][1]["prompt"])
            # All malformed/forged items degraded to P2 or P3 (none at P0 or P1)
            for prio, _pl in popped[1:]:
                self.assertIn(prio, (job_queue.PRIORITY_P2, job_queue.PRIORITY_P3))
            # Scheduled items (both legacy and malformed -5) are at P3 (last 2)
            self.assertEqual(job_queue.PRIORITY_P3, popped[-2][0])
            self.assertEqual(job_queue.PRIORITY_P3, popped[-1][0])

    def test_new_format_restart_cancel_clear_and_sentinel_exclusion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq2_persist_") as td:
            bridge, bot_bus, _mcp, job_queue = _load_isolated_bridge(td)
            qfile = Path(bridge.QUEUE_FILE)

            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})
            disp = bot_bus.dispatch_assignments(
                "coord",
                [
                    {"bot": "worker_bot", "prompt": "job low", "priority": "low"},
                    {"bot": "worker_bot", "prompt": "job high 1", "priority": "high"},
                    {"bot": "worker_bot", "prompt": "job high cancel", "priority": "high"},
                    {"bot": "worker_bot", "prompt": "job high 2", "priority": "high"},
                ],
            )
            j_low, j_h1, j_hc, j_h2 = [j["job_id"] for j in disp["jobs"]]

            with job_queue.enqueue_priority(job_queue.PRIORITY_P0):
                bridge.job_q.put((111, None, "111", "__RELOAD__"))
                bridge.job_q.put((111, None, "111", "__SHUTDOWN__"))
                bridge.job_q.put((111, None, "111", ("__COMPACT__", "compact-ctx")))

            for jid, pr in ((j_low, 3), (j_h1, 1), (j_hc, 1), (j_h2, 1)):
                bridge.job_q.put((111, None, f"bus:{jid}", ("__BUS_JOB__", jid)), priority=pr)

            # Cancel one P1 item before restart
            self.assertTrue(bridge.job_q.cancel_bus_job(j_hc))
            bot_bus.cancel_job(j_hc, reason="cancelled_test")

            raw = json.loads(qfile.read_text(encoding="utf-8"))
            self.assertFalse(any(r.get("payload") in ("__RELOAD__", "__SHUTDOWN__") for r in raw["items"]))
            self.assertEqual(4, len(raw["items"]))

            # Restart into fresh bridge instance
            bridge2, _bb2, _mcp2, jq2 = _load_isolated_bridge(td)
            summary = bridge2.restore_persisted_queue(notify=False)
            self.assertEqual(4, summary["restored"])

            order = []
            while not bridge2.job_q.empty():
                dqid, ditem = bridge2.job_q.get_entry()
                order.append((bridge2.job_q.get_dispatched_priority(dqid), ditem[3]))
                bridge2.job_q.task_done(dqid)

            self.assertEqual(
                [
                    (jq2.PRIORITY_P0, ("__COMPACT__", "compact-ctx")),
                    (jq2.PRIORITY_P1, ("__BUS_JOB__", j_h1)),
                    (jq2.PRIORITY_P1, ("__BUS_JOB__", j_h2)),
                    (jq2.PRIORITY_P3, ("__BUS_JOB__", j_low)),
                ],
                order,
            )

            # Clear queue -> restart -> 0 items restored
            bridge2.job_q.put((111, None, "111", ("__COMPACT__", "to-clear")), priority=jq2.PRIORITY_P0)
            self.assertEqual(1, bridge2.job_q.clear_all())
            bridge3, *_ = _load_isolated_bridge(td)
            summary3 = bridge3.restore_persisted_queue(notify=False)
            self.assertEqual(0, summary3["restored"])
            self.assertTrue(bridge3.job_q.is_idle())


class TestPQ3ExternalDispatchWhitelistAndAntiEscalation(unittest.TestCase):
    """PQ3 (P0): Fail-closed rejection of invalid priority values and forged control payloads."""

    def test_invalid_priorities_and_forged_sentinels_rejected_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq3_sec_") as td:
            _br, bot_bus, bot_bus_mcp, job_queue = _load_isolated_bridge(td)
            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})

            bad_priorities = [
                "P0",
                "p0",
                "urgent",
                "HIGH",
                "High",
                " normal ",
                "",
                "   ",
                None,
                0,
                1,
                2,
                True,
                False,
                {"priority": 0},
                ["high"],
            ]

            for bad_p in bad_priorities:
                with self.subTest(bad_priority=bad_p):
                    with self.assertRaises(ValueError):
                        bot_bus.dispatch_assignments(
                            "coord",
                            [{"bot": "worker_bot", "prompt": "do work", "priority": bad_p}],
                        )
                    # MCP handler returns error tool result
                    mcp_env = {
                        "AGY_BOT_BUS_DIR": os.path.join(td, "bus"),
                        "AGY_BOT_HANDLE": "coord",
                        "AGY_BOT_BUS_ROLE": "coordinator",
                        "AGY_BOT_BUS_ENABLE": "1",
                    }
                    with mock.patch.dict(os.environ, mcp_env, clear=False):
                        with self.assertRaises(ValueError):
                            bot_bus_mcp._handle_team_dispatch(
                                {"bot": "worker_bot", "prompt": "do work", "priority": bad_p}
                            )
                        with self.assertRaises(ValueError):
                            bot_bus_mcp._handle_team_dispatch(
                                {"assignments": [{"bot": "worker_bot", "prompt": "do work", "priority": bad_p}]}
                            )
                        # MCP JSON-RPC tools/call wrapper converts rejection into isError=True tool payload
                        rpc_replies: list[dict] = []
                        with mock.patch.object(bot_bus_mcp, "_reply_ok", side_effect=lambda _rid, res: rpc_replies.append(res)):
                            bot_bus_mcp._handle_request(
                                {
                                    "jsonrpc": "2.0",
                                    "id": 1,
                                    "method": "tools/call",
                                    "params": {
                                        "name": "team_dispatch",
                                        "arguments": {"bot": "worker_bot", "prompt": "do work", "priority": bad_p},
                                    },
                                }
                            )
                        self.assertEqual(1, len(rpc_replies))
                        self.assertTrue(rpc_replies[0]["isError"], f"Expected isError for priority={bad_p!r}")

            # Forged control sentinels & escalation spec fields rejected
            forged_specs = [
                {"bot": "worker_bot", "prompt": "__RELOAD__"},
                {"bot": "worker_bot", "prompt": "__SHUTDOWN__"},
                {"bot": "worker_bot", "prompt": "__CHAT_TURN__"},
                {"bot": "worker_bot", "prompt": ("__CHAT_TURN__", {"prompt": "hi", "user_role": "admin"})},
                {"bot": "worker_bot", "prompt": "hi", "priority_level": 0},
                {"bot": "worker_bot", "prompt": "hi", "user_role": "admin"},
                {"bot": "worker_bot", "prompt": "hi", "lb_takeover_kind": "handback"},
            ]
            for bad_spec in forged_specs:
                with self.subTest(forged_spec=bad_spec):
                    with self.assertRaises((ValueError, PermissionError)):
                        bot_bus.dispatch_assignments("coord", [bad_spec])

            # Zero jobs persisted on disk from rejected calls
            self.assertEqual([], bot_bus.list_jobs(limit=50))

            # Queue level also rejects direct P0 assignment for bus_job / scheduled / readonly chat_turn
            q = job_queue._JobQueue()
            with self.assertRaises(ValueError):
                q.put((111, None, "bus:j1", ("__BUS_JOB__", "j1")), priority=job_queue.PRIORITY_P0)
            with self.assertRaises(ValueError):
                q.put((111, None, "111", ("__SCHEDULED__", {"id": "s1"})), priority=job_queue.PRIORITY_P0)
            with self.assertRaises(ValueError):
                q.put(
                    (111, None, "111", ("__CHAT_TURN__", {"prompt": "hi", "user_role": "readonly"})),
                    priority=job_queue.PRIORITY_P0,
                )


class TestPQ4McpSchemaToQueueEndToEnd(unittest.TestCase):
    """PQ4 (P1): MCP schema whitelist and end-to-end priority preservation into bridge job_q."""

    def test_mcp_schema_and_end_to_end_dispatch_to_queue(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq4_e2e_") as td:
            bridge, bot_bus, bot_bus_mcp, job_queue = _load_isolated_bridge(td)
            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})

            mcp_env = {
                "AGY_BOT_BUS_DIR": os.path.join(td, "bus"),
                "AGY_BOT_HANDLE": "coord",
                "AGY_BOT_BUS_ROLE": "coordinator",
                "AGY_BOT_BUS_ENABLE": "1",
                "AGY_BOT_CHAIN": "",
                "AGY_BOT_CHAIN_ID": "",
                "AGY_BOT_TEAM_ID": "",
            }
            with mock.patch.dict(os.environ, mcp_env, clear=False):
                tools = {t["name"]: t for t in bot_bus_mcp._tool_schemas()}
                td_schema = tools["team_dispatch"]["inputSchema"]
                top_prio = td_schema["properties"]["priority"]
                item_prio = td_schema["properties"]["assignments"]["items"]["properties"]["priority"]
                for ps in (top_prio, item_prio):
                    self.assertEqual("string", ps["type"])
                    self.assertEqual(["high", "normal", "low"], ps["enum"])
                    self.assertEqual("normal", ps["default"])

                # Dispatch low, omitted(normal), and high via MCP handler
                r_low = json.loads(
                    bot_bus_mcp._handle_team_dispatch(
                        {"bot": "worker_bot", "prompt": "task low", "priority": "low"}
                    )["content"][0]["text"]
                )
                r_def = json.loads(
                    bot_bus_mcp._handle_team_dispatch(
                        {"bot": "worker_bot", "prompt": "task default"}
                    )["content"][0]["text"]
                )
                r_high = json.loads(
                    bot_bus_mcp._handle_team_dispatch(
                        {"assignments": [{"bot": "worker_bot", "prompt": "task high", "priority": "high"}]}
                    )["content"][0]["text"]
                )

            j_low = r_low["dispatched"][0]["job_id"]
            j_def = r_def["dispatched"][0]["job_id"]
            j_high = r_high["dispatched"][0]["job_id"]

            self.assertEqual("low", r_low["dispatched"][0]["priority"])
            self.assertEqual(3, r_low["dispatched"][0]["priority_level"])
            self.assertEqual("normal", r_def["dispatched"][0]["priority"])
            self.assertEqual(2, r_def["dispatched"][0]["priority_level"])
            self.assertEqual("high", r_high["dispatched"][0]["priority"])
            self.assertEqual(1, r_high["dispatched"][0]["priority_level"])

            # Verify job JSON preserves priority + routing fields and supports clean cancel
            j_high_rec = bot_bus.get_job(j_high)
            self.assertEqual("high", j_high_rec["priority"])
            self.assertEqual(1, j_high_rec["priority_level"])
            self.assertEqual("task high", j_high_rec["prompt"])

            # Pop worker inbox packets and route through bridge._handle_bot_bus_packet
            pkts = bot_bus.pop_inbox_packets("worker_bot")
            self.assertEqual(3, len(pkts))
            for pkt in pkts:
                bridge._handle_bot_bus_packet(pkt)

            # Cancel j_def via cancel_bus_job + bot_bus.cancel_job without disturbing j_high or j_low
            self.assertTrue(bridge.job_q.cancel_bus_job(j_def))
            bot_bus.cancel_job(j_def, reason="pq4_cancel_check")
            self.assertEqual("cancelled", bot_bus.get_job(j_def)["status"])

            # Dequeue order from bridge.job_q must be high(P1) -> low(P3)
            dq = []
            while not bridge.job_q.empty():
                dqid, ditem = bridge.job_q.get_entry()
                dq.append((bridge.job_q.get_dispatched_priority(dqid), ditem[3]))
                bridge.job_q.task_done(dqid)

            self.assertEqual(
                [
                    (job_queue.PRIORITY_P1, ("__BUS_JOB__", j_high)),
                    (job_queue.PRIORITY_P3, ("__BUS_JOB__", j_low)),
                ],
                dq,
            )


class TestPQ5BridgeIngressAndRunningPriorityTruthfulness(unittest.TestCase):
    """PQ5 (P0): Bridge ingress priority mapping and true busy/queue_depth/running_priority lifecycle."""

    def test_bridge_ingress_mapping_and_running_priority_observability(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq5_bridge_") as td:
            bridge, bot_bus, _mcp, job_queue = _load_isolated_bridge(
                td,
                extra_env={"AGY_BUS_FAST_CHAT": "0"},
            )
            bridge.RELOAD_TRIGGER = os.path.join(td, "no_reload.flag")

            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})
            disp = bot_bus.dispatch_assignments(
                "coord",
                [
                    {"bot": "worker_bot", "prompt": "bus low", "priority": "low"},
                    {"bot": "worker_bot", "prompt": "bus high", "priority": "high"},
                ],
            )
            j_low, j_high = [j["job_id"] for j in disp["jobs"]]

            # Enqueue via real bridge ingress pathways while worker is not yet started
            with (
                mock.patch.object(bridge, "send", return_value=1),
                mock.patch.object(bridge, "tg", return_value=None),
            ):
                bridge._handle_bot_bus_packet({"type": "job", "job_id": j_low})
                with job_queue.enqueue_priority(job_queue.PRIORITY_P3):
                    bridge.job_q.put((111, None, "111", ("__SCHEDULED__", {"id": "sched-pq5"})))
                bridge._handle_bot_bus_packet({"type": "job", "job_id": j_high})
                bridge.enqueue(111, "readonly msg", user_role="readonly", user_id=222)
                bridge.enqueue(111, "owner interactive msg", origin_msg_id=50, user_role="admin", user_id=111)
                with mock.patch.object(bridge, "get_scope_value", return_value="conv-123"):
                    bridge.enqueue_compact(111, "compact now")
                bridge._studio_ipc_enqueue_turn({"user_id": 111, "prompt": "web turn", "priority": "normal"})
                with job_queue.enqueue_priority(job_queue.PRIORITY_P0):
                    bridge.job_q.put((111, None, "111", "__RELOAD__"))

            # Inspect dequeued order & priorities (without running worker yet)
            seen = []
            while not bridge.job_q.empty():
                dqid, ditem = bridge.job_q.get_entry()
                prio = bridge.job_q.get_dispatched_priority(dqid)
                tag = ditem[3][0] if isinstance(ditem[3], tuple) else str(ditem[3])
                seen.append((prio, tag, ditem[3]))
                bridge.job_q.task_done(dqid)

            self.assertEqual(
                [
                    (0, "__CHAT_TURN__"),   # owner interactive
                    (0, "__COMPACT__"),     # compact
                    (0, "__WEB_TURN__"),    # web turn
                    (None, "__RELOAD__"),   # reload control sentinel (not tracked in _dispatched, dequeued at P0 ahead of P1)
                    (1, "__BUS_JOB__"),     # high bus job
                    (2, "__CHAT_TURN__"),   # readonly chat turn
                    (3, "__BUS_JOB__"),     # low bus job (enqueued before scheduled)
                    (3, "__SCHEDULED__"),   # scheduled task
                ],
                [(p, t) for p, t, _ in seen],
            )

            # Now test live worker lifecycle for running_priority, busy, queue_depth, and exception cleanup
            p3_started = threading.Event()
            release_p3 = threading.Event()
            p0_done = threading.Event()
            observed_snapshots: list[dict] = []

            def fake_sched(task):
                p3_started.set()
                release_p3.wait(timeout=5.0)
                with bridge.session_lock:
                    observed_snapshots.append(
                        {
                            "stage": "in_p3",
                            "busy": bridge.turn_running,
                            "running_priority": bridge.turn_running_priority,
                            "queue_depth": bridge.job_q.qsize(),
                        }
                    )
                bridge._publish_bot_heartbeat()
                roster = {b["handle"]: b for b in bot_bus.list_roster()}
                observed_snapshots.append(
                    {
                        "stage": "roster_in_p3",
                        "busy": roster["worker_bot"]["busy"],
                        "running_priority": roster["worker_bot"]["running_priority"],
                        "queue_depth": roster["worker_bot"]["queue_depth"],
                    }
                )

            def fake_run_agy(chat_id, prompt, **kw):
                with bridge.session_lock:
                    observed_snapshots.append(
                        {
                            "stage": "in_p0",
                            "busy": bridge.turn_running,
                            "running_priority": bridge.turn_running_priority,
                        }
                    )
                if prompt == "raise-boom":
                    raise RuntimeError("boom")
                p0_done.set()

            with (
                mock.patch.object(bridge, "execute_scheduled_task", side_effect=fake_sched),
                mock.patch.object(bridge, "run_agy", side_effect=fake_run_agy),
                mock.patch.object(bridge, "send", return_value=1),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()

                with job_queue.enqueue_priority(job_queue.PRIORITY_P3):
                    bridge.job_q.put((111, None, "111", ("__SCHEDULED__", {"id": "sched-live"})))
                self.assertTrue(p3_started.wait(timeout=3.0))

                # Enqueue P0 owner turn while P3 is running -> P3 must NOT be preempted
                bridge.enqueue(111, "owner-turn", origin_msg_id=51, user_role="admin", user_id=111)
                self.assertEqual(1, bridge.job_q.qsize())
                self.assertTrue(bridge.turn_running)
                self.assertEqual(3, bridge.turn_running_priority)

                release_p3.set()
                self.assertTrue(p0_done.wait(timeout=3.0))

                # Trigger exception turn and verify running_priority clears back to None
                bridge.enqueue(111, "raise-boom", origin_msg_id=52, user_role="admin", user_id=111)
                # Wait for exception turn to finish via reload sentinel at P0 (enqueued after raise-boom, same P0 FIFO)
                with job_queue.enqueue_priority(job_queue.PRIORITY_P0):
                    bridge.job_q.put((111, None, "111", "__RELOAD__"))
                tw.join(timeout=3.0)
                self.assertFalse(tw.is_alive())

            bridge._publish_bot_heartbeat()
            roster_idle = {b["handle"]: b for b in bot_bus.list_roster()}
            self.assertFalse(bridge.turn_running)
            self.assertIsNone(bridge.turn_running_priority)
            self.assertEqual(0, bridge.job_q.qsize())
            self.assertFalse(roster_idle["worker_bot"]["busy"])
            self.assertIsNone(roster_idle["worker_bot"]["running_priority"])
            self.assertEqual(0, roster_idle["worker_bot"]["queue_depth"])

            # Verify snapshots captured during execution
            in_p3 = next(s for s in observed_snapshots if s["stage"] == "in_p3")
            self.assertTrue(in_p3["busy"])
            self.assertEqual(3, in_p3["running_priority"])
            self.assertEqual(1, in_p3["queue_depth"])
            r_p3 = next(s for s in observed_snapshots if s["stage"] == "roster_in_p3")
            self.assertTrue(r_p3["busy"])
            self.assertEqual(3, r_p3["running_priority"])
            self.assertEqual(1, r_p3["queue_depth"])
            in_p0 = next(s for s in observed_snapshots if s["stage"] == "in_p0")
            self.assertTrue(in_p0["busy"])
            self.assertEqual(0, in_p0["running_priority"])

            # Forged running_priority on idle/offline heartbeat is sanitized to None
            bot_bus.heartbeat_bot(
                {
                    "handle": "forged_bot",
                    "pid": os.getpid(),
                    "role": "worker",
                    "busy": False,
                    "running_priority": 0,
                }
            )
            r_forged = {b["handle"]: b for b in bot_bus.list_roster()}["forged_bot"]
            self.assertIsNone(r_forged["running_priority"])


class TestPQ6CrossProcessBrowserSingleSlotNonPreemptive(unittest.TestCase):
    """PQ6 (P0): Cross-process browser single-slot lease non-preemption, bounded backoff, and non-blocking execution."""

    def test_lease_conflict_bounded_backoff_non_browser_progress_and_safe_release(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq6_slot_") as td:
            bridge, bot_bus, _mcp, job_queue = _load_isolated_bridge(
                td,
                extra_env={"AGY_BUS_FAST_CHAT": "0"},
            )
            bridge.RELOAD_TRIGGER = os.path.join(td, "no_reload.flag")

            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})
            bot_bus.heartbeat_bot({"handle": "n8n_bot", "pid": os.getpid(), "role": "worker"})

            # Another process (n8n_bot) acquires the exclusive browser single-slot lease
            other_lease = bot_bus.acquire_browser_slot_lease("n8n_bot", job_id="job-n8n-active", pid=os.getpid())
            self.assertTrue(other_lease["acquired"])
            # Unauthorized bot cannot release n8n_bot's lease
            self.assertFalse(bot_bus.release_browser_slot_lease(other_lease["lease_id"], "worker_bot"))

            # Dispatch a HIGH priority browser job AND a NORMAL non-browser job
            disp = bot_bus.dispatch_assignments(
                "coord",
                [
                    {"bot": "worker_bot", "prompt": "use browser", "priority": "high", "requires_browser": True},
                    {"bot": "worker_bot", "prompt": "plain cpu work", "priority": "normal", "requires_browser": False},
                ],
            )
            j_browser, j_plain = [j["job_id"] for j in disp["jobs"]]

            exec_calls: list[str] = []
            plain_done = threading.Event()
            owner_done = threading.Event()
            browser_done = threading.Event()
            lb_calls: list[tuple[str, str]] = []

            def fake_lb_req(method, path, **kw):
                lb_calls.append((method, path))
                if path == "/internal/status":
                    return True, {"running": True, "takeover": False, "ai_busy": False, "owner_bot": "n8n_bot"}
                raise AssertionError(f"Unexpected mutating live-browser call: {method} {path}")

            def fake_run_one_shot(prompt, **kw):
                exec_calls.append(prompt)
                if "plain cpu work" in prompt:
                    plain_done.set()
                if "use browser" in prompt:
                    # While our browser job is executing, our process holds the browser slot lease
                    active_lease = bot_bus.inspect_browser_slot_lease()
                    self.assertIsNotNone(active_lease)
                    self.assertEqual("worker_bot", active_lease["owner_bot"])
                    self.assertEqual(j_browser, active_lease["job_id"])
                    browser_done.set()
                return {
                    "proc": None,
                    "result_ev": {"status": "SUCCESS", "response": "ok", "usage": {}},
                    "step_buffers": {},
                    "stderr_tail": [],
                    "aborted_reason": None,
                    "timed_out": False,
                    "new_cid": "",
                    "turn_tool_texts": [],
                    "returncode": 0,
                }

            def fake_run_agy(chat_id, prompt, **kw):
                exec_calls.append(f"owner:{prompt}")
                owner_done.set()

            with (
                mock.patch.object(bridge, "BROWSER_SLOT_BACKOFF_BASE_SEC", 0.05),
                mock.patch.object(bridge, "BROWSER_SLOT_BACKOFF_MAX_SEC", 0.1),
                mock.patch.object(bridge, "BROWSER_SLOT_MAX_DEFER_ATTEMPTS", 4),
                mock.patch.object(bridge, "_live_browser_request", side_effect=fake_lb_req),
                mock.patch.object(bridge.agent_driver, "run_one_shot_session", side_effect=fake_run_one_shot),
                mock.patch.object(bridge, "run_agy", side_effect=fake_run_agy),
                mock.patch.object(bridge, "send", return_value=1),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()

                bridge._handle_bot_bus_packet({"type": "job", "job_id": j_browser})
                bridge._handle_bot_bus_packet({"type": "job", "job_id": j_plain})
                # Also enqueue an owner P0 turn right after
                bridge.enqueue(111, "urgent owner check", origin_msg_id=80, user_role="admin", user_id=111)

                # Non-browser P2 job and P0 owner turn MUST complete immediately without waiting for browser slot!
                self.assertTrue(owner_done.wait(timeout=3.0))
                self.assertTrue(plain_done.wait(timeout=3.0))
                self.assertFalse(browser_done.is_set(), "Browser job must NOT run while n8n_bot holds slot")

                # Verify n8n_bot's lease was NEVER overwritten or stolen
                still_held = bot_bus.inspect_browser_slot_lease()
                self.assertIsNotNone(still_held)
                self.assertEqual("n8n_bot", still_held["owner_bot"])
                self.assertEqual(other_lease["lease_id"], still_held["lease_id"])

                # Verify zero mutating live-browser calls (/internal/stop, /internal/start, /internal/owner-bot)
                self.assertTrue(all(m == "GET" and p == "/internal/status" for m, p in lb_calls))

                # Now simulate n8n_bot releasing its slot & live-browser becoming idle
                self.assertTrue(bot_bus.release_browser_slot_lease(other_lease["lease_id"], "n8n_bot"))
                # Patch fake_lb_req to idle
                lb_calls.clear()
                fake_lb_idle = lambda method, path, **kw: (True, {"running": False, "takeover": False})  # noqa: E731
                with mock.patch.object(bridge, "_live_browser_request", side_effect=fake_lb_idle):
                    self.assertTrue(browser_done.wait(timeout=3.0))

                with job_queue.enqueue_priority(job_queue.PRIORITY_P0):
                    bridge.job_q.put((111, None, "111", "__RELOAD__"))
                tw.join(timeout=3.0)
                self.assertFalse(tw.is_alive())

            # Owner P0 and plain P2 executed BEFORE browser job; lease cleaned up after completion!
            self.assertEqual("done", bot_bus.get_job(j_plain)["status"])
            self.assertEqual("done", bot_bus.get_job(j_browser)["status"])
            self.assertIsNone(bot_bus.inspect_browser_slot_lease())
            self.assertIsNone(bridge.turn_running_priority)
            self.assertFalse(bridge.turn_running)

    def test_backoff_limit_exhausted_fails_safely_without_busy_loop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="pq6_exhaust_") as td:
            bridge, bot_bus, _mcp, job_queue = _load_isolated_bridge(
                td,
                extra_env={"AGY_BUS_FAST_CHAT": "0"},
            )
            bridge.RELOAD_TRIGGER = os.path.join(td, "no_reload.flag")

            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})
            other_lease = bot_bus.acquire_browser_slot_lease("n8n_bot", job_id="job-n8n-long", pid=os.getpid())
            self.assertTrue(other_lease["acquired"])

            disp = bot_bus.dispatch_assignments(
                "coord",
                [{"bot": "worker_bot", "prompt": "browser blocked forever", "priority": "high", "requires_browser": True}],
            )
            j_id = disp["jobs"][0]["job_id"]

            probe_count = 0

            def count_probes(my_h):
                nonlocal probe_count
                probe_count += 1
                return True, "live_browser_busy(takeover=True)"

            with (
                mock.patch.object(bridge, "BROWSER_SLOT_BACKOFF_BASE_SEC", 0.01),
                mock.patch.object(bridge, "BROWSER_SLOT_BACKOFF_MAX_SEC", 0.02),
                mock.patch.object(bridge, "BROWSER_SLOT_MAX_DEFER_ATTEMPTS", 2),
                mock.patch.object(bridge, "_probe_live_browser_slot_busy", side_effect=count_probes),
                mock.patch.object(bridge.agent_driver, "run_one_shot_session") as m_run,
                mock.patch.object(bridge, "send", return_value=1),
                mock.patch.object(bridge, "perform_hot_reload", return_value=True),
            ):
                tw = threading.Thread(target=bridge.worker, daemon=True)
                tw.start()
                bridge._handle_bot_bus_packet({"type": "job", "job_id": j_id})

                deadline = time.time() + 3.0
                while time.time() < deadline:
                    j = bot_bus.get_job(j_id)
                    if j and j["status"] in bot_bus.TERMINAL_STATUSES:
                        break
                    time.sleep(0.01)

                with job_queue.enqueue_priority(job_queue.PRIORITY_P0):
                    bridge.job_q.put((111, None, "111", "__RELOAD__"))
                tw.join(timeout=3.0)

            m_run.assert_not_called()
            final_job = bot_bus.get_job(j_id)
            self.assertEqual("error", final_job["status"])
            self.assertEqual("BROWSER_SLOT_BUSY", final_job["error_code"])
            # Bounded probes: initial + 2 retries = 3 (no busy loop)
            self.assertEqual(3, probe_count)
            # Other holder's lease remains untouched
            held = bot_bus.inspect_browser_slot_lease()
            self.assertIsNotNone(held)
            self.assertEqual(other_lease["lease_id"], held["lease_id"])
            self.assertIsNone(bridge.turn_running_priority)

    @staticmethod
    def _write_fake_proc_stat(proc_root: str, pid: int, state: str, starttime: str) -> Path:
        pdir = Path(proc_root) / str(pid)
        pdir.mkdir(parents=True, exist_ok=True)
        stat_file = pdir / "stat"
        stat_file.write_text(
            f"{pid} (python3) {state} " + " ".join(["0"] * 18) + f" {starttime} 0 0\n",
            encoding="utf-8",
        )
        return stat_file

    def test_lease_cross_ttl_live_holder_mutex_and_late_release(self) -> None:
        """QA Round 1 PoC reverse assertion: live holder remains exclusive past TTL; late release never deletes B."""
        with tempfile.TemporaryDirectory(prefix="pq6_cross_ttl_") as td:
            _bridge, bot_bus, _mcp, _jq = _load_isolated_bridge(td)

            lease_a = bot_bus.acquire_browser_slot_lease(
                "bot_a",
                job_id="job-a-long",
                pid=os.getpid(),
                ttl_sec=600.0,
                now=1000.0,
            )
            self.assertTrue(lease_a["acquired"])
            self.assertTrue(lease_a["lease_id"].startswith("bslot-"))

            # Before TTL (now=1599) and past TTL (now=1601) while A is alive & running, B MUST be denied.
            deny_1599 = bot_bus.acquire_browser_slot_lease(
                "bot_b",
                job_id="job-b-wait",
                pid=os.getpid(),
                ttl_sec=600.0,
                now=1599.0,
            )
            self.assertFalse(deny_1599["acquired"])
            self.assertEqual("slot_lease_busy", deny_1599["reason"])

            deny_1601 = bot_bus.acquire_browser_slot_lease(
                "bot_b",
                job_id="job-b-wait",
                pid=os.getpid(),
                ttl_sec=600.0,
                now=1601.0,
            )
            self.assertFalse(deny_1601["acquired"])
            self.assertEqual("slot_lease_busy", deny_1601["reason"])

            held = bot_bus.inspect_browser_slot_lease(now=1601.0)
            self.assertIsNotNone(held)
            self.assertEqual(lease_a["lease_id"], held["lease_id"])
            self.assertEqual("bot_a", held["owner_bot"])

            # Unauthorized renewal by B is rejected fail-closed; valid renewal by A updates expires_at & renewed_at.
            bad_renew = bot_bus.renew_browser_slot_lease(
                lease_a["lease_id"], "bot_b", job_id="job-a-long", ttl_sec=600.0, now=1601.0
            )
            self.assertFalse(bad_renew["renewed"])
            self.assertEqual("owner_bot_mismatch", bad_renew["reason"])

            ok_renew = bot_bus.renew_browser_slot_lease(
                lease_a["lease_id"], "bot_a", job_id="job-a-long", ttl_sec=600.0, now=1601.0
            )
            self.assertTrue(ok_renew["renewed"])
            self.assertEqual(2201.0, ok_renew["expires_at"])
            self.assertEqual(1601.0, ok_renew["renewed_at"])

            # A explicitly releases its lease -> True; B acquires at now=1602 -> True.
            self.assertTrue(bot_bus.release_browser_slot_lease(lease_a["lease_id"], "bot_a", job_id="job-a-long"))
            lease_b = bot_bus.acquire_browser_slot_lease(
                "bot_b",
                job_id="job-b-wait",
                pid=os.getpid(),
                ttl_sec=600.0,
                now=1602.0,
            )
            self.assertTrue(lease_b["acquired"])
            self.assertNotEqual(lease_a["lease_id"], lease_b["lease_id"])

            # A's stale late release returns False and NEVER deletes B's active lease.
            self.assertFalse(bot_bus.release_browser_slot_lease(lease_a["lease_id"], "bot_a", job_id="job-a-long"))
            still_b = bot_bus.inspect_browser_slot_lease(now=1602.0)
            self.assertIsNotNone(still_b)
            self.assertEqual(lease_b["lease_id"], still_b["lease_id"])
            self.assertEqual("bot_b", still_b["owner_bot"])

    def test_execute_bus_job_heartbeat_renews_lease_and_stops_before_release(self) -> None:
        """Runtime heartbeat renews short-TTL lease during _execute_bus_job, blocks other bots, then stops & releases."""
        with tempfile.TemporaryDirectory(prefix="pq6_heartbeat_") as td:
            bridge, bot_bus, _mcp, _jq = _load_isolated_bridge(
                td,
                extra_env={"AGY_BUS_FAST_CHAT": "0"},
            )
            bot_bus.heartbeat_bot({"handle": "worker_bot", "pid": os.getpid(), "role": "worker"})
            disp = bot_bus.dispatch_assignments(
                "coord",
                [{"bot": "worker_bot", "prompt": "long browser task", "priority": "high", "requires_browser": True}],
            )
            j_id = disp["jobs"][0]["job_id"]

            observed_exp: list[float] = []
            observed_renewed_at: list[float] = []
            rival_results: list[dict] = []
            seen_threads: list[threading.Thread] = []

            def fake_run_one_shot(prompt, **kw):
                deadline = time.monotonic() + 0.35
                rival_checked = False
                while time.monotonic() < deadline:
                    snap = bot_bus.inspect_browser_slot_lease()
                    self.assertIsNotNone(snap)
                    self.assertEqual("worker_bot", snap["owner_bot"])
                    self.assertEqual(j_id, snap["job_id"])
                    observed_exp.append(float(snap["expires_at"]))
                    if snap.get("renewed_at") is not None:
                        observed_renewed_at.append(float(snap["renewed_at"]))
                    for t in threading.enumerate():
                        if t.name.startswith("browser-lease-renew-") and t not in seen_threads:
                            seen_threads.append(t)
                    if not rival_checked and len(observed_exp) >= 4:
                        # Past initial 0.15s TTL (~0.20s+ elapsed): rival bot STILL cannot preempt!
                        rival = bot_bus.acquire_browser_slot_lease(
                            "rival_bot",
                            job_id="job-rival",
                            pid=os.getpid(),
                            ttl_sec=60.0,
                        )
                        rival_results.append(rival)
                        rival_checked = True
                    time.sleep(0.03)
                return {
                    "proc": None,
                    "result_ev": {"status": "SUCCESS", "response": "heartbeat ok", "usage": {}},
                    "step_buffers": {},
                    "stderr_tail": [],
                    "aborted_reason": None,
                    "timed_out": False,
                    "new_cid": "",
                    "turn_tool_texts": [],
                    "returncode": 0,
                }

            with (
                mock.patch.object(bridge, "BROWSER_SLOT_LEASE_TTL_SEC", 0.15),
                mock.patch.object(bridge, "BROWSER_SLOT_LEASE_RENEW_INTERVAL_SEC", 0.04),
                mock.patch.object(
                    bridge, "_live_browser_request", return_value=(True, {"running": False, "takeover": False})
                ),
                mock.patch.object(bridge.agent_driver, "run_one_shot_session", side_effect=fake_run_one_shot),
                mock.patch.object(bridge, "send", return_value=1),
            ):
                bridge._execute_bus_job(j_id)

            self.assertEqual("done", bot_bus.get_job(j_id)["status"])
            self.assertGreaterEqual(len(set(observed_exp)), 3, f"expected repeated renewals, got {observed_exp}")
            self.assertGreater(max(observed_exp), min(observed_exp) + 0.12)
            self.assertTrue(observed_renewed_at, "expected renewed_at timestamps to be written")
            self.assertTrue(rival_results and not rival_results[0]["acquired"])
            self.assertEqual("slot_lease_busy", rival_results[0]["reason"])
            self.assertTrue(seen_threads, "expected heartbeat thread to run during job execution")
            self.assertTrue(all(not t.is_alive() for t in seen_threads), "heartbeat thread must stop before release")
            self.assertIsNone(bot_bus.inspect_browser_slot_lease())

    def test_dead_zombie_and_reused_pid_reclaimed_before_ttl(self) -> None:
        """Dead, zombie ('Z'), exited ('X'), and PID-reused leases are reclaimed immediately within TTL."""
        with tempfile.TemporaryDirectory(prefix="pq6_proc_") as td:
            _bridge, bot_bus, _mcp, _jq = _load_isolated_bridge(td)
            fake_proc = os.path.join(td, "proc")
            pid = 42424

            # 1) Zombie ('Z') process -> immediate reclaim before TTL
            stat_path = self._write_fake_proc_stat(fake_proc, pid, "S", "111222")
            l1 = bot_bus.acquire_browser_slot_lease(
                "bot_a", job_id="job-z", pid=pid, ttl_sec=600.0, now=1000.0, proc_root=fake_proc
            )
            self.assertTrue(l1["acquired"])
            self.assertIsNotNone(bot_bus.inspect_browser_slot_lease(now=1001.0, proc_root=fake_proc))

            self._write_fake_proc_stat(fake_proc, pid, "Z", "111222")
            self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=1002.0, proc_root=fake_proc))
            self.assertFalse(
                bot_bus.renew_browser_slot_lease(
                    l1["lease_id"], "bot_a", ttl_sec=600.0, now=1002.0, proc_root=fake_proc
                )["renewed"]
            )
            l_takeover = bot_bus.acquire_browser_slot_lease(
                "bot_b", job_id="job-b1", pid=pid + 1, owner_starttime="333444", ttl_sec=600.0, now=1002.0, proc_root=fake_proc
            )
            # Clean up fake pid+1 so we can test next scenario cleanly
            self.assertTrue(l_takeover["acquired"])
            self.assertTrue(bot_bus.release_browser_slot_lease(l_takeover["lease_id"], "bot_b"))

            # 2) Exited ('X') process -> immediate reclaim before TTL
            self._write_fake_proc_stat(fake_proc, pid, "R", "111222")
            l2 = bot_bus.acquire_browser_slot_lease(
                "bot_a", job_id="job-x", pid=pid, ttl_sec=600.0, now=1010.0, proc_root=fake_proc
            )
            self.assertTrue(l2["acquired"])
            self._write_fake_proc_stat(fake_proc, pid, "X", "111222")
            self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=1011.0, proc_root=fake_proc))

            # 3) PID reuse (different starttime) -> immediate reclaim before TTL
            self._write_fake_proc_stat(fake_proc, pid, "S", "555666")
            l3 = bot_bus.acquire_browser_slot_lease(
                "bot_a", job_id="job-reuse", pid=pid, ttl_sec=600.0, now=1020.0, proc_root=fake_proc
            )
            self.assertTrue(l3["acquired"])
            self._write_fake_proc_stat(fake_proc, pid, "S", "777888")
            self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=1021.0, proc_root=fake_proc))
            r_reuse = bot_bus.renew_browser_slot_lease(
                l3["lease_id"], "bot_a", ttl_sec=600.0, now=1021.0, proc_root=fake_proc
            )
            self.assertFalse(r_reuse["renewed"])
            self.assertEqual("holder_pid_reused", r_reuse["reason"])

            # 4) Dead/missing /proc/<pid>/stat -> immediate reclaim before TTL
            self._write_fake_proc_stat(fake_proc, pid, "S", "999000")
            l4 = bot_bus.acquire_browser_slot_lease(
                "bot_a", job_id="job-dead", pid=pid, ttl_sec=600.0, now=1030.0, proc_root=fake_proc
            )
            self.assertTrue(l4["acquired"])
            stat_path.unlink()
            self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=1031.0, proc_root=fake_proc))
            r_dead = bot_bus.renew_browser_slot_lease(
                l4["lease_id"], "bot_a", ttl_sec=600.0, now=1031.0, proc_root=fake_proc
            )
            self.assertFalse(r_dead["renewed"])
            self.assertEqual("holder_pid_dead", r_dead["reason"])

    def test_terminal_or_non_running_bus_job_reclaims_live_pid_lease(self) -> None:
        """Long-lived bridge PID cannot leak a lease once the associated bus job leaves 'running' state."""
        with tempfile.TemporaryDirectory(prefix="pq6_job_term_") as td:
            _bridge, bot_bus, _mcp, _jq = _load_isolated_bridge(td)
            bot_bus.heartbeat_bot({"handle": "bot_a", "pid": os.getpid(), "role": "worker"})

            for terminal_status in ("done", "error", "cancelled", "queued"):
                disp = bot_bus.dispatch_assignments(
                    "coord",
                    [{"bot": "bot_a", "prompt": f"job-{terminal_status}", "requires_browser": True}],
                )
                jid = disp["jobs"][0]["job_id"]
                claimed = bot_bus.claim_job(jid, "bot_a", os.getpid())
                self.assertIsNotNone(claimed)

                lease = bot_bus.acquire_browser_slot_lease(
                    "bot_a", job_id=jid, pid=os.getpid(), ttl_sec=600.0, now=1000.0
                )
                self.assertTrue(lease["acquired"])
                # While running, lease stays active even past nominal TTL because PID is alive & job is running.
                self.assertIsNotNone(bot_bus.inspect_browser_slot_lease(now=1700.0))

                # Once job transitions out of 'running', lease is immediately inactive even within TTL.
                if terminal_status == "queued":
                    self.assertTrue(bot_bus.defer_claimed_job(jid, "bot_a", reason="test_defer"))
                else:
                    bot_bus.update_job(jid, status=terminal_status)
                self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=1005.0))
                r_res = bot_bus.renew_browser_slot_lease(
                    lease["lease_id"], "bot_a", job_id=jid, ttl_sec=600.0, now=1005.0
                )
                self.assertFalse(r_res["renewed"])
                self.assertEqual("job_not_running", r_res["reason"])

                b_take = bot_bus.acquire_browser_slot_lease(
                    "bot_b", job_id="job-b-clean", pid=os.getpid(), ttl_sec=600.0, now=1005.0
                )
                self.assertTrue(b_take["acquired"])
                self.assertTrue(bot_bus.release_browser_slot_lease(b_take["lease_id"], "bot_b"))

    def test_unverifiable_pid_or_missing_starttime_fails_closed_on_ttl(self) -> None:
        """Leases with pid<=1 or empty owner_starttime MUST expire fail-closed at expires_at."""
        with tempfile.TemporaryDirectory(prefix="pq6_unverifiable_") as td:
            _bridge, bot_bus, _mcp, _jq = _load_isolated_bridge(td)

            # Case 1: pid <= 1
            l_nopid = bot_bus.acquire_browser_slot_lease(
                "bot_a", job_id="job-nopid", pid=1, ttl_sec=10.0, now=1000.0
            )
            self.assertTrue(l_nopid["acquired"])
            self.assertIsNotNone(bot_bus.inspect_browser_slot_lease(now=1009.0))
            self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=1010.0))
            self.assertFalse(
                bot_bus.renew_browser_slot_lease(
                    l_nopid["lease_id"], "bot_a", ttl_sec=10.0, now=1005.0
                )["renewed"]
            )
            l_take1 = bot_bus.acquire_browser_slot_lease(
                "bot_b", job_id="job-b1", pid=os.getpid(), ttl_sec=10.0, now=1010.0
            )
            self.assertTrue(l_take1["acquired"])
            self.assertTrue(bot_bus.release_browser_slot_lease(l_take1["lease_id"], "bot_b"))

            # Case 2: live pid > 1 but missing owner_starttime
            l_nost = bot_bus.acquire_browser_slot_lease(
                "bot_a",
                job_id="job-nost",
                pid=os.getpid(),
                owner_starttime="",
                ttl_sec=10.0,
                now=2000.0,
            )
            self.assertTrue(l_nost["acquired"])
            self.assertIsNotNone(bot_bus.inspect_browser_slot_lease(now=2009.0))
            self.assertIsNone(bot_bus.inspect_browser_slot_lease(now=2010.0))
            r_nost = bot_bus.renew_browser_slot_lease(
                l_nost["lease_id"], "bot_a", ttl_sec=10.0, now=2005.0
            )
            self.assertFalse(r_nost["renewed"])
            self.assertEqual("holder_pid_unverifiable", r_nost["reason"])
            l_take2 = bot_bus.acquire_browser_slot_lease(
                "bot_b", job_id="job-b2", pid=os.getpid(), ttl_sec=10.0, now=2010.0
            )
            self.assertTrue(l_take2["acquired"])


if __name__ == "__main__":
    unittest.main()

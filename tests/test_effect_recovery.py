#!/usr/bin/env python3
"""Unit & adversarial tests for Wave 2 Item 3 Part A: ER1-ER4.

Covers:
- ER1: Deterministic state machine & terminal lock across finish_job, claim_job,
       cancel_job, reap_zombie_jobs, reconcile_job, update_job, and concurrency races.
- ER2: Effect Recovery (`unknown_effect`), batch_done wakeup, wait_for_jobs convergence,
       Step Ledger compatibility, fail-closed retry_job/team_job(retry) even with
       force_non_idempotent=True, and RBAC-enforced reconcile_job/team_job(reconcile).
- ER3: `_validate_nonneg_finite_usd()` rejecting NaN/Inf/negative/bool across all entry
       points, monotonic parent-chain cumulative_usd on retry_job, spoof blocking, and
       poison-proof sibling cost summation in finish_job.
- ER4: Structured acceptance evidence gate (`require_evidence` + `acceptance_evidence`),
       monotonic inheritance on retry_job, non-done exemption, and backward compatibility.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import bot_bus  # noqa: E402
import bot_bus_mcp  # noqa: E402
import federation_hub  # noqa: E402
import federation_registry  # noqa: E402


def _seed_legacy_team(bus_dir: str) -> None:
    cfg = {
        "bots": {
            "coord_bot": {"handle": "coord_bot", "role": "coordinator"},
            "worker_bot": {"handle": "worker_bot", "role": "worker"},
            "worker_two": {"handle": "worker_two", "role": "worker"},
        }
    }
    Path(bus_dir, "team_config.json").write_text(json.dumps(cfg), encoding="utf-8")
    for h, role in (("coord_bot", "coordinator"), ("worker_bot", "worker"), ("worker_two", "worker")):
        bot_bus.heartbeat_bot({"handle": h, "pid": os.getpid(), "role": role})


def _seed_federation_env(bus_dir: str) -> dict[str, str]:
    """Seed two teams (alpha, beta) with coord_a, limited_a, worker_a, coord_b, ro_guest, untrusted_ext."""
    owner = federation_registry.OwnerAuth(
        actor_id="owner_test",
        is_owner=True,
        role="owner",
        trust_level="local_admin",
        agent_origin="local_owner",
    )
    toks: dict[str, str] = {}
    for aid, kind, trust, can_disp, allowed_teams, coord_peer in (
        ("coord_a", "agy_local", "local_admin", True, ["team-alpha"], False),
        ("limited_a", "agy_local", "local_admin", False, ["team-alpha"], False),
        ("worker_a", "agy_local", "local_worker", False, ["team-alpha"], False),
        ("coord_b", "agy_local", "local_admin", True, ["team-beta"], False),
        ("ro_guest", "agy_local", "readonly_guest", True, ["team-alpha"], False),
        ("untrusted_ext", "mcp_inbound_only", "remote_untrusted", True, ["team-alpha"], False),
    ):
        extra = {"transport": "pull_worker", "driver": "pull_worker"} if kind != "agy_local" else {}
        federation_registry.register_agent(
            aid,
            kind=kind,
            trust_level=trust,
            capabilities={
                "can_dispatch": can_disp,
                "can_receive": True,
                "allowed_teams": allowed_teams,
                "coordinator_peer": coord_peer,
            },
            bus_dir=bus_dir,
            owner_auth=owner,
            env={},
            **extra,
        )
        minted = (
            federation_registry.mint_agent_token(
                aid,
                owner_auth=owner,
                label="test",
                bus_dir=bus_dir,
                env={},
            )
            if aid in ("coord_a", "coord_b", "ro_guest", "untrusted_ext")
            else {}
        )
        toks[aid] = str(minted.get("token") or "")

    federation_registry.create_team(
        "team-alpha",
        owner_auth=owner,
        leader_agent_id="coord_a",
        members=["coord_a", "limited_a", "worker_a", "ro_guest", "untrusted_ext"],
        bus_dir=bus_dir,
        env={},
    )
    federation_registry.create_team(
        "team-beta",
        owner_auth=owner,
        leader_agent_id="coord_b",
        members=["coord_b"],
        bus_dir=bus_dir,
        env={},
    )
    for h, role in (
        ("coord_a", "coordinator"),
        ("limited_a", "coordinator"),
        ("worker_a", "worker"),
        ("coord_b", "coordinator"),
        ("ro_guest", "worker"),
        ("untrusted_ext", "worker"),
    ):
        bot_bus.heartbeat_bot({"handle": h, "pid": os.getpid(), "role": role})
    return toks


def _clean_env(**overrides: str) -> dict[str, str]:
    base = {
        k: v
        for k, v in os.environ.items()
        if k
        not in (
            "AGY_BOT_HANDLE",
            "AGY_BOT_BUS_ROLE",
            "AGY_BOT_TEAM_ID",
            "AGY_FEDERATION_TOKEN",
            "AGY_RBAC_ROLE",
            "AGY_TRUST_LEVEL",
            "AGY_AGENT_ORIGIN",
            "AGY_UNTRUSTED_SESSION",
            "AGY_MEMORY_READONLY",
            "AGY_BOT_BUS_DIR",
        )
    }
    base.update(overrides)
    return base


class TestDeterministicStateMachineER1(unittest.TestCase):
    def test_terminal_immutability_and_illegal_transitions(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="er1_sm_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            _seed_legacy_team(tmp)
            j = bot_bus.dispatch_assignments(
                "coord_bot",
                [{"bot": "worker_bot", "prompt": "work"}],
                wake_on_async=True,
            )["jobs"][0]
            jid = j["job_id"]

            # queued -> done is forbidden (both finish_job and update_job)
            with self.assertRaises(ValueError) as ctx_qd:
                bot_bus.finish_job(jid, status="done", result_text="skipped running")
            self.assertIn("STATE_CONFLICT", str(ctx_qd.exception))
            self.assertEqual("queued", bot_bus.get_job(jid)["status"])

            with self.assertRaises(ValueError) as ctx_uqd:
                bot_bus.update_job(jid, status="done")
            self.assertIn("STATE_CONFLICT", str(ctx_uqd.exception))
            self.assertEqual("queued", bot_bus.get_job(jid)["status"])

            # queued -> running -> done
            self.assertIsNotNone(bot_bus.claim_job(jid, "worker_bot", os.getpid()))
            done_job = bot_bus.finish_job(jid, status="done", result_text="original result")
            self.assertEqual("done", done_job["status"])
            self.assertEqual("OK", done_job["error_code"])

            # Terminal job cannot be overwritten or rolled back
            for bad_status in ("error", "cancelled", "done"):
                with self.assertRaises(ValueError) as ctx_t:
                    bot_bus.finish_job(jid, status=bad_status, result_text="tampered", error="tampered")
                self.assertIn("STATE_CONFLICT", str(ctx_t.exception))

            for target_st in ("queued", "running", "error", "cancelled", "unknown_effect"):
                with self.assertRaises(ValueError) as ctx_ut:
                    bot_bus.update_job(jid, status=target_st)
                self.assertIn("STATE_CONFLICT", str(ctx_ut.exception))

            with self.assertRaises(ValueError) as ctx_uf:
                bot_bus.update_job(jid, result_text="hacked")
            self.assertIn("STATE_CONFLICT", str(ctx_uf.exception))

            # Non-terminal metadata updates remain allowed
            bot_bus.update_job(jid, group_delivered=True)
            persisted = bot_bus.get_job(jid)
            self.assertEqual("done", persisted["status"])
            self.assertEqual("original result", persisted["result_text"])
            self.assertEqual("OK", persisted["error_code"])
            self.assertTrue(persisted["group_delivered"])

            # Legal queued -> cancelled and queued -> error launch-failure paths
            j_cancel = bot_bus.dispatch_assignments(
                "coord_bot", [{"bot": "worker_bot", "prompt": "c"}]
            )["jobs"][0]
            cancelled = bot_bus.finish_job(j_cancel["job_id"], status="cancelled", error="aborted")
            self.assertEqual("cancelled", cancelled["status"])

            j_err = bot_bus.dispatch_assignments(
                "coord_bot", [{"bot": "worker_bot", "prompt": "e"}]
            )["jobs"][0]
            errored = bot_bus.finish_job(j_err["job_id"], status="error", error="spawn failed", error_code="DRIVER_SPAWN_FAILED")
            self.assertEqual("error", errored["status"])
            self.assertEqual("DRIVER_SPAWN_FAILED", errored["error_code"])

    def test_concurrent_finish_reap_cancel_single_winner_single_batch_done(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="er1_race_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            _seed_legacy_team(tmp)
            now = time.time()
            j = bot_bus.dispatch_assignments(
                "coord_bot",
                [{"bot": "worker_bot", "prompt": "race job", "retryable": True}],
                wake_on_async=True,
            )["jobs"][0]
            jid = j["job_id"]
            bot_bus.claim_job(jid, "worker_bot", 999999, worker_starttime="12345", started_at=now - 120.0)

            empty_proc = Path(tmp) / "empty_proc"
            empty_proc.mkdir()
            barrier = threading.Barrier(4)
            outcomes: list[tuple[str, str]] = []
            lock = threading.Lock()

            def _do_finish(tag: str, st: str) -> None:
                with bot_bus.bind_bus_dir(tmp):
                    barrier.wait()
                    try:
                        bot_bus.finish_job(jid, status=st, result_text=tag, error=tag)
                        with lock:
                            outcomes.append((tag, "won"))
                    except ValueError as exc:
                        with lock:
                            outcomes.append((tag, f"conflict:{exc}"))

            def _do_reap() -> None:
                with bot_bus.bind_bus_dir(tmp):
                    barrier.wait()
                    reaped = bot_bus.reap_zombie_jobs(now=now, grace_sec=1.0, proc_root=str(empty_proc))
                    with lock:
                        outcomes.append(("reap", "won" if jid in reaped else "lost"))

            def _do_cancel() -> None:
                with bot_bus.bind_bus_dir(tmp):
                    barrier.wait()
                    res = bot_bus.cancel_job(jid, requester_bot="coord_bot", reason="race_cancel")
                    with lock:
                        outcomes.append(("cancel", str(res.get("status") if res else "none")))

            threads = [
                threading.Thread(target=_do_finish, args=("fin_done", "done")),
                threading.Thread(target=_do_finish, args=("fin_err", "error")),
                threading.Thread(target=_do_reap),
                threading.Thread(target=_do_cancel),
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join(timeout=10.0)

            fin_reap_winners = [t for t, s in outcomes if s == "won"]
            self.assertEqual(1, len(fin_reap_winners), outcomes)
            final_job = bot_bus.get_job(jid)
            self.assertIn(final_job["status"], bot_bus.TERMINAL_STATUSES)
            pkts = [p for p in bot_bus.pop_inbox_packets("coord_bot") if p.get("type") == "batch_done"]
            self.assertEqual(1, len(pkts))


class TestEffectRecoveryAndRBACER2(unittest.TestCase):
    def test_unknown_effect_reap_wakeup_ledger_and_blind_retry_blocked(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="er2_ue_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            _seed_legacy_team(tmp)
            empty_proc = Path(tmp) / "empty_proc"
            empty_proc.mkdir()
            now = time.time()

            cases = [
                {"bot": "worker_bot", "prompt": "ni", "retryable": False},
                {"bot": "worker_bot", "prompt": "mut", "effect_class": "mutating"},
                {"bot": "worker_bot", "prompt": "disp", "effect_dispatched": True},
            ]
            for spec in cases:
                j = bot_bus.dispatch_assignments("coord_bot", [spec], wake_on_async=True)["jobs"][0]
                jid = j["job_id"]
                bot_bus.claim_job(jid, "worker_bot", 999998, worker_starttime="111", started_at=now - 60.0)
                reaped = bot_bus.reap_zombie_jobs(now=now, grace_sec=1.0, proc_root=str(empty_proc))
                self.assertEqual([jid], reaped)

                got = bot_bus.get_job(jid)
                self.assertEqual("unknown_effect", got["status"])
                self.assertEqual("UNKNOWN_EFFECT", got["error_code"])
                self.assertEqual("unknown", got["effect_state"])
                self.assertFalse(got["effect_reconciled"])

                # batch_done woke coordinator once
                pkts = [p for p in bot_bus.pop_inbox_packets("coord_bot") if p.get("type") == "batch_done"]
                self.assertEqual(1, len(pkts))
                self.assertEqual([jid], pkts[0]["job_ids"])

                # wait_for_jobs treats unknown_effect as converged
                settled, all_done = bot_bus.wait_for_jobs([jid], timeout_sec=1.0)
                self.assertTrue(all_done)
                self.assertEqual("unknown_effect", settled[0]["status"])

                # build_step_ledger recognizes unknown_effect
                ledger = bot_bus.build_step_ledger(got, mode="ledger")
                self.assertEqual("unknown_effect", ledger["outcome"])
                self.assertEqual("effect_unknown_needs_reconciliation", ledger["target_state"])

                # retry_job fails closed EVEN WITH force_non_idempotent=True
                with self.assertRaises(ValueError) as ctx_r:
                    bot_bus.retry_job(jid, "coord_bot", force_non_idempotent=True)
                self.assertIn("UNKNOWN_EFFECT", str(ctx_r.exception))

                # finish_job and update_job cannot bypass reconcile_job
                with self.assertRaises(ValueError) as ctx_f:
                    bot_bus.finish_job(jid, status="done", result_text="bypass")
                self.assertIn("STATE_CONFLICT", str(ctx_f.exception))
                with self.assertRaises(ValueError) as ctx_u:
                    bot_bus.update_job(jid, status="done")
                self.assertIn("STATE_CONFLICT", str(ctx_u.exception))

                # team_job(action="retry", force_non_idempotent=True) also fails closed
                with mock.patch.dict(
                    os.environ,
                    _clean_env(
                        AGY_BOT_BUS_DIR=tmp,
                        AGY_BOT_HANDLE="coord_bot",
                        AGY_BOT_BUS_ROLE="coordinator",
                    ),
                    clear=True,
                ):
                    with self.assertRaises(ValueError) as ctx_mr:
                        bot_bus_mcp._handle_team_job(
                            {"action": "retry", "job_id": jid, "force_non_idempotent": True}
                        )
                    self.assertIn("UNKNOWN_EFFECT", str(ctx_mr.exception))

    def test_reconcile_rbac_matrix_and_resolutions(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="er2_rbac_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            toks = _seed_federation_env(tmp)
            empty_proc = Path(tmp) / "empty_proc"
            empty_proc.mkdir()
            now = time.time()

            def _make_ue_job(label: str, *, require_ev: bool = False) -> str:
                j = bot_bus.dispatch_assignments(
                    "coord_a",
                    [{"bot": "worker_a", "prompt": label, "effect_class": "mutating", "retryable": False}],
                    team_id="team-alpha",
                    auth_token=toks["coord_a"],
                    require_evidence=require_ev,
                )["jobs"][0]
                jid = j["job_id"]
                bot_bus.claim_job(jid, "worker_a", 999997, worker_starttime="222", started_at=now - 60.0)
                bot_bus.reap_zombie_jobs(now=now, grace_sec=1.0, proc_root=str(empty_proc))
                return jid

            jid = _make_ue_job("mutating-deploy")

            # Verify federation_registry authorize_team_action includes "reconcile" across all 3 gates
            for actor, tok in (
                ("worker_a", toks["worker_a"]),
                ("limited_a", toks["limited_a"]),
                ("coord_b", toks["coord_b"]),
                ("ro_guest", toks["ro_guest"]),
                ("untrusted_ext", toks["untrusted_ext"]),
                ("untrusted_ext", ""),
            ):
                with self.assertRaises(PermissionError, msg=f"actor={actor} should be denied") as ctx:
                    bot_bus.reconcile_job(
                        jid,
                        actor,
                        resolution="done",
                        note="unauthorized",
                        auth_token=tok,
                        env=_clean_env(AGY_BOT_BUS_DIR=tmp),
                    )
                self.assertIn("PRIVILEGE_ESCALATION_DENIED", str(ctx.exception))

            # Forged env role on worker_a via MCP team_job(reconcile) MUST be rejected
            with mock.patch.dict(
                os.environ,
                _clean_env(
                    AGY_BOT_BUS_DIR=tmp,
                    AGY_BOT_HANDLE="worker_a",
                    AGY_BOT_BUS_ROLE="coordinator",
                    AGY_TRUST_LEVEL="local_admin",
                ),
                clear=True,
            ):
                with self.assertRaises(PermissionError) as ctx_mcp_den:
                    bot_bus_mcp._handle_team_job(
                        {"action": "reconcile", "job_id": jid, "resolution": "done", "note": "spoof"}
                    )
                self.assertIn("PRIVILEGE_ESCALATION_DENIED", str(ctx_mcp_den.exception))

            # Valid coordinator reconciles with allow_retry -> audit trail written & retry unblocked
            with mock.patch.dict(
                os.environ,
                _clean_env(
                    AGY_BOT_BUS_DIR=tmp,
                    AGY_BOT_HANDLE="coord_a",
                    AGY_BOT_BUS_ROLE="coordinator",
                    AGY_BOT_TEAM_ID="team-alpha",
                    AGY_FEDERATION_TOKEN=toks["coord_a"],
                ),
                clear=True,
            ):
                res_ar = bot_bus_mcp._handle_team_job(
                    {
                        "action": "reconcile",
                        "job_id": jid,
                        "resolution": "allow_retry",
                        "note": "confirmed side effect did not land",
                    }
                )
            self.assertFalse(res_ar.get("isError"), res_ar)
            rec_doc = bot_bus.get_job(jid)
            self.assertTrue(rec_doc["effect_reconciled"])
            self.assertEqual("retry_allowed", rec_doc["effect_state"])
            self.assertEqual("coord_a", rec_doc["reconciliation"]["actor"])
            self.assertEqual("allow_retry", rec_doc["reconciliation"]["resolution"])
            self.assertIn("did not land", rec_doc["reconciliation"]["note"])

            retried = bot_bus.retry_job(
                jid, "coord_a", force_non_idempotent=True, auth_token=toks["coord_a"]
            )
            self.assertEqual("queued", retried["status"])
            self.assertEqual(jid, retried["parent_job_id"])

            # Valid coordinator settles second unknown_effect job deterministically to cancelled/done
            jid_done = _make_ue_job("mutating-done", require_ev=True)
            with self.assertRaises(ValueError) as ctx_ev:
                bot_bus.reconcile_job(
                    jid_done, "coord_a", resolution="done", note="missing ev", auth_token=toks["coord_a"]
                )
            self.assertIn("EVIDENCE_REQUIRED", str(ctx_ev.exception))

            done_rec = bot_bus.reconcile_job(
                jid_done,
                "coord_a",
                resolution="done",
                note="verified in prod",
                result_text="verified",
                acceptance_evidence=[{"kind": "test", "ref": "run-42", "summary": "verified ok"}],
                auth_token=toks["coord_a"],
            )
            self.assertEqual("done", done_rec["status"])
            self.assertEqual("OK", done_rec["error_code"])
            self.assertEqual("resolved", done_rec["effect_state"])

            # Already terminal job cannot be reconciled again
            with self.assertRaises(ValueError) as ctx_again:
                bot_bus.reconcile_job(
                    jid_done, "coord_a", resolution="error", note="flip", auth_token=toks["coord_a"]
                )
            self.assertIn("STATE_CONFLICT", str(ctx_again.exception))

            # Federation hub treats unknown_effect as settled (never overwritten by late pull result)
            self.assertIn("unknown_effect", federation_hub.bot_bus.SETTLED_STATUSES)


class TestBudgetHardeningER3(unittest.TestCase):
    def test_usd_validator_rejects_poison_values(self) -> None:
        bad_vals = [float("nan"), float("inf"), float("-inf"), -0.01, True, False, "1.0", None]
        for bv in bad_vals:
            with self.assertRaises(ValueError, msg=f"bad={bv!r}"):
                bot_bus._validate_nonneg_finite_usd(bv)

        with (
            tempfile.TemporaryDirectory(prefix="er3_nan_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            _seed_legacy_team(tmp)
            for bv in (float("nan"), float("inf"), float("-inf"), -1.0, True, False):
                with self.assertRaises(ValueError):
                    bot_bus.dispatch_assignments(
                        "coord_bot", [{"bot": "worker_bot", "prompt": "p"}], batch_budget_usd=bv
                    )
                with self.assertRaises(ValueError):
                    bot_bus.dispatch_assignments(
                        "coord_bot", [{"bot": "worker_bot", "prompt": "p", "estimated_usd": bv}]
                    )
                with self.assertRaises(ValueError):
                    bot_bus.dispatch_assignments(
                        "coord_bot", [{"bot": "worker_bot", "prompt": "p"}], cumulative_usd=bv
                    )

    def test_cumulative_usd_monotonic_and_poison_proof_finish_job(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="er3_cum_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            _seed_legacy_team(tmp)
            # Parent job with $1.00 budget spends $0.60
            j1 = bot_bus.dispatch_assignments(
                "coord_bot",
                [{"bot": "worker_bot", "prompt": "step1"}],
                batch_budget_usd=1.0,
            )["jobs"][0]
            bot_bus.claim_job(j1["job_id"], "worker_bot", os.getpid())
            bot_bus.finish_job(j1["job_id"], status="error", error="retry me", usage={"usd": 0.6})

            # Retry trying to spoof cumulative_usd=0.0 MUST NOT reset cumulative spend
            with self.assertRaises(ValueError) as ctx_est:
                bot_bus.retry_job(j1["job_id"], "coord_bot", cumulative_usd=0.0, estimated_usd=0.5)
            self.assertIn("BUDGET_EXCEEDED", str(ctx_est.exception))

            j2 = bot_bus.retry_job(j1["job_id"], "coord_bot", cumulative_usd=0.0, estimated_usd=0.3)
            self.assertAlmostEqual(0.6, j2["cumulative_usd"], places=6)
            bot_bus.claim_job(j2["job_id"], "worker_bot", os.getpid())
            bot_bus.finish_job(j2["job_id"], status="error", error="spent rest", usage={"usd": 0.5})

            # Total spent is now 1.10 >= 1.00 -> retry MUST fail closed with BUDGET_EXCEEDED
            with self.assertRaises(ValueError) as ctx_ex:
                bot_bus.retry_job(j2["job_id"], "coord_bot")
            self.assertIn("BUDGET_EXCEEDED", str(ctx_ex.exception))

            # Poisoned negative / NaN / Inf / bool usage.usd in finish_job never subtracts from batch total
            batch = bot_bus.dispatch_assignments(
                "coord_bot",
                [
                    {"bot": "worker_bot", "prompt": "b1"},
                    {"bot": "worker_two", "prompt": "b2"},
                    {"bot": "worker_bot", "prompt": "b3"},
                ],
                batch_budget_usd=1.0,
            )["jobs"]
            b1, b2, b3 = batch[0]["job_id"], batch[1]["job_id"], batch[2]["job_id"]
            bot_bus.claim_job(b1, "worker_bot", os.getpid())
            fin1 = bot_bus.finish_job(b1, status="done", result_text="ok", usage={"usd": -9.0})
            self.assertEqual(0.0, fin1["usage"]["usd"])

            # Manually tamper sibling b1 disk record to simulate corrupted negative/NaN value
            b1_path = Path(tmp, "jobs", f"{b1}.json")
            b1_doc = json.loads(b1_path.read_text(encoding="utf-8"))
            b1_doc["usage"] = {"usd": -50.0}
            b1_path.write_text(json.dumps(b1_doc), encoding="utf-8")

            bot_bus.claim_job(b2, "worker_two", os.getpid())
            bot_bus.finish_job(b2, status="done", result_text="ok", usage={"usd": 1.2})
            self.assertEqual("cancelled", bot_bus.get_job(b3)["status"])
            self.assertEqual("BUDGET_EXCEEDED", bot_bus.get_job(b3)["error_code"])


class TestAcceptanceEvidenceGateER4(unittest.TestCase):
    def test_require_evidence_enforced_inherited_and_backward_compatible(self) -> None:
        with (
            tempfile.TemporaryDirectory(prefix="er4_ev_") as tmp,
            mock.patch.dict(os.environ, _clean_env(AGY_BOT_BUS_DIR=tmp), clear=True),
            bot_bus.bind_bus_dir(tmp),
        ):
            _seed_legacy_team(tmp)
            # Default require_evidence=False remains backward compatible
            compat = bot_bus.dispatch_assignments(
                "coord_bot", [{"bot": "worker_bot", "prompt": "legacy"}]
            )["jobs"][0]
            self.assertFalse(compat["require_evidence"])
            bot_bus.claim_job(compat["job_id"], "worker_bot", os.getpid())
            self.assertEqual("done", bot_bus.finish_job(compat["job_id"], status="done", result_text="ok")["status"])

            # require_evidence=True blocks done without valid structured evidence (without mutating state)
            req_job = bot_bus.dispatch_assignments(
                "coord_bot",
                [{"bot": "worker_bot", "prompt": "critical fix"}],
                require_evidence=True,
            )["jobs"][0]
            jid = req_job["job_id"]
            self.assertTrue(req_job["require_evidence"])
            bot_bus.claim_job(jid, "worker_bot", os.getpid())

            bad_evidences = [
                None,
                [],
                "passed",
                ["not-a-dict"],
                [{"kind": "test", "ref": "r1"}],
                [{"kind": "   ", "ref": "r1", "summary": "s"}],
                [{"kind": "test", "ref": True, "summary": "s"}],
                [{"kind": "test", "ref": "r1", "summary": ""}],
            ]
            for bad in bad_evidences:
                with self.assertRaises(ValueError, msg=f"bad_ev={bad!r}") as ctx:
                    bot_bus.finish_job(jid, status="done", result_text="ok", acceptance_evidence=bad)
                self.assertIn("EVIDENCE_REQUIRED", str(ctx.exception))
                self.assertEqual("running", bot_bus.get_job(jid)["status"])

            # Non-done status is NOT blocked by require_evidence
            err_job = bot_bus.finish_job(jid, status="error", error="failed cleanly")
            self.assertEqual("error", err_job["status"])

            # retry_job monotonically inherits require_evidence=True even if caller passes False
            retried = bot_bus.retry_job(jid, "coord_bot", require_evidence=False)
            self.assertTrue(retried["require_evidence"])
            bot_bus.claim_job(retried["job_id"], "worker_bot", os.getpid())
            with self.assertRaises(ValueError):
                bot_bus.finish_job(retried["job_id"], status="done", result_text="no ev")
            fin = bot_bus.finish_job(
                retried["job_id"],
                status="done",
                result_text="done with evidence",
                acceptance_evidence=[
                    {"kind": "unit_test", "ref": "tests/test_effect_recovery.py", "summary": "all passed"}
                ],
            )
            self.assertEqual("done", fin["status"])
            self.assertEqual(1, len(fin["acceptance_evidence"]))
            self.assertEqual("unit_test", fin["acceptance_evidence"][0]["kind"])


if __name__ == "__main__":
    unittest.main()

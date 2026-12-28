#!/usr/bin/env python3
"""C6 billing regressions: preserve historical families/rates while adding Hydrogen."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
for module_dir in (ROOT / "bridge", ROOT / "scripts"):
    if str(module_dir) not in sys.path:
        sys.path.insert(0, str(module_dir))

import calc_cycle_cost as cycle  # noqa: E402
import cost_usage as bridge_cost  # noqa: E402


class TestHistoricalCostModelMappings(unittest.TestCase):
    def test_both_calculators_preserve_historical_family_aliases(self):
        families = {
            "gemini-3.8-flash": ("gemini-3.8-flash-high", "Gemini 3.8 Flash (Low)", "flash-low"),
            "gemini-4-neon": ("gemini-4-neon-low", "gemini-4-neon-high", "Gemini 4 Neon (XHigh)"),
            "gemini-4-carbon": ("gemini-4-carbon-low", "Gemini 4 Carbon (Medium)"),
            "gemini-4-argon": ("gemini-4-argon-high", "Gemini 4 Argon (Low)"),
            "claude-opus-5-5": ("claude-opus-5-5-high", "Claude Opus 5.5 (Thinking)"),
            "claude-sonnet-5-5": ("claude-sonnet-5-5-medium", "Claude Sonnet 5.5 (Low)"),
        }
        for module in (bridge_cost, cycle):
            for family, aliases in families.items():
                for raw in aliases:
                    with self.subTest(calculator=module.__name__, raw=raw):
                        self.assertEqual(family, module.canonical_model_family(raw))

    def test_hydrogen_low_medium_high_xhigh_display_labels_in_both_calculators(self):
        for module in (bridge_cost, cycle):
            for raw in (
                "gemini-4-hydrogen-low", "gemini-4-hydrogen-medium", "gemini-4-hydrogen-high",
                "gemini-4-hydrogen-xhigh", "Gemini 4 Hydrogen (Low)", "Gemini 4 Hydrogen (High)",
                "  GEMINI-4-HYDROGEN-LOW  ",
            ):
                with self.subTest(calculator=module.__name__, raw=raw):
                    self.assertEqual("gemini-4-hydrogen", module.canonical_model_family(raw))
        self.assertEqual("Gemini 4 Hydrogen", bridge_cost.MODEL_FAMILY_LABELS["gemini-4-hydrogen"])
        self.assertEqual("Gemini 4 Hydrogen", cycle._MODEL_LABELS["gemini-4-hydrogen"])

    def test_model_labels_preserve_historical_names(self):
        labels = {
            "gemini-3.8-flash": "Gemini 3.8 Flash", "gemini-4-neon": "Gemini 4 Neon",
            "gemini-4-carbon": "Gemini 4 Carbon", "gemini-4-argon": "Gemini 4 Argon",
            "claude-opus-5-5": "Claude Opus 5.5", "claude-sonnet-5-5": "Claude Sonnet 5.5",
        }
        for family, label in labels.items():
            with self.subTest(family=family):
                self.assertEqual(label, bridge_cost.format_model_family_label(family))
                self.assertEqual(label, cycle._MODEL_LABELS[family])

    def test_bridge_historical_rate_boundaries_remain_unchanged(self):
        self.assertEqual((0.75, 0.075, 3.75), bridge_cost.google_model_rates_per_m("gemini-3.8-flash", "2026-12-31"))
        self.assertEqual((1.50, 0.15, 7.50), bridge_cost.google_model_rates_per_m("gemini-3.8-flash", "2027-01-01"))
        for family in ("gemini-4-neon", "gemini-4-carbon", "gemini-4-argon", "gemini-pro-orchestrator"):
            with self.subTest(family=family):
                self.assertEqual((2.00, 0.10, 10.00), bridge_cost.google_model_rates_per_m(family, "2026-11-30"))
                self.assertEqual((4.00, 0.20, 20.00), bridge_cost.google_model_rates_per_m(family, "2026-12-01"))
        for date in ("2026-11-30", "2026-12-01", "2027-01-01"):
            self.assertEqual((4.00, 0.20, 20.00), bridge_cost.google_model_rates_per_m("claude-opus-5-5", date))
            self.assertEqual((2.00, 0.10, 10.00), bridge_cost.google_model_rates_per_m("claude-sonnet-5-5", date))

    def test_cycle_existing_historical_rate_table_remains_unchanged(self):
        # The standalone calculator has always kept these static historical rates;
        # a native-model default migration must not rewrite them to current bridge rates.
        rates = {
            "gemini-3.8-flash": (0.75, 0.075, 3.75), "gemini-4-carbon": (2.00, 0.10, 10.00),
            "gemini-4-argon": (2.00, 0.10, 10.00), "gemini-pro-orchestrator": (2.00, 0.10, 10.00),
            "gemini-3.1-pro": (2.00, 0.20, 12.00), "claude-opus-5-5": (4.00, 0.20, 20.00),
            "claude-sonnet-5-5": (2.00, 0.10, 10.00), "gpt-oss-120b": (0.15, 0.075, 0.60),
        }
        for family, expected in rates.items():
            for date in ("2026-11-30", "2026-12-01", "2027-01-01"):
                with self.subTest(family=family, date=date):
                    self.assertEqual(expected, cycle.get_model_rates(family, date))

    def test_neon_regression_is_not_flash_and_matches_bridge_date_semantics(self):
        for date, expected in (
            ("2026-11-29", (2.00, 0.10, 10.00)), ("2026-11-30", (2.00, 0.10, 10.00)),
            ("2026-12-01", (4.00, 0.20, 20.00)), ("2027-01-01", (4.00, 0.20, 20.00)),
        ):
            with self.subTest(date=date):
                family = cycle.canonical_model_family("gemini-4-neon-low")
                self.assertNotEqual("gemini-3.8-flash", family)
                self.assertEqual(expected, cycle.get_model_rates(family, date))
                self.assertEqual(bridge_cost.google_model_rates_per_m(family, date), cycle.get_model_rates(family, date))

    def test_hydrogen_rates_are_not_carbon_or_flash_in_either_calculator(self):
        for date in ("2026-11-30", "2026-12-01", "2027-01-01"):
            with self.subTest(date=date):
                self.assertEqual((1.50, 0.075, 7.50), bridge_cost.google_model_rates_per_m("gemini-4-hydrogen", date))
                self.assertEqual((1.50, 0.075, 7.50), cycle.get_model_rates("gemini-4-hydrogen", date))

    def test_transcript_accounting_retains_hydrogen_and_neon_families(self):
        steps = [
            {"type": "PLANNER_RESPONSE", "model": "gemini-4-hydrogen-low", "step_index": 1,
             "created_at": "2026-12-01T01:00:00Z", "input_tokens": 100, "cache_read_tokens": 200, "output_tokens": 300},
            {"type": "CHECKPOINT", "model": "gemini-4-neon-high", "step_index": 2,
             "created_at": "2026-12-01T02:00:00Z", "input_tokens": 100, "cache_read_tokens": 200, "output_tokens": 300},
            {"type": "TOOL_RESULT", "model": "gemini-3.8-flash-high", "step_index": 3,
             "created_at": "2026-12-01T03:00:00Z", "input_tokens": 999, "output_tokens": 999},
        ]
        with tempfile.TemporaryDirectory(prefix="cost_model_regression_") as td:
            transcript = Path(td) / "conv" / ".system_generated" / "logs" / "transcript.jsonl"
            transcript.parent.mkdir(parents=True)
            transcript.write_text("\n".join(json.dumps(step) for step in steps) + "\n", encoding="utf-8")
            _, bridge_steps, _ = bridge_cost.parse_transcript_cost_steps(str(transcript))
            totals, models = cycle.collect_token_stats(td)
        self.assertEqual(2, totals["calls"])
        self.assertEqual({"gemini-4-hydrogen", "gemini-4-neon"}, set(models))
        self.assertEqual(["gemini-4-hydrogen", "gemini-4-neon"], [step[1] for step in bridge_steps])
        expected_hydrogen = (100 * 1.50 + 200 * 0.075 + 300 * 7.50) / 1_000_000
        expected_neon = (100 * 4.00 + 200 * 0.20 + 300 * 20.00) / 1_000_000
        self.assertAlmostEqual(expected_hydrogen, models["gemini-4-hydrogen"]["cost"])
        self.assertAlmostEqual(expected_neon, models["gemini-4-neon"]["cost"])
        self.assertAlmostEqual(expected_hydrogen, bridge_steps[0][5])
        self.assertAlmostEqual(expected_neon, bridge_steps[1][5])


class TestC5ActivityCacheOwnership(unittest.TestCase):
    OWNER_A = {"account_id": "a", "lifecycle_generation": "generation-a"}
    OWNER_B = {"account_id": "b", "lifecycle_generation": "generation-b"}

    def snapshot(self, **extra):
        return {
            **self.OWNER_A, "fetched_at_epoch": 1000.0, "freshness": "fresh", "outcome": "success",
            "groups": [{"name": "Gemini", "buckets": [{"remaining_fraction": 0.72}]}], **extra,
        }

    def test_c5_ownerless_switch_logout_and_new_lifecycle_fail_closed(self):
        data = self.snapshot()
        self.assertIsNotNone(bridge_cost.validate_cached_plan_quota(data, owner=self.OWNER_A, now=1001))
        for owner in (None, {}, self.OWNER_B, {**self.OWNER_A, "lifecycle_generation": "new-a"}):
            with self.subTest(owner=owner):
                self.assertIsNone(bridge_cost.validate_cached_plan_quota(data, owner=owner, now=1001))
        for key in self.OWNER_A:
            old = dict(data)
            old.pop(key)
            self.assertIsNone(bridge_cost.validate_cached_plan_quota(old, owner=self.OWNER_A, now=1001))
        self.assertEqual("a", data["account_id"])

    def test_c5_fallback_preserves_owner_age_outcome_and_is_bounded_stale(self):
        data = self.snapshot(outcome="transient_error")
        out = bridge_cost.validate_cached_plan_quota(data, owner=self.OWNER_A, now=1100)
        self.assertEqual("a", out["account_id"])
        self.assertEqual(100, out["age_sec"])
        self.assertEqual("transient_error", out["outcome"])
        self.assertEqual("stale", out["freshness"])
        self.assertEqual(1000, out["fetched_at_epoch"])
        self.assertEqual("stale", bridge_cost.validate_cached_plan_quota(self.snapshot(), owner=self.OWNER_A, now=1600)["freshness"])
        self.assertIsNone(bridge_cost.validate_cached_plan_quota(data, owner=self.OWNER_A, now=87401))
        for stamp in (True, "nan", "inf", None, 0, 1200):
            self.assertIsNone(bridge_cost.validate_cached_plan_quota(self.snapshot(fetched_at_epoch=stamp), owner=self.OWNER_A, now=1100))
        for freshness in ("invalidated", "never", []):
            self.assertIsNone(bridge_cost.validate_cached_plan_quota(self.snapshot(freshness=freshness), owner=self.OWNER_A, now=1100))

    def test_c5_blocked_quota_never_falls_back(self):
        for outcome in ("auth_required", "permission_denied", "eligibility_blocked", "verification_required"):
            self.assertIsNone(bridge_cost.validate_cached_plan_quota(self.snapshot(outcome=outcome), owner=self.OWNER_A, now=1100))

    def test_c5_unknown_account_reset_does_not_inherit_global_account_a(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "cost.json"
            path.write_text(json.dumps({"weekly_reset_utc_weekday": 2, "weekly_reset_utc_hour": 11,
                                        "account_weekly_resets": {"a": {"weekly_reset_utc_weekday": 2, "weekly_reset_utc_hour": 11}}}))
            self.assertEqual((2, 11, 0), bridge_cost.load_weekly_reset_utc(str(path), account_id="a"))
            self.assertEqual(bridge_cost.DEFAULT_WEEKLY_RESET_UTC, bridge_cost.load_weekly_reset_utc(str(path), account_id="b"))
            self.assertEqual((2, 11, 0), bridge_cost.load_weekly_reset_utc(str(path)))

    def test_c5_file_reader_never_adopts_unknown_owner_or_symlink(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "quota.json"
            path.write_text(json.dumps(self.snapshot()))
            self.assertIsNone(bridge_cost.load_cached_plan_quota(str(path), now=1100))
            self.assertIsNotNone(bridge_cost.load_cached_plan_quota(str(path), owner=self.OWNER_A, now=1100))
            link = Path(td) / "link.json"
            link.symlink_to(path)
            self.assertIsNone(bridge_cost.load_cached_plan_quota(str(link), owner=self.OWNER_A, now=1100))


class TestAc7Ac8HeliumAndUnknownFallbackConsistency(unittest.TestCase):
    """AC7 & AC8: Dual-ledger consistency for `gemini-helium` and unknown/third-party fallback."""

    def test_ac7_gemini_helium_dual_ledger_consistency(self):
        aliases = (
            "gemini-helium",
            "gemini-helium-low",
            "gemini-helium-medium",
            "gemini-helium-high",
            "gemini-helium-xhigh",
            "Gemini Helium (High)",
            "  GEMINI-HELIUM-XHIGH  ",
        )
        for raw in aliases:
            with self.subTest(raw=raw):
                self.assertEqual("gemini-helium", bridge_cost.canonical_model_family(raw))
                self.assertEqual("gemini-helium", cycle.canonical_model_family(raw))

        self.assertEqual("Gemini Helium", bridge_cost.MODEL_FAMILY_LABELS["gemini-helium"])
        self.assertEqual("Gemini Helium", bridge_cost.format_model_family_label("gemini-helium"))
        self.assertEqual("Gemini Helium", cycle._MODEL_LABELS["gemini-helium"])
        self.assertEqual("Gemini Helium", cycle.format_model_label("gemini-helium"))

        for date in ("2026-11-30", "2026-12-01", "2027-01-01"):
            with self.subTest(date=date):
                b_rates = bridge_cost.google_model_rates_per_m("gemini-helium", date)
                c_rates = cycle.get_model_rates("gemini-helium", date)
                self.assertEqual(b_rates, c_rates)
                self.assertEqual((1.50, 0.075, 7.50), b_rates)
                self.assertTrue(all(r > 0 for r in b_rates))

        steps = [
            {
                "type": "PLANNER_RESPONSE",
                "model": "gemini-helium-high",
                "step_index": 1,
                "created_at": "2026-12-01T01:00:00Z",
                "input_tokens": 1000,
                "cache_read_tokens": 4000,
                "output_tokens": 500,
            },
            {
                "type": "CHECKPOINT",
                "model": "Gemini Helium (XHigh)",
                "step_index": 2,
                "created_at": "2026-12-01T02:00:00Z",
                "input_tokens": 2000,
                "cache_read_tokens": 8000,
                "output_tokens": 1000,
            },
        ]
        with tempfile.TemporaryDirectory(prefix="cost_helium_") as td:
            transcript = Path(td) / "conv" / ".system_generated" / "logs" / "transcript.jsonl"
            transcript.parent.mkdir(parents=True)
            transcript.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
            _, bridge_steps, _ = bridge_cost.parse_transcript_cost_steps(str(transcript))
            totals, models = cycle.collect_token_stats(td)
        self.assertEqual(2, totals["calls"])
        self.assertEqual({"gemini-helium"}, set(models))
        self.assertEqual(["gemini-helium", "gemini-helium"], [s[1] for s in bridge_steps])
        bridge_total = sum(s[5] for s in bridge_steps)
        expected = ((1000 + 2000) * 1.50 + (4000 + 8000) * 0.075 + (500 + 1000) * 7.50) / 1_000_000.0
        self.assertAlmostEqual(expected, bridge_total)
        self.assertAlmostEqual(expected, models["gemini-helium"]["cost"])
        self.assertAlmostEqual(bridge_total, models["gemini-helium"]["cost"])

    def test_ac8_unknown_and_third_party_fallback_consistency_and_labels(self):
        unknown_inputs = (
            "gw:relay/gpt-6.3-astra",
            "xingchi/gpt-6.3-astra",
            "deepseek-v3",
            "unknown-future-model",
            "gw:relay/gemini-helium-high",
        )
        for raw in unknown_inputs:
            with self.subTest(raw=raw):
                b_fam = bridge_cost.canonical_model_family(raw)
                c_fam = cycle.canonical_model_family(raw)
                self.assertEqual(b_fam, c_fam)
                self.assertTrue(b_fam.startswith("gateway:"), f"expected gateway:* for {raw!r}, got {b_fam!r}")
                for date in ("2026-11-30", "2026-12-01", "2027-01-01"):
                    self.assertEqual((0.0, 0.0, 0.0), bridge_cost.google_model_rates_per_m(b_fam, date))
                    self.assertEqual((0.0, 0.0, 0.0), cycle.get_model_rates(c_fam, date))
                self.assertEqual(bridge_cost.format_model_family_label(b_fam), cycle.format_model_label(c_fam))
                self.assertTrue(cycle.format_model_label(c_fam).startswith("🌐 "))

        # Empty / None / "none" keep backward-compatible mapping to gemini-3.8-flash
        for empty_raw in ("", None, "none", "  NONE  "):
            with self.subTest(empty_raw=empty_raw):
                self.assertEqual("gemini-3.8-flash", bridge_cost.canonical_model_family(empty_raw))
                self.assertEqual("gemini-3.8-flash", cycle.canonical_model_family(empty_raw))

        # Transcript with third-party models must cost 0.0 in both ledgers and never fold into gemini-3.8-flash
        steps = [
            {
                "type": "PLANNER_RESPONSE",
                "model": "gw:relay/gpt-6.3-astra",
                "step_index": 1,
                "created_at": "2026-12-01T01:00:00Z",
                "input_tokens": 5000,
                "cache_read_tokens": 10000,
                "output_tokens": 2000,
            },
            {
                "type": "CHECKPOINT",
                "model": "deepseek-v3",
                "step_index": 2,
                "created_at": "2026-12-01T02:00:00Z",
                "input_tokens": 3000,
                "cache_read_tokens": 0,
                "output_tokens": 1000,
            },
        ]
        with tempfile.TemporaryDirectory(prefix="cost_unknown_") as td:
            transcript = Path(td) / "conv" / ".system_generated" / "logs" / "transcript.jsonl"
            transcript.parent.mkdir(parents=True)
            transcript.write_text("\n".join(json.dumps(s) for s in steps) + "\n", encoding="utf-8")
            _, bridge_steps, _ = bridge_cost.parse_transcript_cost_steps(str(transcript))
            totals, models = cycle.collect_token_stats(td)
            self.assertEqual(2, totals["calls"])
            self.assertEqual(0.0, totals["cost"])
            self.assertNotIn("gemini-3.8-flash", models)
            self.assertEqual(0.0, sum(s[5] for s in bridge_steps))
            self.assertEqual(set(models.keys()), {s[1] for s in bridge_steps})

            # Verify JSON & terminal CLI output labels for gateway:* models
            import io
            from unittest import mock

            buf_json = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["calc_cycle_cost.py", "--brain-dir", td, "--all-time", "--json"]),
                mock.patch.object(sys, "stdout", buf_json),
            ):
                cycle.main()
            payload = json.loads(buf_json.getvalue())
            self.assertEqual(0.0, payload["financial_usd"]["actual_cost"])
            for fam, info in payload["models"].items():
                self.assertTrue(fam.startswith("gateway:"))
                self.assertTrue(info["label"].startswith("🌐 "))

            buf_txt = io.StringIO()
            with (
                mock.patch.object(sys, "argv", ["calc_cycle_cost.py", "--brain-dir", td, "--all-time"]),
                mock.patch.object(sys, "stdout", buf_txt),
            ):
                cycle.main()
            txt_out = buf_txt.getvalue()
            self.assertIn("🌐 deepseek-v3", txt_out)


if __name__ == "__main__":
    unittest.main()

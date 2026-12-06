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


if __name__ == "__main__":
    unittest.main()

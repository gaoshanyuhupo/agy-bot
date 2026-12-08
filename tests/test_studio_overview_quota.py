#!/usr/bin/env python3
"""C8: Remove duplicate quota UI without weakening cached costs API privacy."""

from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from studio.data_sources import (  # noqa: E402
    StudioDataSources,
    _sanitize_controlled_label,
)


class TestOverviewQuotaCompatibility(unittest.TestCase):
    def test_c8_duplicate_card_removed_core_ui_and_quota_type_preserved(self) -> None:
        src = (REPO_ROOT / "webui/src/components/OverviewView.tsx").read_text(encoding="utf-8")
        self.assertNotIn("Cached Plan Quota", src)
        self.assertNotIn("costsData.quota_groups", src)
        self.assertEqual(src.count("<GoogleAccountsPanel"), 1)
        for preserved in (
            'id="costs"',
            "fetchCosts",
            "setAccountFilter",
            "setPlanFilter",
            "setScope",
            "costsData.week",
            "costsData.month",
            "costsData.by_model_month",
            "costsData?.by_account_month",
            "costsData?.by_plan_month",
            "costsData.daily_14d",
        ):
            with self.subTest(preserved=preserved):
                self.assertIn(preserved, src)
        types_src = (REPO_ROOT / "webui/src/types.ts").read_text(encoding="utf-8")
        self.assertIn("export interface QuotaGroup {", types_src)
        self.assertIn("quota_groups: QuotaGroup[];", types_src)

    def test_c5_costs_reject_unknown_switched_and_logged_out_cache(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            path = root / "quota.json"
            owner = {"account_id": "a", "lifecycle_generation": "life-a"}
            snap = {**owner, "fetched_at_epoch": time.time() - 30, "freshness": "stale",
                    "outcome": "transient_error", "groups": [{"name": "Gemini Models", "buckets": []}]}
            path.write_text(json.dumps(snap))
            sources = StudioDataSources(bus_dir=root / "bus", schedules_file=root / "schedules.json",
                cost_ledger_file=root / "ledger.json", cost_config_file=root / "cost.json", quota_cache_file=path,
                google_accounts_dir=root / "accounts")
            for current in (None, {"account_id": "b", "lifecycle_generation": "life-b"}, {**owner, "lifecycle_generation": "new-a"}):
                with self.subTest(owner=current), mock.patch.object(sources, "active_cache_owner_ro", return_value=current):
                    result = sources.get_costs(scope="all")
                self.assertEqual([], result["quota_groups"])
                self.assertEqual("unknown", result["quota_snapshot"]["outcome"])
            with mock.patch.object(sources, "active_cache_owner_ro", return_value=owner), mock.patch.object(sources, "_account_cache_manager_ro", return_value=mock.Mock(cache_snapshot_matches=mock.Mock(return_value=True))):
                result = sources.get_costs(scope="all")
            self.assertEqual("stale", result["quota_snapshot"]["freshness"])
            self.assertEqual("transient_error", result["quota_snapshot"]["outcome"])
            self.assertEqual("a", result["quota_snapshot"]["account_id"])
            self.assertGreaterEqual(result["quota_snapshot"]["age_sec"], 30)
            self.assertNotIn("lifecycle_generation", json.dumps(result))
            snap.pop("account_id")
            path.write_text(json.dumps(snap))
            with mock.patch.object(sources, "active_cache_owner_ro", return_value=owner), mock.patch.object(sources, "_account_cache_manager_ro", return_value=mock.Mock(cache_snapshot_matches=mock.Mock(return_value=True))):
                self.assertEqual([], sources.get_costs(scope="all")["quota_groups"])

    def test_c5_costs_requires_authoritative_current_source_proof(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            owner = {"account_id": "a", "lifecycle_generation": "life-a"}
            path = root / "quota.json"
            path.write_text(json.dumps({**owner, "fetched_at_epoch": time.time() - 30, "freshness": "fresh", "outcome": "success", "groups": [{"name": "Gemini Models", "buckets": []}]}))
            sources = StudioDataSources(bus_dir=root / "bus", quota_cache_file=path, google_accounts_dir=root / "accounts")
            manager = mock.Mock()
            manager.cache_snapshot_matches.return_value = False  # e.g. new token/tier refusal after cached success
            with mock.patch.object(sources, "active_cache_owner_ro", return_value=owner), mock.patch.object(sources, "_account_cache_manager_ro", return_value=manager):
                self.assertEqual([], sources.get_costs()["quota_groups"])
            manager.cache_snapshot_matches.assert_called_once()

    def test_c8_cached_quota_known_labels_exact_only_and_api_compatible(self) -> None:
        with tempfile.TemporaryDirectory(prefix="studio_c8_quota_") as td:
            root = Path(td)
            quota_cache = root / "quota_usage.json"
            owner = {"account_id": "synthetic-a", "lifecycle_generation": "synthetic-generation"}
            snapshot = {
                **owner, "fetched_at_epoch": time.time(), "freshness": "fresh", "outcome": "success",
                "groups": [
                    {
                        "name": "Gemini Models",
                        "buckets": [
                            {"name": "Weekly", "window": "weekly", "remaining_fraction": 0.72},
                            {"name": "5 hours", "window": "5h", "remaining_fraction": 0.5},
                            {"name": "Weekly Limit Remaining", "window": "weekly", "remaining_fraction": 0.9},
                            {"name": "Five Hour Limit Remaining", "window": "5h", "remaining_fraction": 0.6},
                        ],
                    },
                    {"name": "Claude / GPT", "buckets": []},
                    {"name": "valid-group-1", "buckets": [{"name": "5h_window", "window": "5h"}]},
                    {"name": "Arbitrary private free text", "buckets": []},
                    {"name": "Gemini Models private suffix", "buckets": []},
                    {"name": "Gemini Models /srv/private", "buckets": []},
                    {
                        "name": "Gemini Models alice@example.com",
                        "buckets": [
                            {"name": "Weekly private suffix", "window": "private window"},
                            {"name": "5-Hour token=synthetic_fixture", "window": "5h /srv/private"},
                            {"name": "Weekly Limit Remaining private suffix", "window": "weekly"},
                            {"name": "Five Hour Limit Remaining /srv/private", "window": "5h"},
                        ],
                    },
                    {"name": "Claude / GPT\nprivate suffix", "buckets": []},
                    {"name": "Gemini Models\x00", "buckets": []},
                    {"name": "Claude and GPT models", "buckets": []},
                    {"name": "Claude and GPT models private suffix", "buckets": []},
                ]
            }
            original = json.dumps(snapshot)
            quota_cache.write_text(original, encoding="utf-8")
            sources = StudioDataSources(
                bus_dir=root / "bus",
                schedules_file=root / "schedules.json",
                cost_ledger_file=root / "ledger.json",
                cost_config_file=root / "cost_config.json",
                quota_cache_file=quota_cache,
                google_accounts_dir=root / "accounts",
            )
            with mock.patch.object(sources, "active_cache_owner_ro", return_value=owner), mock.patch.object(sources, "_account_cache_manager_ro", return_value=mock.Mock(cache_snapshot_matches=mock.Mock(return_value=True))):
                result = sources.get_costs(scope="all")
            self.assertTrue(result["ok"])
            self.assertTrue(result["readonly"])
            groups = result["quota_groups"]
            self.assertEqual(
                [group["name"] for group in groups],
                ["Gemini Models", "Claude / GPT", "valid-group-1"]
                + ["unknown"] * 6
                + ["Claude and GPT models", "unknown"],
            )
            self.assertEqual(groups[0]["buckets"][0]["name"], "Weekly")
            self.assertEqual(groups[0]["buckets"][0]["remaining_pct"], 72.0)
            self.assertEqual(groups[0]["buckets"][1]["name"], "5 hours")
            self.assertEqual(groups[0]["buckets"][2]["name"], "Weekly Limit Remaining")
            self.assertEqual(groups[0]["buckets"][3]["name"], "Five Hour Limit Remaining")
            self.assertEqual(groups[2]["buckets"][0]["name"], "5h_window")
            self.assertEqual(groups[2]["buckets"][0]["window"], "5h")
            for index, bucket in enumerate(groups[6]["buckets"]):
                self.assertEqual(bucket["name"], "unknown")
                self.assertEqual(bucket["window"], ["unknown", "unknown", "weekly", "5h"][index])
            for group in groups:
                self.assertEqual(set(group), {"name", "buckets"})
                for bucket in group["buckets"]:
                    self.assertEqual(
                        set(bucket), {"name", "window", "remaining_pct", "reset_countdown"}
                    )
            payload = json.dumps(result)
            for forbidden in ("private", "alice@", "/srv/", "synthetic_fixture", "\\u0000"):
                self.assertNotIn(forbidden, payload)
            self.assertEqual(quota_cache.read_text(encoding="utf-8"), original)
            self.assertEqual(list(root.iterdir()), [quota_cache])

    def test_c8_known_quota_exception_does_not_relax_global_label_filter(self) -> None:
        for raw in (
            "Gemini Models", "Claude / GPT", "Claude and GPT models", "Weekly Limit Remaining",
            "Five Hour Limit Remaining", "private free text", "Weekly private",
        ):
            with self.subTest(raw=raw):
                self.assertEqual(_sanitize_controlled_label(raw), "unknown")


if __name__ == "__main__":
    unittest.main()

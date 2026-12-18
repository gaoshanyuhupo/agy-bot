#!/usr/bin/env python3
"""C1-C8 account-fact regressions: synthetic identities, private roots, no live I/O.

The numbered contract is the account/quota research §9, not the older activation
suite's C1-C8. Every collector is an explicit fake. Multiprocess cases use real
flock leases against one private TemporaryDirectory, never a daemon or browser.
"""
from __future__ import annotations

import ast
import copy
import io
import json
import multiprocessing
from pathlib import Path
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
for directory in (REPO_ROOT / "bridge", REPO_ROOT):
    if str(directory) not in sys.path:
        sys.path.insert(0, str(directory))

import google_accounts as ga  # noqa: E402
from scripts import agy_model_discovery as discovery  # noqa: E402


NOW = 1_800_000_000.0


def _no_external_io(*args, **kwargs):
    raise AssertionError("Live network/CLI/browser I/O forbidden in account truth tests")


def _token(email="a@example.com", tag="initial", *, expired=False):
    return {
        "auth_method": "oauth-personal", "id_token_email": email,
        "token": {"access_token": "OFFLINE_ACCESS_" + tag,
                  "refresh_token": "OFFLINE_REFRESH_" + tag,
                  "expiry": "2000-01-01T00:00:00Z" if expired else "2099-01-01T00:00:00Z"},
    }


def _quota(now=NOW, fraction=0.72, *, window="weekly", model="gemini-future"):
    return {"fetched_at_iso": ga._iso_at(now), "fetched_at_epoch": now,
            "groups": [{"id": "observed-pool", "name": "Gemini observed pool",
                        "model_ids": [model], "buckets": [
                            {"id": "observed-bucket", "window": window,
                             "remaining_fraction": fraction,
                             "reset_time": ga._iso_at(now + 3600)}]}]}


def _manager(root, now=NOW):
    root = Path(root)
    return ga.GoogleAccountManager(
        root_dir=root / "accounts", host_token_path=root / "host" / "oauth-token",
        quota_cache_file=root / "cache" / "quota.json", auto_adopt_host=False,
        agy_bin="/nonexistent/offline-account-truth-agy", clock_fn=lambda: now,
        http_request_fn=_no_external_io, popen_fn=_no_external_io,
    )


def _process_hold_source(root, aid, snapshot, connection, release):
    """Child owns an actual flock descriptor; pipe carries only synthetic data."""
    try:
        mgr = _manager(root)
        with mgr._source_lease(aid, tuple(snapshot), "quota") as status:
            connection.send(("lease", status))
            if status == "started" and not release.wait(8):
                raise AssertionError("Timed out waiting for test lease release")
        connection.send(("done", True))
    except BaseException as exc:
        connection.send(("error", type(exc).__name__, str(exc)))
    finally:
        connection.close()


def _process_collect_quota(root, connection, release):
    try:
        mgr = _manager(root)

        def quota(aid):
            connection.send(("entered", aid))
            if not release.wait(8):
                raise AssertionError("Timed out waiting for fake collector release")
            return _quota()

        mgr.fetch_account_quota_isolated = quota
        mgr.fetch_account_tier_isolated = lambda aid: {"tier_id": "pro-tier"}
        connection.send(("result", mgr.refresh_account_quota_and_tier("a")))
    except BaseException as exc:
        connection.send(("error", type(exc).__name__, str(exc)))
    finally:
        connection.close()


class AccountTruthTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="account-truth-offline-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.now = NOW
        self.enterContext(mock.patch("subprocess.Popen", side_effect=_no_external_io))
        self.enterContext(mock.patch("socket.create_connection", side_effect=_no_external_io))
        self.enterContext(mock.patch("urllib.request.OpenerDirector.open", side_effect=_no_external_io))
        self.enterContext(mock.patch.object(ga.time, "time", side_effect=lambda: self.now))
        self.enterContext(mock.patch.object(ga.secrets, "randbelow", return_value=0))
        self.manager = self.new_manager()

    def new_manager(self):
        mgr = _manager(self.root)
        mgr._clock_fn = lambda: self.now
        return mgr

    def raw(self, aid="a", manager=None):
        mgr = manager or self.manager
        with mgr._exclusive_lock():
            return copy.deepcopy(mgr._load_registry_locked()["accounts"][aid])

    def mutate(self, aid, change, manager=None):
        mgr = manager or self.manager
        with mgr._exclusive_lock():
            registry = mgr._load_registry_locked()
            change(registry["accounts"][aid])
            mgr._save_registry_locked(registry)

    def write_token(self, aid="a", email="a@example.com", tag="initial", *, expired=False):
        doc = _token(email, tag, expired=expired)
        ga._write_bytes_atomic_0600(self.manager.token_path_for(aid), json.dumps(doc).encode(),
                                    boundary=self.manager.root_dir)
        return doc

    def seed(self, aid="a", email="a@example.com"):
        doc = self.write_token(aid, email)
        self.manager.register_logged_in_account(aid, token_doc=doc)
        self.mutate(aid, lambda rec: rec.update(
            google_user_id="synthetic-subject-" + aid,
            credential_fingerprint=ga.compute_credential_fingerprint("synthetic-subject-" + aid)))
        return doc

    def facts(self, aid="a", *, fraction=0.72, observed=None, catalog=True):
        stamp = self.now if observed is None else observed

        def update(rec):
            rec.update(quota=_quota(stamp, fraction), plan_tier="pro", plan_label="Pro",
                       tier={"raw_id": "pro-tier", "normalized_class": "pro"})
            for source in ("quota", "tier"):
                ga._set_source_outcome(rec, source, "success", now=stamp)
            if catalog:
                rec["catalog"] = {"models": [{"id": "model-" + aid, "provenance": "native"}],
                                  "observed_at": ga._iso_at(stamp)}
                ga._set_source_outcome(rec, "catalog", "success", now=stamp)
        self.mutate(aid, update)

    def snapshot(self, aid="a"):
        return ga._account_lifecycle_snapshot(self.raw(aid))

    def fake_collectors(self, manager=None, *, quota=None, tier=None):
        mgr = manager or self.manager
        mgr.fetch_account_quota_isolated = mock.Mock(side_effect=quota or (lambda aid: _quota(self.now)))
        mgr.fetch_account_tier_isolated = mock.Mock(side_effect=tier or (lambda aid: {"tier_id": "pro-tier"}))
        return mgr.fetch_account_quota_isolated, mgr.fetch_account_tier_isolated

    def start_thread(self, operation):
        result, errors = [], []

        def run():
            try:
                result.append(operation())
            except BaseException as exc:
                errors.append(exc)
        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        return thread, result, errors

    def join_thread(self, thread, errors):
        thread.join(5)
        self.assertFalse(thread.is_alive(), "Offline worker remained blocked")
        if errors:
            raise errors[0]

    def read_cache(self):
        return json.loads(self.manager.quota_cache_file.read_text())

    def quota_consumers(self):
        """Actual consumer functions; AST avoids importing Bridge's runtime globals."""
        import cost_usage
        from studio.data_sources import StudioDataSources

        mgr = self.manager
        sources = StudioDataSources(bus_dir=self.root / "bus", schedules_file=self.root / "schedules.json",
            cost_ledger_file=self.root / "ledger.json", cost_config_file=self.root / "cost.json",
            quota_cache_file=mgr.quota_cache_file, google_accounts_dir=mgr.root_dir)
        sources.account_manager = mgr
        self.fake_collectors()
        env = dict(cost_usage=cost_usage, QUOTA_CACHE_FILE=str(mgr.quota_cache_file),
            _active_google_cache_owner=mgr.active_cache_owner, _get_google_cache_manager=lambda: mgr,
            _get_google_account_manager=lambda: mgr, _usage_fetch_lock=threading.Lock(), log=lambda *_: None)
        tree = ast.parse((REPO_ROOT / "bridge/bridge.py").read_text())
        tree.body = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in {"_load_cached_plan_quota", "fetch_plan_quota_data"}]
        exec(compile(tree, "<offline-bridge-quota-consumers>", "exec"), env)
        return env["fetch_plan_quota_data"], sources

    def assert_quota_consumers_blocked(self, fetch, sources):
        snapshot, stale, error = fetch(force_live=False)
        self.assertTrue(stale, "A blocked refresh must not claim current quota")
        self.assertTrue(error)
        self.assertTrue(snapshot is None or (snapshot.get("freshness") != "fresh"
                                            and snapshot.get("outcome") != "success"))
        costs = sources.get_costs(scope="all")
        self.assertNotEqual("fresh", costs["quota_snapshot"]["freshness"])
        self.assertNotEqual("success", costs["quota_snapshot"]["outcome"])
        self.assertEqual([], costs["quota_groups"])
        self.manager.fetch_account_quota_isolated.assert_not_called()
        self.manager.fetch_account_tier_isolated.assert_not_called()

    def visible_files(self):
        paths = [self.manager.registry_path, self.manager.quota_cache_file,
                 self.manager.token_path_for("a"), self.manager.host_token_path]
        return {str(path): path.read_bytes() if path.exists() else None for path in paths}


class TestC1C2ObservationSemantics(AccountTruthTestCase):
    def test_c1_partial_weekly_observation_remains_unknown_elsewhere(self):
        self.seed()
        self.facts()
        public = self.manager.get_account("a")
        summary = public["quota_summary"]
        self.assertEqual(72, summary["gemini_weekly_pct"])
        for key in ("gemini_5h_pct", "claude_gpt_5h_pct", "claude_gpt_weekly_pct"):
            self.assertIsNone(summary[key], key)
        self.assertIsNone(summary["claude_gpt_weekly_reset_at"])
        pools = self.manager.summarize_plan_quotas()["tiers"][0]["pools"]
        self.assertEqual(1, pools["gemini_weekly"]["accounts_with_data"])
        self.assertEqual(0, pools["claude_gpt_weekly"]["accounts_with_data"])
        self.assertIsNone(pools["claude_gpt_weekly"]["avg_remaining_pct"])
        self.assertIsNone(self.manager.recommend_account("claude_gpt")["recommended"])

    def test_c1_explicit_zero_is_distinct_from_missing(self):
        summary = ga._extract_quota_summary(_quota(fraction=0))
        self.assertEqual({"state": "explicit", "value": 0.0},
                         summary["groups"][0]["buckets"][0]["fraction"])
        self.assertEqual(0, summary["gemini_weekly_pct"])
        self.assertIsNone(summary["gemini_5h_pct"])

    def test_c2_arbitrary_model_group_daily_and_raw_window_are_preserved(self):
        raw = {"groups": [{"id": "new-pool-v9", "name": "Future family",
                           "modelIds": ["future-model-v99"], "buckets": [
                               {"bucketId": "daily-pool", "window": "daily", "remainingFraction": 0.123456},
                               {"id": "novel-window", "window": "rolling-17h", "remaining_fraction": 0.88}]}]}
        summary = ga._extract_quota_summary(raw)
        group = summary["groups"][0]
        self.assertEqual("new-pool-v9", group["id"])
        self.assertEqual(["future-model-v99"], group["model_ids"])
        self.assertEqual("explicit_model_ids", group["mapping_evidence"])
        daily, novel = group["buckets"]
        self.assertEqual("daily", daily["window_raw"])
        self.assertEqual("daily", daily["window_class"])
        self.assertEqual(0.123456, daily["fraction"]["value"])
        self.assertEqual("rolling-17h", novel["window_raw"])
        self.assertEqual("unknown", novel["window_class"])
        for family in ("gemini", "claude_gpt"):
            for window in ("5h", "weekly"):
                self.assertIsNone(summary[f"{family}_{window}_pct"])

    def test_c2_missing_invalid_and_out_of_range_are_not_invented_zero(self):
        cases = [({}, "missing"), ({"remaining_fraction": None}, "invalid"),
                 ({"remaining_fraction": True}, "invalid"), ({"remaining_fraction": "bad"}, "invalid"),
                 ({"remaining_fraction": "NaN"}, "invalid"), ({"remaining_fraction": "Infinity"}, "invalid"),
                 ({"remaining_fraction": -0.01}, "invalid"), ({"remaining_fraction": 1.01}, "invalid")]
        for fields, expected in cases:
            with self.subTest(fields=fields):
                raw = _quota()
                raw["groups"][0]["buckets"] = [dict(id="bucket", window="weekly", **fields)]
                summary = ga._extract_quota_summary(raw)
                fraction = summary["groups"][0]["buckets"][0]["fraction"]
                self.assertEqual({"state": expected}, fraction)
                self.assertIsNone(summary["gemini_weekly_pct"])
        # No verified proto3 schema/default adapter exists: merely claiming one is
        # not evidence that an omitted field decodes as zero.
        self.assertEqual({"state": "missing"}, ga._fraction_presence(
            {"schema_version": "untrusted-proto3", "reset_time": "2030-01-01T00:00:00Z"}))

    def test_c2_safe_normalization_does_not_turn_missing_fraction_into_invalid(self):
        raw = _quota()
        raw["groups"][0]["buckets"] = [{"id": "missing-fraction", "window": "weekly"}]
        normalized = ga._extract_quota_summary(raw)
        projected = ga._extract_quota_summary(normalized)
        self.assertEqual({"state": "missing"}, normalized["groups"][0]["buckets"][0]["fraction"])
        self.assertEqual({"state": "missing"}, projected["groups"][0]["buckets"][0]["fraction"])
        self.assertIsNone(projected["gemini_weekly_pct"])

    def test_c2_tier_tokens_are_explicit_not_substring_matches(self):
        for value, expected in (("enterprise-provisioned", "enterprise"), ("pro-tier", "pro"),
                                ("provisioned", "unknown"), ("future-plan-v99", "unknown"),
                                ({"id": "future-tier", "name": "Unlisted"}, "unknown"),
                                (None, "unknown")):
            with self.subTest(value=value):
                self.assertEqual(expected, ga.classify_plan_tier(value)[0])


class TestC3C4SourceTruth(AccountTruthTestCase):
    def test_c3_identity_success_and_reload_do_not_refresh_old_quota_or_tier(self):
        self.seed()
        yesterday = self.now - 86400
        self.facts(fraction=0.9, observed=yesterday)
        self.manager._http_request_fn = mock.Mock(return_value={"id": "synthetic-subject-a", "email": "a@example.com"})
        identity = self.manager.refresh_account("a")
        self.assertEqual("success", identity["sources"]["identity"]["outcome"])
        self.fake_collectors(quota=lambda aid: (_ for _ in ()).throw(RuntimeError("offline failure")),
                             tier=lambda aid: (_ for _ in ()).throw(RuntimeError("offline failure")))
        self.manager.refresh_account_quota_and_tier("a")
        reloaded = self.new_manager()
        before = reloaded.registry_path.read_bytes()
        view = reloaded.get_account("a")
        reloaded.list_accounts()
        self.assertEqual(before, reloaded.registry_path.read_bytes(), "GET must not mint facts")
        for source in ("quota", "tier"):
            self.assertEqual("stale", view["sources"][source]["freshness"])
            self.assertEqual("transient_error", view["sources"][source]["outcome"])
            self.assertEqual(ga._iso_at(yesterday), view["sources"][source]["succeeded_at"])
            self.assertEqual(ga._iso_at(self.now), view["sources"][source]["attempted_at"])
        self.assertEqual(90, view["quota_summary"]["gemini_weekly_pct"])
        self.assertEqual(ga._iso_at(yesterday), view["quota_summary"]["fetched_at_iso"])
        self.assertIsNone(reloaded.recommend_account("gemini")["recommended"])
        self.assertEqual(0, reloaded.summarize_plan_quotas()["tiers"][0]["pools"]["gemini_weekly"]["accounts_with_data"])

    def test_c3_ttl_expires_without_a_refresh_and_projection_is_pure(self):
        self.seed()
        self.facts()
        before = self.manager.registry_path.read_bytes()
        self.assertEqual("fresh", self.manager.get_account("a")["sources"]["quota"]["freshness"])
        self.now += ga.SOURCE_TTLS["quota"] + 1
        self.assertEqual("stale", self.new_manager().get_account("a")["sources"]["quota"]["freshness"])
        self.assertEqual(before, self.manager.registry_path.read_bytes())

    def test_c3_success_receipt_cannot_bless_old_or_future_observation(self):
        for offset in (-86400, 86400):
            with self.subTest(offset=offset):
                rec = {"quota": _quota(self.now + offset)}
                ga._set_source_outcome(rec, "quota", "success", now=self.now,
                                       observed_at=ga._iso_at(self.now + offset))
                self.assertNotEqual("fresh", ga._source_view(rec, "quota", now=self.now)["freshness"])

    def test_c4_quota_eligibility_survives_identity_token_and_tier_success(self):
        self.seed()
        self.facts()
        self.mutate("a", lambda rec: (ga._set_source_outcome(rec, "quota", "eligibility_blocked", now=self.now,
                                  error_code="eligibility_location_restricted"),
                                  rec.update(last_error=ga.ELIGIBILITY_LOCATION_ERROR)))
        self.manager._http_request_fn = mock.Mock(return_value={"id": "synthetic-subject-a", "email": "a@example.com"})
        self.manager.refresh_account("a")
        self.mutate("a", lambda rec: ga._set_source_outcome(rec, "token", "success", now=self.now))
        self.mutate("a", lambda rec: ga._set_source_outcome(rec, "tier", "success", now=self.now))
        self.fake_collectors()
        receipt = self.manager.refresh_account_quota_and_tier("a")
        self.manager.fetch_account_quota_isolated.assert_not_called()
        self.manager.fetch_account_tier_isolated.assert_not_called()
        self.assertEqual("blocked", receipt["receipt"]["sources"]["quota"]["status"])
        view = self.new_manager().get_account("a")
        self.assertEqual("eligibility_blocked", view["sources"]["quota"]["outcome"])
        self.assertEqual(ga.ELIGIBILITY_LOCATION_ERROR, view["last_error"])
        self.assertEqual(72, view["quota_summary"]["gemini_weekly_pct"])
        self.assertIsNone(self.manager.recommend_account("gemini")["recommended"])

    def test_c4_every_blocked_source_excludes_otherwise_fresh_quota(self):
        self.seed()
        self.facts()
        for source in ("identity", "token", "tier", "quota"):
            for outcome in ("permission_denied", "verification_required", "auth_required", "eligibility_blocked"):
                with self.subTest(source=source, outcome=outcome):
                    self.facts()
                    self.mutate("a", lambda rec: rec.update(sources={k: v for k, v in rec["sources"].items()
                                                                     if k not in ("identity", "token")}))
                    self.mutate("a", lambda rec: ga._set_source_outcome(rec, source, outcome, now=self.now))
                    self.assertIsNone(self.manager.recommend_account("gemini")["recommended"])

    def test_c4_real_identity_403_rejects_quota_in_bridge_and_studio(self):
        self.seed()
        self.facts()
        self.manager.switch_account("a")
        fetch, sources = self.quota_consumers()
        self.assertEqual("fresh", fetch(force_live=False)[0]["freshness"])
        self.assertEqual("success", sources.get_costs()["quota_snapshot"]["outcome"])
        original_cache = self.manager.quota_cache_file.read_bytes()
        self.manager._http_request_fn = mock.Mock(side_effect=ga.GoogleProbeError("offline", status_code=403))
        with self.assertRaises(ga.GoogleProbeError):
            self.manager.refresh_account("a")
        self.assertEqual("permission_denied", self.manager.get_account("a")["sources"]["identity"]["outcome"])
        # A delayed old writer cannot defeat the authoritative registry denial.
        self.manager.quota_cache_file.write_bytes(original_cache)
        self.assert_quota_consumers_blocked(fetch, sources)
        self.assertEqual(72, self.manager.get_account("a")["quota_summary"]["gemini_weekly_pct"])
        self.manager._http_request_fn.assert_called_once()

    def test_c4_all_source_denials_reject_replayed_cache_in_real_consumers(self):
        self.seed()
        self.facts()
        self.manager.switch_account("a")
        fetch, sources = self.quota_consumers()
        for source in ga.SOURCE_NAMES:
            for outcome in sorted(ga.BLOCKED_OUTCOMES):
                with self.subTest(source=source, outcome=outcome):
                    self.mutate("a", lambda rec: rec.update(sources={}, last_error=""))
                    self.facts()
                    self.manager.publish_active_quota(self.manager.active_cache_owner(), {})
                    old_cache = self.manager.quota_cache_file.read_bytes()
                    self.mutate("a", lambda rec: ga._set_source_outcome(rec, source, outcome, now=self.now))
                    self.manager.quota_cache_file.write_bytes(old_cache)
                    self.assertFalse(self.manager.cache_snapshot_matches(self.read_cache()))
                    self.assert_quota_consumers_blocked(fetch, sources)
                    self.assertIsNone(self.new_manager().recommend_account("gemini")["recommended"])

    def test_c4_unrelated_success_cannot_unblock_quota_consumers(self):
        self.seed()
        self.facts()
        self.manager.switch_account("a")
        fetch, sources = self.quota_consumers()
        for source in ("identity", "token", "tier", "catalog"):
            with self.subTest(source=source):
                self.mutate("a", lambda rec: rec.update(sources={}, last_error=""))
                self.facts()
                self.mutate("a", lambda rec: ga._set_source_outcome(rec, source, "permission_denied", now=self.now))
                self.mutate("a", lambda rec: ga._set_source_outcome(rec, "quota", "success", now=self.now))
                owner = self.manager.active_cache_owner()
                self.manager.publish_active_quota(owner, {})
                self.assert_quota_consumers_blocked(fetch, sources)
                self.mutate("a", lambda rec: ga._set_source_outcome(rec, source, "success", now=self.now))
                self.manager.publish_active_quota(owner, {})
                snapshot, stale, error = fetch(force_live=False)
                self.assertEqual("fresh", snapshot["freshness"])
                self.assertFalse(stale)
                self.assertEqual("", error)
                self.assertEqual("success", sources.get_costs()["quota_snapshot"]["outcome"])

    def test_c4_quota_consumers_do_not_refresh_expired_observations_on_read(self):
        self.seed()
        self.facts()
        self.manager.switch_account("a")
        fetch, sources = self.quota_consumers()
        original_cache = self.manager.quota_cache_file.read_bytes()
        self.now += ga.SOURCE_TTLS["quota"] + 1
        self.fake_collectors(quota=lambda aid: (_ for _ in ()).throw(RuntimeError("offline")),
                             tier=lambda aid: (_ for _ in ()).throw(RuntimeError("offline")))
        snapshot, stale, _ = fetch(force_live=False)
        self.assertTrue(stale)
        self.assertEqual(NOW, snapshot["fetched_at_epoch"])
        registry = self.manager.registry_path.read_bytes()
        for _ in range(2):
            costs = sources.get_costs()
            self.assertEqual("stale", costs["quota_snapshot"]["freshness"])
            self.assertEqual(NOW, costs["quota_snapshot"]["fetched_at_epoch"])
        self.assertEqual(registry, self.manager.registry_path.read_bytes())
        self.assertNotEqual(original_cache, self.manager.quota_cache_file.read_bytes())

    def test_c4_strict_diagnostic_is_source_owned_and_safe(self):
        rec = {}
        ga._set_source_outcome(rec, "quota", "eligibility_blocked", now=self.now,
                               error_code="eligibility_location_restricted")
        ga._set_source_outcome(rec, "quota", "transient_error", now=self.now + 10,
                               error_code="quota_collection_failed")
        self.assertEqual("eligibility_blocked", ga._source_view(rec, "quota", now=self.now + 10)["outcome"])
        ga._set_source_outcome(rec, "tier", "success", now=self.now + 10)
        self.assertEqual("eligibility_blocked", ga._source_view(rec, "quota", now=self.now + 10)["outcome"])
        ga._set_source_outcome(rec, "quota", "success", now=self.now + 20)
        self.assertEqual("success", ga._source_view(rec, "quota", now=self.now + 20)["outcome"])
        hostile = {"sources": {"quota": {"safe_error_code": "https://example.test/auth?secret=offline",
                                       "source_kind": "a@example.com", "source_version": "/private/offline"}}}
        public = ga.to_public_dict(hostile)
        self.assertEqual("", public["sources"]["quota"]["safe_error_code"])
        self.assertEqual("", public["sources"]["quota"]["source_kind"])
        self.assertNotIn("https://", json.dumps(public))

    def test_c4_source_token_metadata_does_not_open_a_secret_storage_exception(self):
        safe = {"accounts": {"a": {"sources": {"token": {"outcome": "success", "source_kind": "native_acp"}}}}}
        ga._assert_no_secret_keys_recursive(safe)
        for payload in ({"token": {"access_token": "OFFLINE_SECRET"}},
                        {"access_token": "OFFLINE_SECRET"}, {"refresh_token": "OFFLINE_SECRET"}):
            with self.subTest(payload=payload):
                bad = copy.deepcopy(safe)
                bad["accounts"]["a"]["sources"]["token"].update(payload)
                with self.assertRaises(ga.AccountError):
                    ga._assert_no_secret_keys_recursive(bad)


class TestC5C6CacheAndCatalog(AccountTruthTestCase):
    def test_c5_switch_to_empty_account_and_logout_invalidate_old_owner(self):
        self.seed()
        self.seed("b", "b@example.com")
        self.facts()
        owner_a = self.manager.active_cache_owner()
        self.assertEqual("a", owner_a["account_id"])
        self.assertTrue(self.manager.publish_active_quota(owner_a, self.raw()["quota"]))
        cached_a = self.read_cache()
        self.assertTrue(self.manager.cache_snapshot_matches(cached_a))
        self.assertFalse(self.manager.cache_snapshot_matches({"groups": cached_a["groups"], "fetched_at_epoch": self.now}))
        self.assertFalse(self.manager.cache_snapshot_matches(dict(cached_a, fetched_at_epoch=self.now - 86401)))
        self.assertFalse(self.manager.cache_snapshot_matches(dict(cached_a, fetched_at_epoch=self.now + 1)))
        self.manager.switch_account("b")
        owner_b = self.manager.active_cache_owner()
        self.assertNotEqual(owner_a, owner_b)
        self.assertFalse(self.manager.cache_snapshot_matches(cached_a))
        self.assertFalse(self.manager.publish_active_quota(owner_a, _quota()))
        empty_b = self.read_cache()
        self.assertEqual("b", empty_b["account_id"])
        self.assertEqual([], empty_b["groups"])
        self.assertEqual("invalidated", empty_b["freshness"])
        self.manager.logout_account("b")
        self.assertIsNone(self.manager.active_cache_owner())
        self.assertFalse(self.manager.cache_snapshot_matches(empty_b))
        self.assertEqual("invalidated", self.read_cache()["freshness"])

    def test_c5_publication_cannot_mint_success_for_an_unobserved_source(self):
        self.seed()
        owner = self.manager.active_cache_owner()
        self.assertTrue(self.manager.publish_active_quota(owner, dict(_quota(), outcome="success", freshness="fresh")))
        cache = self.read_cache()
        self.assertNotEqual("fresh", cache["freshness"])
        self.assertNotEqual("success", cache["outcome"])
        self.assertEqual([], cache["groups"])

    def test_c5_same_slot_relogin_invalidates_lease_and_does_not_adopt_ownerless_cache(self):
        doc = self.seed()
        self.facts()
        old_owner = self.manager.active_cache_owner()
        self.manager.register_logged_in_account("a", token_doc=doc)
        self.assertNotEqual(old_owner, self.manager.active_cache_owner())
        self.assertFalse(self.manager.publish_active_quota(old_owner, _quota()))
        ownerless = {"groups": _quota()["groups"], "fetched_at_epoch": self.now}
        self.assertFalse(self.manager.cache_snapshot_matches(ownerless))
        new_owner = self.manager.active_cache_owner()
        self.assertFalse(self.manager.publish_active_quota(new_owner, dict(_quota(), account_id="b")))

    def test_c6_catalog_history_retained_as_failed_not_empty_entitlement(self):
        self.seed()
        owner = self.manager.active_cache_owner()
        models = [{"id": "model-x", "display_name": "Model X", "provenance": "native", "selectable": True},
                  {"id": "alias-x", "provenance": "alias", "alias_of": "model-x"},
                  {"id": "static-x", "provenance": "static"}]
        self.assertTrue(self.manager.publish_catalog(owner, models, "success", self.now))
        first = self.manager.active_catalog_snapshot(owner)
        self.assertEqual("fresh", first["sources"]["catalog"]["freshness"])
        self.now += 1
        self.assertTrue(self.manager.publish_catalog(owner, [], "transient_error", self.now))
        current = self.manager.active_catalog_snapshot(owner)
        self.assertEqual(["model-x", "alias-x", "static-x"], [m["id"] for m in current["catalog"]["models"]])
        self.assertEqual("transient_error", current["sources"]["catalog"]["outcome"])
        self.assertEqual("stale", current["sources"]["catalog"]["freshness"])
        self.assertEqual("unknown", current["catalog"]["entitlement"])
        self.assertTrue(all(m["entitlement"] == "unknown" for m in current["catalog"]["models"]))
        self.seed("b", "b@example.com")
        self.manager.switch_account("b")
        self.assertIsNone(self.manager.active_catalog_snapshot(owner))
        b_owner = self.manager.active_cache_owner()
        self.manager.publish_catalog(b_owner, [{"id": "model-y", "provenance": "native"}], "success", self.now)
        self.manager.publish_catalog(b_owner, [], "schema_error", self.now)
        b = self.manager.active_catalog_snapshot(b_owner)
        self.assertEqual(["model-y"], [m["id"] for m in b["catalog"]["models"]])
        self.assertNotIn("model-x", json.dumps(b))

    def test_c6_shared_parser_preserves_native_static_alias_and_rejects_unknown_schema(self):
        for output in ("\x1b[32mmodel-x\x1b[0m\n", "ID  Name\nmodel-x  Model X\n", '["model-x"]'):
            with self.subTest(output=output):
                self.assertEqual(("model-x",), discovery.parse_agy_models(output))
        raw = {"models": [{"id": "model-x", "selectable": True},
                          {"id": "static-y", "provenance": "static", "disabled": True},
                          {"id": "alias-z", "alias_of": "model-x"}]}
        inventory = discovery.parse_agy_model_inventory(json.dumps(raw))
        self.assertEqual(["native", "static", "alias"], [m["provenance"] for m in inventory])
        self.assertTrue(all(m["entitlement"] == "unknown" for m in inventory))
        self.assertEqual("model-x", inventory[2]["alias_of"])
        for output in ('{"unknown": []}', '{"models": []}', '{"models": [{"name": "missing-id"}]}',
                       '{"models": [{"id": "alias-x", "provenance": "alias"}]}',
                       '{"models": [{"id": "model-x", "selectable": "yes"}]}'):
            with self.subTest(output=output), self.assertRaises(discovery.ModelDiscoveryError):
                discovery.parse_agy_model_inventory(output)


class TestC7Scheduling(AccountTruthTestCase):
    def test_c7_expired_renewal_result_is_not_success_or_permission_to_probe_identity(self):
        self.seed()
        self.facts()
        self.write_token(expired=True)
        self.manager.refresh_token_isolated = mock.Mock(return_value=_token(tag="not-renewed", expired=True))
        self.manager._http_request_fn = mock.Mock(side_effect=_no_external_io)
        with self.assertRaises((ga.AccountError, ga.GoogleProbeError)):
            self.manager.refresh_account("a")
        self.assertEqual(1, self.manager.refresh_token_isolated.call_count)
        self.manager._http_request_fn.assert_not_called()
        view = self.manager.get_account("a")
        self.assertNotEqual("success", view["sources"]["token"]["outcome"])
        self.assertEqual(72, view["quota_summary"]["gemini_weekly_pct"])

    def test_c7_structured_acp_refusals_are_preserved_without_untrusted_prose(self):
        for details, expected in (({"http_status": 403}, "permission_denied"),
                                  ({"http_status": 429}, "rate_limited"),
                                  ({"code": "verification_required"}, "verification_required")):
            with self.subTest(details=details):
                response = {"jsonrpc": "2.0", "id": 1, "error": {
                    "code": -32000, "message": "OFFLINE_ONLY https://example.test/private",
                    "data": details}}
                process = mock.Mock(stdout=io.StringIO(json.dumps(response) + "\n"))
                with self.assertRaises(ga.GoogleProbeError) as caught:
                    ga._acp_read_response(process, 1, time.monotonic() + 1)
                self.assertEqual(expected, ga._failure_outcome(caught.exception, "token")[0])
                self.assertNotIn("https://", str(caught.exception))

    def test_c7_two_managers_join_same_inflight_source_without_registry_io_lock(self):
        self.seed()
        other = self.new_manager()
        entered, release = threading.Event(), threading.Event()

        def quota(aid):
            entered.set()
            if not release.wait(5):
                raise AssertionError("Fake collector timed out")
            return _quota(self.now)

        self.fake_collectors(quota=quota)
        q_other, _ = self.fake_collectors(other)
        thread, result, errors = self.start_thread(lambda: self.manager.refresh_account_quota_and_tier("a"))
        try:
            self.assertTrue(entered.wait(3))
            start = time.monotonic()
            joined = other.refresh_account_quota_and_tier("a")
            self.assertLess(time.monotonic() - start, 1, "Join must not wait for source I/O")
            self.assertEqual("joined", joined["receipt"]["sources"]["quota"]["status"])
            q_other.assert_not_called()
            self.mutate("a", lambda rec: rec.update(alias="editable-during-collection"), other)
        finally:
            release.set()
            self.join_thread(thread, errors)
        self.assertTrue(result[0]["quota_ok"])
        self.assertEqual(1, self.manager.fetch_account_quota_isolated.call_count)

    def test_c7_true_multiprocess_flock_joins_and_shared_success_ttl_is_reused(self):
        self.seed()
        context = multiprocessing.get_context("fork")
        parent, child = context.Pipe()
        release = context.Event()
        process = context.Process(target=_process_collect_quota, args=(str(self.root), child, release))
        process.start()
        child.close()
        try:
            self.assertTrue(parent.poll(5), "Child never entered fake source")
            self.assertEqual(("entered", "a"), parent.recv())
            other = self.new_manager()
            q_other, _ = self.fake_collectors(other)
            start = time.monotonic()
            joined = other.refresh_account_quota_and_tier("a")
            self.assertEqual("joined", joined["receipt"]["sources"]["quota"]["status"])
            self.assertLess(time.monotonic() - start, 1)
            q_other.assert_not_called()
            release.set()
            self.assertTrue(parent.poll(5))
            kind, receipt = parent.recv()
            self.assertEqual("result", kind)
            self.assertTrue(receipt["quota_ok"])
            process.join(5)
            self.assertEqual(0, process.exitcode)
            cached = other.refresh_account_quota_and_tier("a")
            self.assertEqual("cached", cached["receipt"]["sources"]["quota"]["status"])
            q_other.assert_not_called()
        finally:
            release.set()
            process.join(5)
            if process.is_alive():
                process.terminate()
                process.join(5)
            parent.close()

    def test_c7_cross_process_global_limit_three_and_nonblocking_fourth(self):
        context = multiprocessing.get_context("fork")
        release = context.Event()
        workers = []
        for aid in ("a", "b", "c", "d"):
            self.seed(aid, aid + "@example.com")
        try:
            for aid in ("a", "b", "c"):
                parent, child = context.Pipe()
                process = context.Process(target=_process_hold_source,
                    args=(str(self.root), aid, self.snapshot(aid), child, release))
                process.start()
                child.close()
                workers.append((process, parent))
                self.assertTrue(parent.poll(5))
                self.assertEqual(("lease", "started"), parent.recv())
            q, tier = self.fake_collectors()
            start = time.monotonic()
            receipt = self.manager.refresh_account_quota_and_tier("d")
            self.assertLess(time.monotonic() - start, 1, "No unbounded queue behind three collectors")
            self.assertEqual("cooldown", receipt["receipt"]["status"])
            q.assert_not_called()
            tier.assert_not_called()
            self.mutate("d", lambda rec: rec.update(alias="registry-remains-writable"))
        finally:
            release.set()
            for process, connection in workers:
                process.join(5)
                if process.is_alive():
                    process.terminate()
                    process.join(5)
                connection.close()
        self.assertTrue(all(process.exitcode == 0 for process, _ in workers))
        self.assertTrue(self.manager.refresh_account_quota_and_tier("d")["quota_ok"])

    def test_c7_automatic_bulk_is_one_across_managers_and_serial_across_accounts(self):
        for aid in ("a", "b", "c"):
            self.seed(aid, aid + "@example.com")
        other = self.new_manager()
        entered, release = threading.Event(), threading.Event()
        active, maximum, calls = 0, 0, []
        lock = threading.Lock()

        def quota(aid):
            nonlocal active, maximum
            with lock:
                active += 1
                maximum = max(maximum, active)
                calls.append(aid)
            try:
                entered.set()
                if not release.wait(5):
                    raise AssertionError("Fake automatic collector timed out")
                return _quota(self.now)
            finally:
                with lock:
                    active -= 1

        self.fake_collectors(quota=quota)
        q_other, _ = self.fake_collectors(other)
        thread, results, errors = self.start_thread(self.manager.refresh_all_quotas_and_tiers)
        try:
            self.assertTrue(entered.wait(3))
            joined = other.refresh_all_quotas_and_tiers()
            self.assertEqual("joined", joined["receipt"]["status"])
            self.assertEqual({}, joined["results"])
            q_other.assert_not_called()
            token_joined = other.refresh_all_slots_periodic()
            self.assertEqual("joined", token_joined.get("status"), "Automatic token/quota bulk share one lease")
        finally:
            release.set()
            self.join_thread(thread, errors)
        self.assertEqual(1, maximum)
        self.assertEqual(["a", "b", "c"], calls)
        self.assertTrue(results[0]["ok"])

    def test_c7_ttl_reuse_then_expiry_runs_exactly_once(self):
        self.seed()
        q, tier = self.fake_collectors()
        self.assertTrue(self.manager.refresh_account_quota_and_tier("a")["quota_ok"])
        other = self.new_manager()
        q_other, tier_other = self.fake_collectors(other)
        cached = other.refresh_account_quota_and_tier("a")
        self.assertEqual("cached", cached["receipt"]["status"])
        q_other.assert_not_called()
        tier_other.assert_not_called()
        self.now += ga.SOURCE_TTLS["quota"] + 1
        refreshed = other.refresh_account_quota_and_tier("a")
        self.assertEqual("started", refreshed["receipt"]["status"])
        self.assertEqual(1, q.call_count)
        self.assertEqual(1, tier.call_count)
        self.assertEqual(1, q_other.call_count)
        self.assertEqual(1, tier_other.call_count)

    def test_c7_transient_failure_cooldown_is_persisted_and_grows_bounded(self):
        self.seed()
        q, _ = self.fake_collectors(quota=lambda aid: (_ for _ in ()).throw(ga.GoogleProbeError("offline", status_code=503)))
        for expected in (120, 240, 480, 960, 1800, 1800):
            receipt = self.manager.refresh_account_quota_and_tier("a")
            source = receipt["sources"]["quota"]
            self.assertEqual("transient_error", source["outcome"])
            next_at = ga._parse_iso_utc(source["next_attempt_at"]).timestamp()
            self.assertEqual(expected, next_at - self.now)
            other = self.new_manager()
            q_other, _ = self.fake_collectors(other)
            skipped = other.refresh_account_quota_and_tier("a")
            self.assertEqual("cooldown", skipped["receipt"]["sources"]["quota"]["status"])
            q_other.assert_not_called()
            self.now = next_at + 1
        self.assertEqual(6, q.call_count)

    def test_c7_retry_after_429_preserves_history_and_never_means_zero(self):
        self.seed()
        self.facts(observed=self.now - 1000)
        q, _ = self.fake_collectors(quota=lambda aid: (_ for _ in ()).throw(
            ga.GoogleProbeError("offline 429 https://example.test/private", status_code=429, retry_after_sec=900)))
        receipt = self.manager.refresh_account_quota_and_tier("a")
        source = receipt["sources"]["quota"]
        self.assertEqual("rate_limited", source["outcome"])
        self.assertEqual(900, ga._parse_iso_utc(source["next_attempt_at"]).timestamp() - self.now)
        self.assertEqual(72, self.manager.get_account("a")["quota_summary"]["gemini_weekly_pct"])
        self.now += 899
        self.manager.refresh_account_quota_and_tier("a")
        self.assertEqual(1, q.call_count)
        self.assertNotIn("https://", json.dumps(receipt))
        self.now += 2
        self.manager.refresh_account_quota_and_tier("a")
        self.assertEqual(2, q.call_count)

    def test_c7_403_verification_invalid_grant_block_without_tier_or_fallback(self):
        for name, error, expected in (
            ("permission", ga.GoogleProbeError("offline raw refusal", status_code=403), "permission_denied"),
            ("verification", ga.GoogleProbeError("offline raw challenge", error_code="verification_required"), "verification_required"),
            ("grant", ga.GoogleProbeError("offline raw grant", error_code="invalid_grant"), "auth_required"),
        ):
            with self.subTest(name=name):
                self.seed(name, name + "@example.com")
                active_before = self.manager.active_cache_owner()
                q, tier = self.fake_collectors(quota=lambda aid: (_ for _ in ()).throw(error))
                first = self.manager.refresh_account_quota_and_tier(name)
                self.assertEqual(expected, first["sources"]["quota"]["outcome"])
                tier.assert_not_called()
                self.now += 1_000_000
                second = self.manager.refresh_account_quota_and_tier(name)
                self.assertEqual("blocked", second["receipt"]["status"])
                self.assertEqual(1, q.call_count)
                tier.assert_not_called()
                self.assertEqual(active_before, self.manager.active_cache_owner(),
                                 "Refusal must never activate a different account")

    def test_c7_valid_token_identity_401_does_not_retry_or_renew(self):
        self.seed()
        self.manager._http_request_fn = mock.Mock(side_effect=ga.GoogleProbeError("offline401", status_code=401))
        self.manager.refresh_token_isolated = mock.Mock(side_effect=_no_external_io)
        with self.assertRaises(ga.GoogleProbeError):
            self.manager.refresh_account("a")
        self.assertEqual(1, self.manager._http_request_fn.call_count)
        self.manager.refresh_token_isolated.assert_not_called()
        self.assertEqual("auth_required", self.manager.get_account("a")["sources"]["identity"]["outcome"])
        self.manager.refresh_account("a")
        self.assertEqual(1, self.manager._http_request_fn.call_count)

    def test_c7_expired_token_renews_once_valid_token_not_renewed(self):
        self.seed()
        self.write_token(expired=True)
        def renew(aid, **kwargs):
            renewed = _token(tag="renewed")
            with self.manager._isolated_probe_profile(aid) as (_, _, token, _):
                token.write_text(json.dumps(renewed))
            return renewed

        self.manager.refresh_token_isolated = mock.Mock(side_effect=renew)
        self.manager._http_request_fn = mock.Mock(return_value={"id": "synthetic-subject-a", "email": "a@example.com"})
        result = self.manager.refresh_account("a")
        self.assertEqual("success", result["sources"]["identity"]["outcome"])
        self.assertEqual(1, self.manager.refresh_token_isolated.call_count)
        self.assertEqual(1, self.manager._http_request_fn.call_count)
        self.write_token(tag="valid")
        self.manager.refresh_all_slots_periodic()
        self.assertEqual(1, self.manager.refresh_token_isolated.call_count)


class TestC8LifecycleFence(AccountTruthTestCase):
    def mutation(self, action):
        if action == "logout":
            self.manager.logout_account("a")
            return
        if action == "delete-recreate":
            self.manager.delete_account("a")
        else:
            self.manager.logout_account("a")
        doc = self.write_token(tag="replacement")
        self.manager.register_logged_in_account("a", token_doc=doc)

    def test_c8_blocked_identity_cannot_write_after_same_second_lifecycle_mutations(self):
        self.enterContext(mock.patch.object(ga, "_iso_utc_now", return_value=ga._iso_at(self.now)))
        for action in ("logout", "relogin", "delete-recreate"):
            with self.subTest(action=action):
                if self.manager.get_account("a"):
                    self.manager.delete_account("a")
                self.seed()
                self.facts()
                entered, release = threading.Event(), threading.Event()

                def identity(*args, **kwargs):
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("Fake identity timed out")
                    return {"id": "obsolete-subject", "email": "a@example.com"}

                self.manager._http_request_fn = identity
                thread, _, errors = self.start_thread(lambda: self.manager.refresh_account("a"))
                try:
                    self.assertTrue(entered.wait(3))
                    self.mutation(action)
                    protected = self.visible_files()
                finally:
                    release.set()
                    thread.join(5)
                self.assertFalse(thread.is_alive())
                self.assertEqual(protected, self.visible_files(), "Obsolete identity must write nothing")
                self.assertEqual(1, len(errors))
                self.assertIsInstance(errors[0], ga.AccountError)

    def test_c8_identity_credential_version_cas_rejects_same_identity_rotation(self):
        self.seed()
        entered, release = threading.Event(), threading.Event()

        def identity(*args, **kwargs):
            entered.set()
            if not release.wait(5):
                raise AssertionError("Fake identity timed out")
            return {"id": "obsolete-subject", "email": "a@example.com"}

        self.manager._http_request_fn = identity
        thread, _, errors = self.start_thread(lambda: self.manager.refresh_account("a"))
        try:
            self.assertTrue(entered.wait(3))
            self.write_token(tag="newer-same-identity")
            protected = self.visible_files()
        finally:
            release.set()
            thread.join(5)
        self.assertFalse(thread.is_alive())
        self.assertEqual(protected, self.visible_files())
        self.assertEqual(1, len(errors))
        self.assertIsInstance(errors[0], ga.AccountError)

    def test_c8_blocked_quota_cannot_restore_facts_after_logout_relogin_or_recreate(self):
        self.enterContext(mock.patch.object(ga, "_iso_utc_now", return_value=ga._iso_at(self.now)))
        for action in ("logout", "relogin", "delete-recreate"):
            with self.subTest(action=action):
                if self.manager.get_account("a"):
                    self.manager.delete_account("a")
                self.seed()
                entered, release = threading.Event(), threading.Event()

                def quota(aid):
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("Fake quota timed out")
                    return _quota(self.now, 0.99)

                self.fake_collectors(quota=quota)
                thread, results, errors = self.start_thread(lambda: self.manager.refresh_account_quota_and_tier("a"))
                try:
                    self.assertTrue(entered.wait(3))
                    self.mutation(action)
                    protected = self.visible_files()
                finally:
                    release.set()
                    self.join_thread(thread, errors)
                self.assertEqual(protected, self.visible_files())
                self.assertFalse(results[0]["quota_ok"])
                self.manager.fetch_account_tier_isolated.assert_not_called()

    def test_c8_blocked_isolated_token_commit_cannot_overwrite_new_lifecycle(self):
        self.enterContext(mock.patch.object(ga, "_iso_utc_now", return_value=ga._iso_at(self.now)))
        for action in ("logout", "relogin", "delete-recreate"):
            with self.subTest(action=action):
                if self.manager.get_account("a"):
                    self.manager.delete_account("a")
                self.seed()
                entered, release = threading.Event(), threading.Event()

                def renewal():
                    with self.manager._isolated_probe_profile("a") as (_, _, token, _):
                        token.write_text(json.dumps(_token(tag="obsolete-renewal")))
                        entered.set()
                        if not release.wait(5):
                            raise AssertionError("Fake renewal timed out")

                thread, _, errors = self.start_thread(renewal)
                try:
                    self.assertTrue(entered.wait(3))
                    self.mutation(action)
                    protected = self.visible_files()
                finally:
                    release.set()
                    self.join_thread(thread, errors)
                self.assertEqual(protected, self.visible_files(), "Obsolete renewed token must not resurrect a login")

    def test_c8_blocked_scheduled_token_result_cannot_change_new_lifecycle_metadata(self):
        self.enterContext(mock.patch.object(ga, "_iso_utc_now", return_value=ga._iso_at(self.now)))
        for action in ("logout", "relogin", "delete-recreate"):
            with self.subTest(action=action):
                if self.manager.get_account("a"):
                    self.manager.delete_account("a")
                self.seed()
                self.write_token(expired=True)
                snapshot = self.snapshot()
                entered, release = threading.Event(), threading.Event()

                def renewal(*args, **kwargs):
                    entered.set()
                    if not release.wait(5):
                        raise AssertionError("Fake scheduled renewal timed out")
                    return _token(tag="obsolete-renewal")

                self.manager.refresh_token_isolated = mock.Mock(side_effect=renewal)
                thread, results, errors = self.start_thread(
                    lambda: self.manager._renew_token_scheduled("a", snapshot))
                try:
                    self.assertTrue(entered.wait(3))
                    self.mutation(action)
                    protected = self.visible_files()
                finally:
                    release.set()
                    self.join_thread(thread, errors)
                self.assertEqual(protected, self.visible_files())
                self.assertFalse(results[0]["ok"])
                self.assertEqual("blocked", results[0]["status"])

    def test_c8_isolated_token_version_cas_rejects_newer_same_identity_credential(self):
        self.seed()
        self.facts()
        entered, release = threading.Event(), threading.Event()

        def renewal():
            with self.manager._isolated_probe_profile("a") as (_, _, token, _):
                token.write_text(json.dumps(_token(tag="older-renewal")))
                entered.set()
                if not release.wait(5):
                    raise AssertionError("Fake renewal timed out")

        thread, _, errors = self.start_thread(renewal)
        try:
            self.assertTrue(entered.wait(3))
            self.write_token(tag="newer-credential")
            protected = self.visible_files()
        finally:
            release.set()
            self.join_thread(thread, errors)
        self.assertEqual(protected, self.visible_files(), "Token CAS must preserve a newer credential")

    def test_c8_same_identity_routine_renewal_preserves_facts_generation_and_source_times(self):
        self.seed()
        self.facts()
        before = self.raw()
        with self.manager._isolated_probe_profile("a") as (_, _, token, _):
            token.write_text(json.dumps(_token(tag="legitimate-renewal")))
        self.assertEqual(_token(tag="legitimate-renewal"), json.loads(self.manager.token_path_for("a").read_text()))
        after = self.raw()
        for key in ("quota", "tier", "catalog", "sources", "lifecycle_generation"):
            self.assertEqual(before[key], after[key], key)

    def test_c8_same_email_different_verified_subject_fails_closed(self):
        self.seed()
        self.facts()
        before = self.raw()
        self.manager._http_request_fn = mock.Mock(return_value={
            "id": "different-immutable-subject", "email": "a@example.com"})
        with self.assertRaises(ga.GoogleProbeError):
            self.manager.refresh_account("a")
        after = self.raw()
        for key in ("google_user_id", "credential_fingerprint", "lifecycle_generation", "quota", "tier", "catalog"):
            self.assertEqual(before[key], after[key], key)
        self.assertEqual("auth_required", after["sources"]["identity"]["outcome"])
        self.assertIsNone(self.manager.recommend_account("gemini")["recommended"])

    def test_c8_different_identity_reauthorization_clears_old_facts(self):
        self.seed()
        self.facts()
        before = self.raw()
        doc = self.write_token(email="b@example.com", tag="new-identity")
        self.manager.register_logged_in_account("a", token_doc=doc)
        after = self.raw()
        self.assertNotEqual(before["lifecycle_generation"], after["lifecycle_generation"])
        self.assertEqual("b@example.com", after["email"])
        self.assertIsNone(after["quota"])
        self.assertEqual({}, after["catalog"])
        self.assertEqual({}, after["sources"])
        self.assertEqual("unknown", after["plan_tier"])
        self.assertEqual([], self.read_cache()["groups"])

    def test_c2_probe_commit_heals_transient_token_error_and_preserves_blocked_invariants(self):
        self.seed()
        self.facts()
        self.mutate("a", lambda rec: (
            ga._set_source_outcome(rec, "token", "transient_error", now=self.now - 10),
            ga._set_source_outcome(rec, "quota", "eligibility_blocked", now=self.now - 10,
                                   error_code="eligibility_location_restricted"),
            rec.__setitem__("last_error", ga.ELIGIBILITY_LOCATION_ERROR),
        ))
        before = self.raw()
        with self.manager._isolated_probe_profile("a") as (_, _, token, _):
            token.write_text(json.dumps(_token(tag="probe-healed")))
        after = self.raw()
        self.assertEqual("success", after["sources"]["token"]["outcome"])
        self.assertEqual("fresh", ga._source_view(after, "token", now=self.now)["freshness"])
        self.assertNotIn("failure_count", after["sources"]["token"])
        self.assertEqual("", after["sources"]["token"]["next_attempt_at"])
        self.assertEqual(before["sources"]["quota"], after["sources"]["quota"])
        self.assertEqual(ga.ELIGIBILITY_LOCATION_ERROR, after["last_error"])
        self.assertEqual(before["lifecycle_generation"], after["lifecycle_generation"])

        # CAS mismatch (commit returns False) must NOT mark token source success
        self.mutate("a", lambda rec: ga._set_source_outcome(rec, "token", "transient_error", now=self.now))
        with self.manager._isolated_probe_profile("a") as (_, _, token, _):
            token.write_text(json.dumps(_token(tag="older-probe")))
            self.write_token(tag="newer-concurrent")
        self.assertEqual("transient_error", self.raw()["sources"]["token"]["outcome"])

        # BLOCKED_OUTCOMES on token source must NEVER be washed to success by valid expiry alone
        for blocked in sorted(ga.BLOCKED_OUTCOMES):
            with self.subTest(blocked=blocked):
                self.mutate("a", lambda rec: ga._set_source_outcome(rec, "token", blocked, now=self.now))
                snapshot = self.snapshot()
                res = self.manager._renew_token_scheduled("a", snapshot)
                self.assertEqual("valid", res["status"])
                self.assertEqual(blocked, self.raw()["sources"]["token"]["outcome"])
                with self.manager._isolated_probe_profile("a") as (_, _, token, _):
                    token.write_text(json.dumps(_token(tag="blocked-keep-" + blocked)))
                self.assertEqual(blocked, self.raw()["sources"]["token"]["outcome"])


if __name__ == "__main__":
    unittest.main()

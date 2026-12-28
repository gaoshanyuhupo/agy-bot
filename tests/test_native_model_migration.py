#!/usr/bin/env python3
"""Native-only retired model migration; provider and Pi names remain opaque."""
from __future__ import annotations

import os
import json
from pathlib import Path
import time
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from tests.test_gateway_adapter import _load_isolated_bridge


HYDROGEN = [(f"gemini-4-hydrogen-{tier}", tier) for tier in ("high", "xhigh", "medium", "low")]


class TestNativeModelMigration(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.bridge = _load_isolated_bridge(self.tmp, {"AGY_AGENT_DRIVER": "agy"})
        self.discovery = self.enterContext(mock.patch.object(self.bridge, "agy_native_models", return_value=HYDROGEN))

    def resolve(self, model, effort=None, **kwargs):
        return self.bridge._resolve_native_model_and_effort(model, effort, driver="agy", **kwargs)

    def test_retired_tiers_follow_current_inventory(self):
        for tier in ("low", "medium", "high", "xhigh"):
            with self.subTest(tier=tier):
                self.assertEqual((f"gemini-4-hydrogen-{tier}", None), self.resolve(f"gemini-3.8-flash-{tier}"))
        self.assertEqual(("gemini-4-hydrogen-low", None), self.resolve("gemini-3.8-flash"))

    def test_explicit_effort_is_preserved_and_coordinated(self):
        self.assertEqual(("gemini-4-hydrogen", "high"), self.resolve("gemini-3.8-flash-low", "high"))
        self.assertEqual(("gemini-4-hydrogen", "xhigh"), self.resolve("gemini-3.8-flash-high", "xhigh"))
        self.assertEqual(("gemini-4-hydrogen-xhigh", None), self.resolve("gemini-3.8-flash-high", "max"))

    def test_missing_native_prefers_hydrogen_then_carbon_then_first(self):
        cases = [
            (HYDROGEN, "gemini-4-hydrogen-high"),
            ([("gemini-4-carbon-low", "low"), ("gemini-4-carbon-high", "high")], "gemini-4-carbon-high"),
            ([("claude-opus-5-5-high", "high")], "claude-opus-5-5-high"),
        ]
        for inventory, expected in cases:
            with self.subTest(inventory=inventory):
                self.assertEqual((expected, None), self.resolve("removed-native-high", native_models=inventory))

    def test_missing_effort_variant_uses_closest_available_family_tier(self):
        inventory = [("gemini-4-carbon-high", "high"), *HYDROGEN]
        self.assertEqual(("gemini-4-carbon-high", None), self.resolve("gemini-4-carbon-xhigh", native_models=inventory))

    def test_empty_inventory_only_migrates_known_retired_family(self):
        self.assertEqual(("gemini-4-hydrogen-low", None), self.resolve("gemini-3.8-flash-low", native_models=[]))
        self.assertEqual(("custom-model", None), self.resolve("custom-model", native_models=[]))
        self.assertEqual(("gemini-4-carbon-high", None), self.resolve("gemini-4-carbon-high", "xhigh", native_models=[]))

    def test_discovery_exception_uses_cache_or_safe_cold_fallback(self):
        self.discovery.side_effect = OSError("inventory unavailable")
        with mock.patch.object(self.bridge, "_cached_native_models_only", return_value=[]):
            self.assertEqual(("gemini-4-hydrogen-high", None), self.resolve("gemini-3.8-flash-high"))
            self.assertEqual(("custom-model", None), self.resolve("custom-model"))
        with mock.patch.object(self.bridge, "_cached_native_models_only", return_value=[("gemini-4-carbon-high", "high")]):
            self.assertEqual(("gemini-4-carbon-high", None), self.resolve("removed-high"))

    def test_gateway_identifiers_bypass_discovery_and_migration(self):
        for model in ("gw:relay/gemini-3.8-flash-high", "openai/gemini-3.8-flash-low", "team/gpt-6.1-sol"):
            with self.subTest(model=model):
                self.assertEqual((model, "high"), self.resolve(model, "high"))
        self.discovery.assert_not_called()

    def test_pi_and_explicit_agy_driver_are_distinct(self):
        model = "gemini-3.8-flash-high"
        self.assertEqual((model, "high"), self.bridge._resolve_native_model_and_effort(model, "high", driver="pi"))
        plan = self.bridge._resolve_exec_target(model, "high", driver="pi")
        self.assertEqual(("pi", model, "high"), plan["signature"])
        self.discovery.assert_not_called()
        self.assertEqual(("pi", model, "high"), self.bridge._compute_exec_signature(model, "high", driver="pi"))
        self.discovery.assert_not_called()
        with mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi"}):
            plan = self.bridge._resolve_exec_target(model, "high", driver="agy")
        self.assertEqual(("native", "gemini-4-hydrogen", "high"), plan["signature"])

    def test_gateway_execution_preserves_upstream_and_environment(self):
        gateway = SimpleNamespace(fingerprint=lambda: "fixture")
        resolution = SimpleNamespace(is_gateway=True, gateway_id="relay", upstream_model="gemini-3.8-flash-high", gateway=gateway)
        route = SimpleNamespace(url="http://127.0.0.1:12345/v1", local_api_key="MOCK_LOCAL_ROUTE")
        server = mock.Mock(port=12345)
        server.register_route.return_value = route
        with mock.patch.object(self.bridge, "_describe_model_provider", return_value=resolution), mock.patch.object(self.bridge, "_get_gateway_adapter", return_value=server):
            plan = self.bridge._resolve_exec_target("gw:relay/gemini-3.8-flash-high", "high", driver="agy")
        self.assertEqual("gateway", plan["kind"])
        self.assertEqual("gemini-3.8-flash-high", plan["cli_model"])
        self.assertIsNone(plan["cli_effort"])
        self.assertEqual(route.url, plan["env_set"]["AGY_LLM_GATEWAY_URL"])
        self.discovery.assert_not_called()

    def test_available_native_and_effective_signature(self):
        self.assertEqual(("gemini-4-hydrogen-high", None), self.resolve("gemini-4-hydrogen-high"))
        self.assertEqual(("native", "gemini-4-hydrogen-low", ""), self.bridge._compute_exec_signature("gemini-3.8-flash-low", None))

    def test_model_selection_failures_are_failover_eligible(self):
        import model_failover
        for error in ("Invalid model selection: retired", "model is not recognized as a known model"):
            self.assertTrue(model_failover.is_quota_or_model_error(error))
            self.assertTrue(model_failover.is_failover_eligible_error(error))


class TestExternalNativeIsolation(unittest.TestCase):
    """External engine models stay opaque to AGY inventory and routing."""

    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.bridge = _load_isolated_bridge(self.tmp, {"AGY_AGENT_DRIVER": "agy"})
        self.discovery = self.enterContext(mock.patch.object(self.bridge, "agy_native_models", return_value=HYDROGEN))
        self.available = self.enterContext(mock.patch.object(
            self.bridge, "_available_native_models", wraps=self.bridge._available_native_models,
        ))

    def test_all_non_agy_drivers_preserve_model_and_effort_without_discovery(self):
        drivers = ("hermes_local", "hermes_remote", "http_external", "pi", "pi_local", "future_external")
        models = ("vendor-custom-low", "gemini-3.8-flash-high", "provider/model", "gw:relay/model", None)
        for driver in drivers:
            for model in models:
                with self.subTest(driver=driver, model=model):
                    self.assertEqual((model, "max"), self.bridge._resolve_native_model_and_effort(
                        model, " MAX ", driver=driver,
                    ))
        self.available.assert_not_called()
        self.discovery.assert_not_called()

    def test_external_plans_and_signatures_bypass_native_and_gateway_catalogs(self):
        for driver in ("hermes_local", "hermes_remote", "http_external", "pi", "pi_local"):
            kind = "pi" if driver in ("pi", "pi_local") else driver
            for model in ("vendor-custom-low", "gemini-3.8-flash-high", "provider/model", "gw:relay/model"):
                with self.subTest(driver=driver, model=model), \
                     mock.patch.object(self.bridge, "_cached_native_models_only", side_effect=AssertionError("native cache forbidden")), \
                     mock.patch.object(self.bridge, "_get_gateways_map", side_effect=AssertionError("AGY gateways forbidden")):
                    normalized_driver = " " + driver.upper() + " "
                    signature = self.bridge._compute_exec_signature(model, "high", driver=normalized_driver)
                    self.assertEqual((kind, model, "high"), signature)
                    provider = self.bridge._describe_model_provider(model, driver=normalized_driver)
                    self.assertEqual(kind, provider.kind)
                    self.assertEqual(model, provider.upstream_model)
                    self.assertFalse(provider.is_gateway)
                    plan = self.bridge._resolve_exec_target(model, "high", driver=normalized_driver)
                    self.assertEqual(signature, plan["signature"])
                    self.assertEqual((kind, model, "high"), (plan["kind"], plan["cli_model"], plan["cli_effort"]))
                    self.assertEqual({}, plan["env_set"])
                    self.assertIsNone(plan["gateway_id"])
        self.available.assert_not_called()
        self.discovery.assert_not_called()

    def test_real_external_sessions_match_across_native_inventory_changes(self):
        import external_drivers as ext

        factories = (
            ("hermes_local", ext.HermesLocalSession, {}),
            ("hermes_remote", ext.HermesRemoteSession, {"endpoint_url": "https://agent.example/v1"}),
            ("http_external", ext.HttpExternalAgentSession, {"endpoint_url": "https://agent.example/v1"}),
        )
        for driver, factory, kwargs in factories:
            for effort in (None, "high"):
                with self.subTest(driver=driver, effort=effort), \
                     mock.patch.object(ext, "validate_hermes_binary", return_value="/usr/bin/true"), \
                     mock.patch.object(ext, "validate_outbound_url", side_effect=lambda url, **_: url):
                    self.discovery.return_value = HYDROGEN
                    session = factory("cid", "auto", "vendor-custom-low", effort, workdir=self.tmp, host=self.bridge, **kwargs)
                    args = dict(conv="cid", mode="auto", model="vendor-custom-low", effort=effort,
                                workdir=self.tmp, driver_name=driver)
                    signature = session._exec_signature
                    self.assertTrue(session.matches(**args))
                    self.discovery.return_value = [("gemini-4-carbon-low", "Carbon")]
                    self.assertTrue(session.matches(**args))
                    self.assertEqual(signature, self.bridge._compute_exec_signature(args["model"], effort, driver=driver))
                    self.assertEqual("vendor-custom-low", session.model)
                    self.assertIsNone(getattr(session, "proc", None))
                    self.assertFalse(session.matches(**dict(args, model="different-model")))
                    self.assertFalse(session.matches(**dict(args, driver_name="agy")))
        self.available.assert_not_called()
        self.discovery.assert_not_called()


def _bind_account_cache(test, bridge, root):
    """Real registry/leases, synthetic metadata, never credentials or upstream I/O."""
    manager = bridge.google_accounts.GoogleAccountManager(
        root_dir=Path(root) / "accounts", host_token_path=Path(root) / "unused-host-token",
        quota_cache_file=Path(root) / "quota.json", auto_adopt_host=False,
        http_request_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("network forbidden")),
        popen_fn=lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("collector forbidden")),
    )
    with manager._exclusive_lock():
        manager._save_registry_locked({"version": 1, "active_account_id": "a", "accounts": {
            aid: {"account_id": aid, "status": "ready", "lifecycle_generation": "generation-" + aid,
                  "sources": {}, "catalog": {}}
            for aid in ("a", "b")
        }})
    test.enterContext(mock.patch.object(bridge, "_get_google_cache_manager", return_value=manager))
    test.enterContext(mock.patch.object(bridge, "_get_google_account_manager", return_value=manager))
    return manager


def _edit_registry(manager, change):
    with manager._exclusive_lock():
        reg = manager._load_registry_locked()
        change(reg)
        manager._save_registry_locked(reg)


class TestNativeInventoryParser(unittest.TestCase):
    def test_tab_and_space_inventory_and_gateway_environment_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, {"AGY_AGENT_DRIVER": "agy"})
            _bind_account_cache(self, bridge, tmp)
            result = SimpleNamespace(returncode=0, stdout="gemini-4-hydrogen-low\tHydrogen (Low)\ngemini-4-carbon-low  Carbon (Low)\n")
            with mock.patch.object(bridge.subprocess, "run", return_value=result) as run, mock.patch.dict(os.environ, {"AGY_LLM_GATEWAY_URL": "https://gateway.example/v1", "AGY_LLM_GATEWAY_API_KEY": "MOCK_GATEWAY_KEY"}):
                models = bridge.agy_native_models(use_cache=False)
            self.assertEqual([("gemini-4-hydrogen-low", "Hydrogen (Low)"), ("gemini-4-carbon-low", "Carbon (Low)")], models)
            child_env = run.call_args.kwargs["env"]
            self.assertFalse(any(k.startswith("AGY_LLM_GATEWAY_") for k in child_env))
            self.assertEqual("1", child_env["AGY_CLI_DISABLE_AUTO_UPDATE"])

    def test_failed_cli_does_not_accept_stdout_as_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, {"AGY_AGENT_DRIVER": "agy"})
            manager = _bind_account_cache(self, bridge, tmp)
            owner = manager.active_cache_owner()
            manager.publish_catalog(owner, [{"id": "gemini-4-hydrogen-low", "display_name": "Hydrogen", "provenance": "native"}], "success", observed_at_epoch=time.time() - 12000)
            with mock.patch.object(bridge.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="retired-model\tError output")):
                self.assertEqual([("gemini-4-hydrogen-low", "Hydrogen")], bridge.agy_native_models(use_cache=False))
            status = bridge._native_model_catalog_status()
            self.assertEqual("transient_error", status["outcome"])
            self.assertEqual("stale", status["freshness"])


class TestC6AccountBoundNativeCatalog(unittest.TestCase):
    def setUp(self):
        self.tmp = self.enterContext(tempfile.TemporaryDirectory())
        self.bridge = _load_isolated_bridge(self.tmp, {"AGY_AGENT_DRIVER": "agy"})
        self.manager = _bind_account_cache(self, self.bridge, self.tmp)
        self.run = self.enterContext(mock.patch.object(self.bridge.subprocess, "run"))
        self.run.return_value = SimpleNamespace(returncode=0, stdout="native-a\tNative A\n")

    def switch(self, aid):
        _edit_registry(self.manager, lambda reg: reg.update(active_account_id=aid))

    def test_c6_a_inventory_never_becomes_b_when_b_listing_fails(self):
        self.assertEqual([("native-a", "Native A")], self.bridge.agy_native_models())
        self.switch("b")
        self.run.return_value = SimpleNamespace(returncode=1, stdout="native-a\tNative A\n")
        self.assertEqual([], self.bridge.agy_native_models())
        status = self.bridge._native_model_catalog_status()
        self.assertEqual("b", status["account_id"])
        self.assertEqual("transient_error", status["outcome"])
        self.assertEqual("never", status["freshness"])
        self.assertEqual("unknown", status["entitlement"])
        self.assertIsNone(status["observed_at_epoch"])
        self.assertEqual([], self.bridge._cached_native_models_only())
        self.switch(None)
        self.assertEqual([], self.bridge.agy_native_models())
        self.assertEqual(2, self.run.call_count)

    def test_c6_process_restart_hydrates_original_time_without_upstream(self):
        self.bridge.agy_native_models()
        first = self.bridge._native_model_catalog_status()
        self.bridge._invalidate_native_models_cache()
        self.run.reset_mock()
        self.assertEqual([("native-a", "Native A")], self.bridge.agy_native_models(use_cache=False))
        self.run.assert_not_called()
        self.assertEqual(first["observed_at_epoch"], self.bridge._native_model_catalog_status()["observed_at_epoch"])

    def seed_switchable_accounts(self):
        """Synthetic tokens let these regressions use real host activation/CAS."""
        ga = self.bridge.google_accounts
        for aid in ("a", "b"):
            email = aid + "@example.com"
            doc = {"auth_method": "oauth-personal", "id_token_email": email,
                   "token": {"access_token": "OFFLINE_ACCESS_" + aid,
                             "refresh_token": "OFFLINE_REFRESH_" + aid,
                             "expiry": "2099-01-01T00:00:00Z"}}
            ga._write_bytes_atomic_0600(self.manager.token_path_for(aid), json.dumps(doc).encode(),
                                       boundary=self.manager.root_dir)
            _edit_registry(self.manager, lambda reg, aid=aid, email=email:
                           reg["accounts"][aid].update(email=email, auth_method="oauth-personal"))
        self.manager.switch_account("a")
        return ga.GoogleAccountManager(root_dir=self.manager.root_dir,
            host_token_path=self.manager.host_token_path, quota_cache_file=self.manager.quota_cache_file,
            auto_adopt_host=False, http_request_fn=lambda *_a, **_k: self.fail("network forbidden"),
            popen_fn=lambda *_a, **_k: self.fail("collector forbidden"))

    def test_c6_real_aba_during_collection_never_attributes_b_models_to_a(self):
        other = self.seed_switchable_accounts()
        owner = self.manager.active_cache_owner()

        def aba(*_a, **_k):
            other.switch_account("b")
            observed = other.active_cache_owner()["account_id"]
            other.switch_account("a")
            return SimpleNamespace(returncode=0, stdout="private-" + observed + "-model\tB listing\n")
        self.run.side_effect = aba
        # Same-second, cross-instance activations must still invalidate the lease.
        with mock.patch.object(self.bridge.time, "time", return_value=1_800_000_000.0):
            for _ in range(3):
                self.assertEqual([], self.bridge.agy_native_models(use_cache=False))
                self.assertEqual(owner, self.manager.active_cache_owner())
                snapshot = other.active_catalog_snapshot(owner)
                self.assertEqual([], snapshot["catalog"]["models"])
                self.assertNotEqual("success", snapshot["sources"]["catalog"]["outcome"])
        self.assertEqual(3, self.run.call_count)

    def test_c6_aba_at_publication_is_rejected_atomically(self):
        other = self.seed_switchable_accounts()
        publish = self.manager.publish_catalog

        def cross_final_check(*args, **kwargs):
            other.switch_account("b")
            other.switch_account("a")
            return publish(*args, **kwargs)
        self.run.return_value = SimpleNamespace(returncode=0, stdout="private-b-model\tB listing\n")
        with mock.patch.object(self.manager, "publish_catalog", side_effect=cross_final_check):
            self.assertEqual([], self.bridge.agy_native_models(use_cache=False))
        snapshot = self.manager.active_catalog_snapshot(self.manager.active_cache_owner())
        self.assertEqual([], snapshot["catalog"]["models"])
        self.assertNotEqual("success", snapshot["sources"]["catalog"]["outcome"])

    def test_c6_real_stable_activation_publishes_a_and_switch_to_b_drops_collection(self):
        other = self.seed_switchable_accounts()
        self.assertEqual([("native-a", "Native A")], self.bridge.agy_native_models(use_cache=False))
        self.assertEqual("success", self.bridge._native_model_catalog_status()["outcome"])
        _edit_registry(self.manager, lambda reg: reg["accounts"]["a"].update(sources={}, catalog={}))

        def changed(*_a, **_k):
            other.switch_account("b")
            return SimpleNamespace(returncode=0, stdout="private-b-model\tB listing\n")
        self.run.side_effect = changed
        self.assertEqual([], self.bridge.agy_native_models(use_cache=False))
        other.switch_account("a")
        self.assertEqual([], self.manager.active_catalog_snapshot(self.manager.active_cache_owner())["catalog"]["models"])

    def test_c6_switch_during_collection_drops_result_without_publication(self):
        def changed(*_a, **_k):
            self.switch("b")
            return SimpleNamespace(returncode=0, stdout="native-a\tNative A\n")
        self.run.side_effect = changed
        self.assertEqual([], self.bridge.agy_native_models())
        snapshot = self.manager.active_catalog_snapshot(self.manager.active_cache_owner())
        self.assertEqual([], snapshot["catalog"]["models"])
        self.assertEqual("unknown", snapshot["sources"]["catalog"]["outcome"])

    def test_c6_new_generation_cannot_reuse_local_ownerless_or_old_cache(self):
        self.bridge.agy_native_models()
        self.bridge._native_models_cache = (time.time(), [("native-forged", "Forged")])
        _edit_registry(self.manager, lambda reg: reg["accounts"]["a"].update(lifecycle_generation="replacement-a", sources={}, catalog={}))
        self.run.return_value = SimpleNamespace(returncode=1, stdout="")
        self.assertEqual([], self.bridge.agy_native_models())
        self.assertEqual("replacement-a", self.bridge._native_model_catalog_status()["lifecycle_generation"])

    def test_c6_same_owner_failure_history_is_stale_bounded_and_blocked(self):
        owner = self.manager.active_cache_owner()
        original = time.time() - 12000
        self.manager.publish_catalog(owner, [{"id": "native-a", "display_name": "Native A", "provenance": "native"}], "success", observed_at_epoch=original)
        self.run.return_value = SimpleNamespace(returncode=1, stdout="")
        self.assertEqual([("native-a", "Native A")], self.bridge.agy_native_models())
        status = self.bridge._native_model_catalog_status()
        self.assertEqual("stale", status["freshness"])
        self.assertEqual("transient_error", status["outcome"])
        self.assertAlmostEqual(original, status["observed_at_epoch"], delta=1)
        self.manager.publish_catalog(owner, [], "permission_denied")
        self.assertEqual([], self.bridge.agy_native_models())
        self.assertEqual("permission_denied", self.bridge._native_model_catalog_status()["outcome"])
        self.assertEqual("invalidated", self.bridge._native_model_catalog_status()["freshness"])
        self.manager.publish_catalog(owner, [{"id": "native-a", "provenance": "native"}], "success", observed_at_epoch=time.time() - 86401)
        self.assertEqual([], self.bridge._cached_native_models_only())

    def test_c6_other_source_block_invalidates_fresh_catalog_before_lease(self):
        self.bridge.agy_native_models()
        def block(reg):
            reg["accounts"]["a"]["sources"]["token"] = {"outcome": "auth_required"}
        _edit_registry(self.manager, block)
        self.run.reset_mock()
        self.assertEqual([], self.bridge.agy_native_models())
        self.run.assert_not_called()
        self.assertEqual("auth_required", self.bridge._native_model_catalog_status()["outcome"])

    def test_c6_bad_schema_and_empty_listing_are_failure_not_authorized_empty(self):
        for output in ("", '{"models":{}}', "native-a\tGood\nnot a valid row", '[]'):
            with self.subTest(output=output):
                _edit_registry(self.manager, lambda reg: reg["accounts"]["a"].update(sources={}, catalog={}))
                self.run.return_value = SimpleNamespace(returncode=0, stdout=output)
                self.assertEqual([], self.bridge.agy_native_models(use_cache=False))
                status = self.bridge._native_model_catalog_status()
                self.assertEqual("schema_error", status["outcome"])
                self.assertEqual("never", status["freshness"])

    def test_c6_shared_parser_ansi_json_bare_and_alias_metadata(self):
        inventories = (
            "\x1b[32mnative-a\x1b[0m\tNative A\n",
            '[{"id":"native-a","label":"Native A"}]',
            "native-a",
            json.dumps({"models": [{"id": "alias-a", "alias_of": "native-a", "label": "Alias A", "selectable": False, "disabled": True}, {"id": "static-a", "provenance": "static"}]}),
        )
        for output in inventories:
            with self.subTest(output=output):
                _edit_registry(self.manager, lambda reg: reg["accounts"]["a"].update(sources={}, catalog={}))
                self.run.return_value = SimpleNamespace(returncode=0, stdout=output)
                models = self.bridge.agy_native_models(use_cache=False)
                self.assertEqual(self.bridge.agy_model_discovery.parse_agy_models(output), tuple(row[0] for row in models))
                self.assertTrue(all(self.bridge._model_listing_metadata(mid)["entitlement"] == "unknown" for mid, _ in models))
        alias = self.bridge._model_listing_metadata("alias-a")
        self.assertEqual({"provenance": "alias", "alias_of": "native-a", "selectable": False, "disabled": True, "entitlement": "unknown"}, alias)
        self.assertEqual("static", self.bridge._model_listing_metadata("static-a")["provenance"])

    def test_c6_concurrent_source_lease_joins_without_subprocess(self):
        owner = self.manager.active_cache_owner()
        with self.manager.collection_lease(owner, "catalog") as acquired:
            self.assertTrue(acquired)
            self.assertEqual([], self.bridge.agy_native_models())
        self.run.assert_not_called()
        self.assertEqual("unknown", self.bridge._native_model_catalog_status()["outcome"])


class TestAc6GeminiHeliumNativeEfforts(unittest.TestCase):
    """AC6: Cold-cache native effort resolution for `gemini-helium` and gateway passthrough."""

    def test_ac6_gemini_helium_builtin_efforts_and_cold_cache_resolution(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, {"AGY_AGENT_DRIVER": "agy"})
            self.assertEqual(
                frozenset(("low", "medium", "high", "xhigh")),
                bridge._BUILTIN_NATIVE_EFFORTS.get("gemini-helium"),
            )
            for eff in ("low", "medium", "high", "xhigh"):
                with self.subTest(model="gemini-helium", effort=eff):
                    self.assertEqual(
                        ("gemini-helium", eff),
                        bridge._resolve_native_model_and_effort("gemini-helium", eff, native_models=[], driver="agy"),
                    )
                with self.subTest(model="gemini-helium-low", effort=eff):
                    self.assertEqual(
                        ("gemini-helium", eff),
                        bridge._resolve_native_model_and_effort("gemini-helium-low", eff, native_models=[], driver="agy"),
                    )
            self.assertEqual(
                ("gemini-helium", None),
                bridge._resolve_native_model_and_effort("gemini-helium", "max", native_models=[], driver="agy"),
            )
            self.assertEqual(
                ("gemini-helium-low", None),
                bridge._resolve_native_model_and_effort("gemini-helium-low", "max", native_models=[], driver="agy"),
            )
            self.assertEqual(
                ("gemini-helium-high", None),
                bridge._resolve_native_model_and_effort("gemini-helium-high", "max", native_models=[], driver="agy"),
            )
            # Gateway slug must pass through untouched
            self.assertEqual(
                ("gw:relay/gemini-helium-high", "xhigh"),
                bridge._resolve_native_model_and_effort(
                    "gw:relay/gemini-helium-high", "xhigh", native_models=[], driver="agy"
                ),
            )


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Native-only retired model migration; provider and Pi names remain opaque."""
from __future__ import annotations

import os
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


class TestNativeInventoryParser(unittest.TestCase):
    def test_tab_and_space_inventory_and_gateway_environment_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, {"AGY_AGENT_DRIVER": "agy"})
            result = SimpleNamespace(returncode=0, stdout="gemini-4-hydrogen-low\tHydrogen (Low)\ngemini-4-carbon-low  Carbon (Low)\nnot a valid row\n")
            with mock.patch.object(bridge.subprocess, "run", return_value=result) as run, mock.patch.dict(os.environ, {"AGY_LLM_GATEWAY_URL": "https://gateway.example/v1", "AGY_LLM_GATEWAY_API_KEY": "MOCK_GATEWAY_KEY"}):
                models = bridge.agy_native_models(use_cache=False)
            self.assertEqual([("gemini-4-hydrogen-low", "Hydrogen (Low)"), ("gemini-4-carbon-low", "Carbon (Low)")], models)
            child_env = run.call_args.kwargs["env"]
            self.assertFalse(any(k.startswith("AGY_LLM_GATEWAY_") for k in child_env))
            self.assertEqual("1", child_env["AGY_CLI_DISABLE_AUTO_UPDATE"])

    def test_failed_cli_does_not_accept_stdout_as_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, {"AGY_AGENT_DRIVER": "agy"})
            cached = [("gemini-4-hydrogen-low", "Hydrogen")]
            with mock.patch.object(bridge.subprocess, "run", return_value=SimpleNamespace(returncode=1, stdout="retired-model\tError output")), mock.patch.object(bridge, "_cached_native_models_only", return_value=cached):
                self.assertEqual(cached, bridge.agy_native_models(use_cache=False))


if __name__ == "__main__":
    unittest.main()

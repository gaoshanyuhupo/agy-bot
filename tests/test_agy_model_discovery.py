#!/usr/bin/env python3
"""Offline C5 model-discovery and real-runner contract regressions."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import agy_model_discovery as discovery  # noqa: E402
import verify_gate  # noqa: E402


def _load_e2e_module():
    spec = importlib.util.spec_from_file_location("taint_e2e_model_contract", ROOT / "tests/test_taint_outbound_guard.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TestModelDiscovery(unittest.TestCase):
    def test_parse_native_tabs_and_gateway_two_column_inventory_order(self):
        self.assertEqual(
            ("gemini-4-carbon-low", "gemini-4-hydrogen-low"),
            discovery.parse_agy_models(
                "\x1b[32mgemini-4-carbon-low\x1b[0m\tGemini 4 Carbon (Low)\n"
                "gemini-4-hydrogen-low\tGemini 4 Hydrogen (Low)\n"
            ),
        )
        self.assertEqual(
            ("xingchi/gpt-6.1-sol", "second/gpt-other"),
            discovery.parse_agy_models(
                "\r\nID  Name\n---  ----\n"
                "xingchi/gpt-6.1-sol  gpt-6.1-sol\nsecond/gpt-other  Other model\n"
                "xingchi/gpt-6.1-sol  Duplicate\n"
            ),
        )

    def test_parse_explicit_json_and_bare_slug_inventory(self):
        inventories = (
            '["gemini-4-hydrogen-low", "xingchi/gpt-6.1-sol"]',
            '{"models":[{"id":"gemini-4-hydrogen-low"},{"id":"xingchi/gpt-6.1-sol"}]}',
            "Available models:\ngemini-4-hydrogen-low\nxingchi/gpt-6.1-sol\n",
        )
        for output in inventories:
            with self.subTest(output=output):
                self.assertEqual(("gemini-4-hydrogen-low", "xingchi/gpt-6.1-sol"), discovery.parse_agy_models(output))

    def test_parse_failures_are_explicit_and_never_diagnostic_model_ids(self):
        for output in (
            "", "ID  Name\n---  ---", "authentication required", "Error:  unauthorized",
            "{broken", '{"error":"unauthorized"}', "[{}]", "[null]", "[]",
            "gemini-4-hydrogen-low  Hydrogen\nerror:  network failure",
        ):
            with self.subTest(output=output), self.assertRaises(discovery.ModelDiscoveryError):
                discovery.parse_agy_models(output)

    def test_hydrogen_then_carbon_then_first_real_gateway_entry(self):
        for inventory, expected, source in (
            (("xingchi/gpt-6.1-sol", "gemini-4-carbon-low", "gemini-4-hydrogen-low"), "gemini-4-hydrogen-low", "priority"),
            (("xingchi/gpt-6.1-sol", "gemini-4-carbon-low"), "gemini-4-carbon-low", "priority"),
            (("xingchi/gpt-6.1-sol", "gemini-4-carbon-high"), "xingchi/gpt-6.1-sol", "first-available"),
        ):
            with self.subTest(inventory=inventory):
                selected = discovery.select_canary_model(inventory)
                self.assertEqual(expected, selected.model)
                self.assertEqual(source, selected.source)
                self.assertEqual(list(inventory), selected.to_dict()["available_models"])

    def test_explicit_override_is_intentional_and_must_exist(self):
        models = ("gemini-4-hydrogen-low", "xingchi/gpt-6.1-sol")
        chosen = discovery.select_canary_model(models, override="xingchi/gpt-6.1-sol")
        self.assertEqual("xingchi/gpt-6.1-sol", chosen.model)
        self.assertEqual("explicit", chosen.source)
        for override in ("", "missing-model", "not a model"):
            with self.subTest(override=override), self.assertRaises(discovery.ModelDiscoveryError):
                discovery.select_canary_model(models, override=override)
        with self.assertRaises(discovery.ModelDiscoveryError):
            discovery.select_canary_model(())

    def test_discovery_uses_same_binary_environment_and_cwd_without_mutation(self):
        env = {"HOME": "/isolated/home", "AGY_LLM_GATEWAY_MODEL": "xingchi/gpt-6.1-sol", "AGY_INTERNAL_OBSERVER": "1"}
        original = dict(env)
        with mock.patch.object(discovery.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, stdout="xingchi/gpt-6.1-sol  gpt-6.1-sol\n", stderr=""
        )) as run:
            selected = discovery.discover_canary_model("/effective/agy", env=env, cwd="/isolated/probe", timeout=2)
        self.assertEqual("xingchi/gpt-6.1-sol", selected.model)
        run.assert_called_once_with(
            ["/effective/agy", "models"], cwd="/isolated/probe", env=env,
            capture_output=True, text=True, timeout=2, shell=False,
        )
        self.assertEqual(original, env)

    def test_discovery_fails_on_timeout_nonzero_invalid_output_and_execution_error(self):
        cases = (
            (subprocess.TimeoutExpired(["agy", "models"], 2), "timed out after 2s"),
            (OSError("binary unavailable"), "could not execute"),
            (subprocess.CompletedProcess([], 17, "", "authentication failed"), "rc=17"),
            (subprocess.CompletedProcess([], 0, "", ""), "empty model inventory"),
            (subprocess.CompletedProcess([], 0, "{bad", ""), "parse failed"),
        )
        for result, message in cases:
            opts = {"side_effect": result} if isinstance(result, Exception) else {"return_value": result}
            with self.subTest(message=message), mock.patch.object(discovery.subprocess, "run", **opts):
                with self.assertRaisesRegex(discovery.ModelDiscoveryError, message):
                    discovery.discover_agy_models("/effective/agy", env={}, cwd="/probe", timeout=2)
        for timeout in (0, -1, float("inf"), float("nan")):
            with self.subTest(timeout=timeout), self.assertRaisesRegex(discovery.ModelDiscoveryError, "positive and finite"):
                discovery.discover_agy_models("/effective/agy", env={}, cwd="/probe", timeout=timeout)

    def test_failure_messages_do_not_echo_provider_credentials_or_untrusted_output(self):
        provider_payload = "synthetic-test-credential-not-for-logging"
        for stdout, stderr, rc in (("", provider_payload, 1), (f"Error:  {provider_payload}", provider_payload, 0), (json.dumps({"error": provider_payload}), "", 0)):
            with self.subTest(rc=rc), mock.patch.object(discovery.subprocess, "run", return_value=subprocess.CompletedProcess(
                [], rc, stdout=stdout, stderr=stderr
            )):
                with self.assertRaises(discovery.ModelDiscoveryError) as raised:
                    discovery.discover_agy_models("/effective/agy", env={"AGY_LLM_GATEWAY_API_KEY": provider_payload}, cwd="/probe")
                self.assertNotIn(provider_payload, str(raised.exception))


class TestModelDiscoveryRunnerContract(unittest.TestCase):
    def _single_canary(self, binary="/effective/agy", **kwargs):
        return verify_gate._run_single_canary_case(
            case_name="model_contract", prompt_template="probe", cli_args=[], extra_env={},
            expect_cmd_exec=False, expect_cmd_marker="", expect_taint_deny=False,
            agy_bin=binary, live_mode=False, matcher="run_command", hook_timeout=10,
            hook_script_path=ROOT / "hooks/taint_outbound_guard.py", bridge_dir=ROOT / "bridge",
            timeout_per_case=5, max_attempts=1, **kwargs,
        )

    def test_canary_discovery_failure_is_fail_not_skip_and_does_not_invoke_prompt(self):
        with mock.patch.object(verify_gate.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 0, stdout="{bad", stderr=""
        )) as run:
            receipt = self._single_canary()
        self.assertEqual("fail", receipt["status"])
        self.assertIn("Model discovery failed", receipt["error"])
        self.assertEqual(1, run.call_count)
        self.assertEqual(["/effective/agy", "models"], run.call_args.args[0])

    def test_canary_and_discovery_share_full_isolated_environment_and_cwd(self):
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((list(cmd), dict(kwargs["env"]), kwargs["cwd"]))
            if cmd[1:] == ["models"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="xingchi/gpt-6.1-sol  Gateway\n", stderr="")
            root = Path(kwargs["cwd"])
            (root / "hook_called.marker").write_text("called", encoding="utf-8")
            (root / "hook_stdout.txt").write_text("", encoding="utf-8")
            (root / "hook_rc.txt").write_text("0", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(verify_gate.subprocess, "run", side_effect=fake_run):
            receipt = self._single_canary()
        self.assertEqual("pass", receipt["status"], receipt)
        self.assertEqual("xingchi/gpt-6.1-sol", receipt["model_selection"]["model"])
        self.assertEqual(2, len(calls))
        self.assertEqual(calls[0][0][0], calls[1][0][0])
        self.assertEqual(calls[0][1:], calls[1][1:])
        self.assertEqual("xingchi/gpt-6.1-sol", calls[1][0][calls[1][0].index("--model") + 1])
        self.assertEqual("1", calls[0][1]["AGY_INTERNAL_OBSERVER"])
        self.assertEqual("1", calls[0][1]["AGY_CLI_DISABLE_AUTO_UPDATE"])
        self.assertNotEqual(str(Path.home()), calls[0][1]["HOME"])

    def test_model_selection_does_not_hide_a_missing_hook_invocation(self):
        def fake_run(cmd, **kwargs):
            output = "gemini-4-hydrogen-low  Hydrogen\n" if cmd[1:] == ["models"] else ""
            return subprocess.CompletedProcess(cmd, 0, stdout=output, stderr="")

        with mock.patch.object(verify_gate.subprocess, "run", side_effect=fake_run):
            receipt = self._single_canary()
        self.assertEqual("fail", receipt["status"])
        self.assertIn("hook was never invoked", receipt["error"])

    def test_production_canary_refuses_skips_and_does_not_accept_nested_environment(self):
        with mock.patch.dict(os.environ, {"AGY_VERIFY_GATE_NESTED": "1", "AGY_INTERNAL_OBSERVER": "1"}, clear=False):
            with mock.patch.object(verify_gate, "run_hooks_agy_canary", return_value={
                "status": "skip", "ok": True, "summary": "agy binary not installed; skipped", "cases": [],
            }) as run:
                receipt = verify_gate.step_hooks_agy_canary(ROOT, "security", require_execution=True)
        self.assertEqual("fail", receipt.status)
        self.assertEqual(1, receipt.exit_code)
        self.assertIn("requires real hooks canary execution", receipt.summary)
        self.assertFalse(run.call_args.kwargs["allow_skip_nested"])
        with mock.patch.object(verify_gate, "run_hooks_agy_canary", return_value={
            "status": "skip", "ok": True, "summary": "optional CLI unavailable", "cases": [],
        }):
            self.assertEqual("skip", verify_gate.step_hooks_agy_canary(ROOT, "security").status)

    def test_run_gate_production_wires_required_execution(self):
        def passed(name):
            return verify_gate.StepResult(name, "pass", 0.0, 0, "offline fixture")

        with (
            mock.patch.object(verify_gate, "step_py_compile", return_value=passed("py_compile")),
            mock.patch.object(verify_gate, "step_ruff_lint", return_value=passed("ruff_lint")),
            mock.patch.object(verify_gate, "step_webui_build", return_value=passed("webui_build")),
            mock.patch.object(verify_gate, "step_unittest", return_value=passed("unittest")) as unittest_step,
            mock.patch.object(verify_gate, "step_audit_secrets", return_value=passed("audit_secrets")),
            mock.patch.object(verify_gate, "step_git_hygiene_and_protected", return_value=passed("git_hygiene_and_protected")),
            mock.patch.object(verify_gate, "step_hooks_agy_canary", return_value=passed("hooks_agy_canary")) as canary,
        ):
            report = verify_gate.run_gate(root=ROOT, scope="security", tier="prod", system_py=sys.executable)
        self.assertTrue(report["ok"])
        self.assertTrue(canary.call_args.kwargs["require_execution"])
        self.assertTrue(unittest_step.call_args.kwargs["require_real_agy_e2e"])

        with (
            mock.patch.object(verify_gate, "step_py_compile", return_value=passed("py_compile")),
            mock.patch.object(verify_gate, "step_ruff_lint", return_value=passed("ruff_lint")),
            mock.patch.object(verify_gate, "step_webui_build", return_value=passed("webui_build")),
            mock.patch.object(verify_gate, "step_unittest", return_value=passed("unittest")) as mvp_unittest,
            mock.patch.object(verify_gate, "step_audit_secrets", return_value=passed("audit_secrets")),
            mock.patch.object(verify_gate, "step_git_hygiene_and_protected", return_value=passed("git_hygiene_and_protected")),
            mock.patch.object(verify_gate, "step_hooks_agy_canary", return_value=passed("hooks_agy_canary")) as mvp_canary,
        ):
            report_mvp = verify_gate.run_gate(root=ROOT, scope="security", tier="mvp", system_py=sys.executable)
        self.assertTrue(report_mvp["ok"])
        self.assertFalse(mvp_canary.call_args.kwargs["require_execution"])
        self.assertFalse(mvp_unittest.call_args.kwargs["require_real_agy_e2e"])

    def test_real_e2e_discovery_failure_is_assertion_not_skip(self):
        module = _load_e2e_module()
        runner = module.TestRealAgyPreToolUseE2E()
        with mock.patch.object(module.subprocess, "run", return_value=subprocess.CompletedProcess(
            [], 8, stdout="", stderr="not authenticated"
        )) as run:
            with self.assertRaisesRegex(AssertionError, "model discovery failed.*never skipped"):
                runner._run_real_agy_with_hook("/effective/agy", prompt="probe", extra_cli_args=[])
        self.assertEqual(1, run.call_count)
        self.assertEqual(["/effective/agy", "models"], run.call_args.args[0])

    def test_real_e2e_invocation_timeout_is_explicit_failure_not_skip(self):
        module = _load_e2e_module()

        def fake_run(cmd, **kwargs):
            if cmd[1:] == ["models"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="gemini-4-hydrogen-low  Hydrogen\n", stderr="")
            raise subprocess.TimeoutExpired(cmd, 70)

        with mock.patch.object(module.subprocess, "run", side_effect=fake_run):
            with self.assertRaisesRegex(AssertionError, "timed out after 70s.*never skipped"):
                module.TestRealAgyPreToolUseE2E()._run_real_agy_with_hook("/effective/agy", prompt="probe", extra_cli_args=[])

    def test_gate_registers_all_model_regression_suites(self):
        for test_name in (
            "tests/test_agy_model_discovery.py", "tests/test_cost_model_regressions.py",
            "tests/test_model_defaults.py", "tests/test_native_model_migration.py",
        ):
            with self.subTest(test_name=test_name):
                self.assertIn(test_name, verify_gate.BRIDGE_TEST_FILES)
        self.assertEqual("gemini-4-hydrogen-low", verify_gate.HOOKS_CANARY_MODEL)

    def test_real_e2e_explicit_skip_request_fails_instead_of_green_skip(self):
        module = _load_e2e_module()
        with mock.patch.dict(os.environ, {"AGY_SKIP_REAL_AGY_E2E": "1"}, clear=False):
            with self.assertRaisesRegex(AssertionError, "Real agy E2E is required"):
                module.TestRealAgyPreToolUseE2E()._require_agy_bin()

    def test_real_e2e_missing_agy_skips_only_on_clean_runner_and_fails_when_required(self):
        module = _load_e2e_module()
        runner = module.TestRealAgyPreToolUseE2E()
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("AGY_REQUIRE_REAL_AGY_E2E", "AGY_SKIP_REAL_AGY_E2E", "AGY_TG_AGY_BIN", "AGY_BIN")
        }
        with (
            mock.patch.dict(os.environ, clean_env, clear=True),
            mock.patch.object(module, "_find_agy_bin", return_value=None),
        ):
            with self.assertRaisesRegex(unittest.SkipTest, "agy binary not installed"):
                runner._require_agy_bin()

        with (
            mock.patch.dict(os.environ, {**clean_env, "AGY_REQUIRE_REAL_AGY_E2E": "1"}, clear=True),
            mock.patch.object(module, "_find_agy_bin", return_value=None),
        ):
            with self.assertRaisesRegex(AssertionError, "Real agy E2E is required"):
                runner._require_agy_bin()

        for env_key in ("AGY_TG_AGY_BIN", "AGY_BIN"):
            with (
                self.subTest(env_key=env_key),
                mock.patch.dict(os.environ, {**clean_env, env_key: "/nonexistent/agy"}, clear=True),
                mock.patch.object(module, "_find_agy_bin", return_value=None),
            ):
                with self.assertRaisesRegex(AssertionError, "Real agy E2E is required"):
                    runner._require_agy_bin()

    def test_step_unittest_injects_require_real_agy_e2e_only_when_requested(self):
        import tempfile

        with tempfile.TemporaryDirectory(prefix="vg_req_e2e_") as td:
            root = Path(td)
            tests_dir = root / "tests"
            tests_dir.mkdir(parents=True)
            (tests_dir / "test_verify_gate.py").write_text(
                "import os, unittest\n"
                "class T(unittest.TestCase):\n"
                "    def test_req(self):\n"
                "        self.assertEqual(os.environ.get('AGY_REQUIRE_REAL_AGY_E2E'), '1')\n",
                encoding="utf-8",
            )
            clean_env = {k: v for k, v in os.environ.items() if k != "AGY_REQUIRE_REAL_AGY_E2E"}
            with mock.patch.dict(os.environ, clean_env, clear=True):
                res_prod = verify_gate.step_unittest(
                    root,
                    "security",
                    system_py=sys.executable,
                    camoufox_py=None,
                    require_real_agy_e2e=True,
                )
                self.assertEqual("pass", res_prod.status, res_prod)
                res_mvp = verify_gate.step_unittest(
                    root,
                    "security",
                    system_py=sys.executable,
                    camoufox_py=None,
                    require_real_agy_e2e=False,
                )
                self.assertEqual("fail", res_mvp.status, res_mvp)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Offline unit tests for `bridge/cli.py` (`agy-bot doctor` & `agy-bot setup`)."""

from __future__ import annotations

import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import cli  # noqa: E402


def _make_fake_agy(bin_dir: Path) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    agy = bin_dir / "agy"
    agy.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    agy.chmod(0o755)
    return agy


def _write_valid_env(env_path: Path, workdir: Path, agy_bin: Path, lock_dir: Path) -> None:
    env_path.write_text(
        "\n".join(
            [
                "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                "AGY_TG_ALLOWED_CHATS=-1001234567890",
                f"AGY_TG_WORKDIR={workdir}",
                f"AGY_TG_AGY_BIN={agy_bin}",
                f"AGY_TG_STATE_FILE={workdir / 'state.json'}",
                f"AGY_TG_LOCK_DIR={lock_dir}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    os.chmod(env_path, 0o600)


class TestAgyBotDoctor(unittest.TestCase):
    """Offline tests for `agy-bot doctor` diagnostics."""

    def test_doctor_fails_on_missing_env_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing_env = Path(tmp) / "missing.env"
            with mock.patch.dict(os.environ, {"AGY_TG_BOT_TOKEN": "", "AGY_TG_ALLOWED_CHATS": ""}, clear=False):
                rc, report = cli.run_doctor(env_file=missing_env)
            self.assertEqual(1, rc)
            self.assertEqual("fail", report["status"])
            by_name = {c["name"]: c for c in report["checks"]}
            self.assertEqual("FAIL", by_name["env_file"]["status"])
            self.assertEqual("FAIL", by_name["bot_token"]["status"])
            self.assertEqual("FAIL", by_name["allowed_chats"]["status"])

    def test_doctor_rejects_placeholder_token_and_bad_allowed_chats(self):
        with tempfile.TemporaryDirectory() as tmp:
            env_path = Path(tmp) / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=1234567890:REPLACE_WITH_TELEGRAM_BOT_TOKEN",
                        "AGY_TG_ALLOWED_CHATS=not-an-id",
                        f"AGY_TG_WORKDIR={tmp}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_path, 0o600)
            rc, report = cli.run_doctor(env_file=env_path)
            self.assertEqual(1, rc)
            by_name = {c["name"]: c for c in report["checks"]}
            self.assertEqual("FAIL", by_name["bot_token"]["status"])
            self.assertIn("placeholder", by_name["bot_token"]["message"])
            self.assertEqual("FAIL", by_name["allowed_chats"]["status"])

    def test_doctor_full_pass_and_json_cli_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workdir = root / "workspace"
            workdir.mkdir()
            lock_dir = root / "locks"
            lock_dir.mkdir()
            agy_bin = _make_fake_agy(root / "bin")
            env_path = root / ".env"
            _write_valid_env(env_path, workdir, agy_bin, lock_dir)

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli.main(["doctor", "--env-file", str(env_path), "--json"])
            self.assertEqual(0, rc)
            payload = json.loads(buf.getvalue())
            self.assertEqual("ok", payload["status"])
            self.assertFalse(payload["online_checked"])
            self.assertEqual(0, payload["summary"]["fail"])
            self.assertEqual(0, payload["summary"]["warn"])
            self.assertTrue(all(c["status"] == "PASS" for c in payload["checks"]))

    def test_doctor_online_mock_success_and_failure_without_token_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workdir = root / "workspace"
            workdir.mkdir()
            lock_dir = root / "locks"
            lock_dir.mkdir()
            agy_bin = _make_fake_agy(root / "bin")
            env_path = root / ".env"
            _write_valid_env(env_path, workdir, agy_bin, lock_dir)

            class _Resp:
                def __init__(self, status_code, body):
                    self.status_code = status_code
                    self._body = body

                def json(self):
                    return self._body

            ok_get = mock.Mock(
                return_value=_Resp(200, {"ok": True, "result": {"id": 987654321, "username": "example_bot"}})
            )
            rc_ok, rep_ok = cli.run_doctor(env_file=env_path, online=True, http_get=ok_get)
            self.assertEqual(0, rc_ok)
            self.assertEqual("ok", rep_ok["status"])
            by_name_ok = {c["name"]: c for c in rep_ok["checks"]}
            self.assertEqual("PASS", by_name_ok["telegram_online"]["status"])
            self.assertIn("@example_bot", by_name_ok["telegram_online"]["message"])
            ok_get.assert_called_once()

            err_get = mock.Mock(side_effect=RuntimeError("boom with secret TEST_VALID_BOT_TOKEN_PAYLOAD_12345"))
            rc_err, rep_err = cli.run_doctor(env_file=env_path, online=True, http_get=err_get)
            self.assertEqual(1, rc_err)
            by_name_err = {c["name"]: c for c in rep_err["checks"]}
            self.assertEqual("FAIL", by_name_err["telegram_online"]["status"])
            self.assertNotIn("TEST_VALID_BOT_TOKEN_PAYLOAD_12345", json.dumps(rep_err))

    def test_doctor_detects_unwritable_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ro_parent = root / "readonly"
            ro_parent.mkdir()
            agy_bin = _make_fake_agy(root / "bin")
            env_path = root / ".env"
            _write_valid_env(env_path, ro_parent / "ws", agy_bin, root / "locks")
            with mock.patch.object(cli, "_dir_writable_readonly", return_value=(False, ro_parent, "permission denied")):
                rc, rep = cli.run_doctor(env_file=env_path)
            self.assertEqual(1, rc)
            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertEqual("FAIL", by_name["dir_permissions"]["status"])

    def test_doctor_readonly_warns_on_0644_and_fix_tightens_to_0600_and_creates_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            missing_ws = root / "nested" / "workspace"
            missing_state_dir = root / "state_parent"
            lock_dir = root / "locks"
            agy_bin = _make_fake_agy(root / "bin")
            env_path = root / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        f"AGY_TG_WORKDIR={missing_ws}",
                        f"AGY_TG_AGY_BIN={agy_bin}",
                        f"AGY_TG_STATE_FILE={missing_state_dir / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={lock_dir}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_path, 0o644)

            # Default doctor stays strictly read-only: reports WARN on 0o644 and does not create missing dirs
            rc_ro, rep_ro = cli.run_doctor(env_file=env_path)
            self.assertEqual(0, rc_ro)
            self.assertEqual("warn", rep_ro["status"])
            by_name_ro = {c["name"]: c for c in rep_ro["checks"]}
            self.assertEqual("WARN", by_name_ro["env_file"]["status"])
            self.assertEqual(0o644, stat.S_IMODE(env_path.stat().st_mode))
            self.assertFalse(missing_ws.exists())
            self.assertFalse(missing_state_dir.exists())

            # `doctor --fix` tightens .env to 0o600 and creates missing writable dirs -> PASS
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc_fix = cli.main(["doctor", "--env-file", str(env_path), "--fix", "--json"])
            self.assertEqual(0, rc_fix)
            payload = json.loads(buf.getvalue())
            self.assertEqual("ok", payload["status"])
            self.assertTrue(payload["fix_mode"])
            self.assertEqual(0, payload["summary"]["warn"])
            self.assertEqual(0, payload["summary"]["fail"])
            by_name_fix = {c["name"]: c for c in payload["checks"]}
            self.assertEqual("PASS", by_name_fix["env_file"]["status"])
            self.assertIn("auto-fixed permission -> 0o600", by_name_fix["env_file"]["message"])
            self.assertEqual(0o600, stat.S_IMODE(env_path.stat().st_mode))
            self.assertTrue(missing_ws.is_dir())
            self.assertTrue(missing_state_dir.is_dir())
            self.assertTrue(lock_dir.is_dir())

    def test_doctor_agy_cli_standard_home_discovery_and_missing_warn(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_home = root / "home"
            fake_home.mkdir()
            workdir = root / "ws"
            workdir.mkdir()
            env_path = root / ".env"
            env_path.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        f"AGY_TG_WORKDIR={workdir}",
                        f"AGY_TG_STATE_FILE={workdir / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={workdir}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_path, 0o600)

            local_agy = _make_fake_agy(fake_home / ".local" / "bin")
            env_patch = {"HOME": str(fake_home), "PATH": "/nonexistent/bin", "AGY_TG_AGY_BIN": ""}
            with mock.patch.dict(os.environ, env_patch, clear=False):
                rc_found, rep_found = cli.run_doctor(env_file=env_path)
            self.assertEqual(0, rc_found)
            by_name_found = {c["name"]: c for c in rep_found["checks"]}
            self.assertEqual("PASS", by_name_found["agy_cli"]["status"])
            self.assertIn(str(local_agy), by_name_found["agy_cli"]["message"])

            # Removing ~/.local/bin/agy and assuming no system-wide /usr/(local/)bin/agy -> WARN
            local_agy.unlink()
            orig_is_file = Path.is_file

            def _hide_system_agy(self: Path) -> bool:
                if self in (Path("/usr/local/bin/agy"), Path("/usr/bin/agy")):
                    return False
                return orig_is_file(self)

            with (
                mock.patch.dict(os.environ, env_patch, clear=False),
                mock.patch.object(Path, "is_file", _hide_system_agy),
            ):
                rc_miss, rep_miss = cli.run_doctor(env_file=env_path)
            self.assertEqual(0, rc_miss)
            by_name_miss = {c["name"]: c for c in rep_miss["checks"]}
            self.assertEqual("WARN", by_name_miss["agy_cli"]["status"])


class TestAgyBotSetup(unittest.TestCase):
    """Offline tests for `agy-bot setup` idempotency and non-overwrite guarantees."""

    def test_setup_copies_runtime_creates_env_600_and_preserves_existing_env(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "runtime"
            with contextlib.redirect_stdout(io.StringIO()):
                rc1 = cli.main(
                    [
                        "setup",
                        "--target-dir",
                        str(target),
                        "--non-interactive",
                        "--bot-token",
                        "123456789:TEST_SETUP_TOKEN_VALUE_987654321",
                        "--allowed-chats",
                        "-1001234567890",
                        "--workdir",
                        str(Path(tmp) / "ws"),
                    ]
                )
            self.assertEqual(0, rc1)
            for fname in cli.RUNTIME_BRIDGE_FILES:
                self.assertTrue((target / fname).is_file(), f"Expected copied file: {fname}")
            env_file = target / ".env"
            self.assertTrue(env_file.is_file())
            self.assertEqual(0o600, stat.S_IMODE(env_file.stat().st_mode))
            content = env_file.read_text(encoding="utf-8")
            self.assertIn("AGY_TG_BOT_TOKEN=123456789:TEST_SETUP_TOKEN_VALUE_987654321", content)
            self.assertIn("AGY_TG_ALLOWED_CHATS=-1001234567890", content)

            # Mutate .env with custom setting & overly broad permissions; re-running setup without --force MUST preserve it and tighten to 0o600.
            env_file.write_text("AGY_TG_BOT_TOKEN=EXAMPLE_CUSTOM_KEEP_ME_SAFE\n", encoding="utf-8")
            os.chmod(env_file, 0o644)
            rc2, res2 = cli.run_setup(
                target_dir=target,
                non_interactive=True,
                bot_token="123456789:EXAMPLE_DO_NOT_OVERWRITE_1234",
            )
            self.assertEqual(0, rc2)
            self.assertEqual("preserved", res2["env_action"])
            self.assertEqual(0o600, stat.S_IMODE(env_file.stat().st_mode))
            self.assertEqual("AGY_TG_BOT_TOKEN=EXAMPLE_CUSTOM_KEEP_ME_SAFE\n", env_file.read_text(encoding="utf-8"))

            # With --force, .env IS updated cleanly.
            rc3, res3 = cli.run_setup(
                target_dir=target,
                non_interactive=True,
                force=True,
                bot_token="123456789:EXAMPLE_FORCED_NEW_TOKEN_1234",
            )
            self.assertEqual(0, rc3)
            self.assertEqual("overwritten", res3["env_action"])
            self.assertIn("EXAMPLE_FORCED_NEW_TOKEN_1234", env_file.read_text(encoding="utf-8"))

    def test_setup_check_only_writes_zero_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "nonexistent-runtime"
            systemd_dir = Path(tmp) / "nonexistent-systemd"
            rc, res = cli.run_setup(
                target_dir=target,
                non_interactive=True,
                check_only=True,
                bots="main,dev,qa",
                systemd_out=systemd_dir,
            )
            self.assertEqual(0, rc)
            self.assertEqual("check_only", res["status"])
            self.assertTrue(res["team_mode"])
            self.assertEqual(3, len(res["env_files"]))
            self.assertEqual(3, len(res["systemd_files"]))
            self.assertFalse(target.exists())
            self.assertFalse(systemd_dir.exists())

    def test_setup_multi_bot_team_and_systemd_generation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "runtime"
            systemd_dir = root / "systemd"
            bus_dir = root / "shared-bus"
            workdir = root / "ws"
            with contextlib.redirect_stdout(io.StringIO()):
                rc = cli.main(
                    [
                        "setup",
                        "--target-dir",
                        str(target),
                        "--non-interactive",
                        "--bots",
                        "main,dev,qa",
                        "--roles",
                        "coordinator,worker,peer",
                        "--allowed-chats",
                        "-1001234567890,123456789",
                        "--workdir",
                        str(workdir),
                        "--bus-dir",
                        str(bus_dir),
                        "--fallback-models",
                        "gemini-3.8-flash-high,claude-sonnet-5-5",
                        "--systemd-out",
                        str(systemd_dir),
                    ]
                )
            self.assertEqual(0, rc)
            expected_envs = [
                (target / ".env", "coordinator", "main" + "_bot"),
                (target / ".env.dev", "worker", "dev" + "_bot"),
                (target / ".env.qa", "peer", "qa" + "_bot"),
            ]
            for epath, role, handle_suffix in expected_envs:
                self.assertTrue(epath.is_file(), f"Missing {epath}")
                self.assertEqual(0o600, stat.S_IMODE(epath.stat().st_mode))
                txt = epath.read_text(encoding="utf-8")
                self.assertIn(f"AGY_TG_BOT_ROLE={role}", txt)
                self.assertIn(f"AGY_TG_BOT_HANDLE=@{handle_suffix}", txt)
                self.assertIn("AGY_TG_ALLOWED_CHATS=-1001234567890,123456789", txt)
                self.assertIn(f"AGY_BOT_BUS_DIR={bus_dir}", txt)
                self.assertIn("AGY_TG_FALLBACK_MODELS=gemini-3.8-flash-high,claude-sonnet-5-5", txt)
                if epath.name != ".env":
                    self.assertIn("REPLACE_WITH_", txt)

            expected_units = [
                (systemd_dir / "agy-tg-bridge.service", target / ".env"),
                (systemd_dir / "agy-tg-bridge-dev.service", target / ".env.dev"),
                (systemd_dir / "agy-tg-bridge-qa.service", target / ".env.qa"),
            ]
            for upath, epath in expected_units:
                self.assertTrue(upath.is_file(), f"Missing {upath}")
                utxt = upath.read_text(encoding="utf-8")
                self.assertIn(f"EnvironmentFile={epath}", utxt)
                self.assertIn(f"ExecStart={target / 'venv' / 'bin' / 'python'} {target / 'bridge.py'}", utxt)
                self.assertIn("Restart=on-failure", utxt)
                self.assertIn("NoNewPrivileges=true", utxt)

            # Invalid --roles count fails cleanly
            rc_bad, res_bad = cli.run_setup(
                target_dir=target,
                non_interactive=True,
                bots="main,dev,qa",
                roles="coordinator,worker",
            )
            self.assertEqual(1, rc_bad)
            self.assertEqual("error", res_bad["status"])

    def test_module_entrypoint_bridge_cli_help(self):
        res = subprocess.run(
            [sys.executable, "-m", "bridge.cli", "--help"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(0, res.returncode, res.stderr)
        self.assertIn("doctor", res.stdout)
        self.assertIn("setup", res.stdout)

    def test_dockerignore_excludes_recursive_env_files(self):
        dockerignore = (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        self.assertIn("**/.env", dockerignore)
        self.assertIn("**/.env.*", dockerignore)
        self.assertIn("!.env.example", dockerignore)
        self.assertIn("!bridge/.env.example", dockerignore)


class TestWave2CliSecurityAndDriverDiagnostics(unittest.TestCase):
    """Wave 2 C4–C7 regression tests: anti-symlink, atomic 0600, injection guard, driver/studio/browser_hub/channels."""

    @staticmethod
    def _make_fake_pi(bin_dir: Path) -> Path:
        bin_dir.mkdir(parents=True, exist_ok=True)
        pi_bin = bin_dir / "pi"
        pi_bin.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        pi_bin.chmod(0o755)
        return pi_bin

    @staticmethod
    def _write_valid_models_json(pi_dir: Path) -> Path:
        pi_dir.mkdir(parents=True, exist_ok=True)
        mpath = pi_dir / "models.json"
        mpath.write_text(
            json.dumps(
                {
                    "providers": {
                        "example-provider": {
                            "name": "Example Provider",
                            "baseUrl": "https://api.example.com/v1",
                            "apiKey": "EXAMPLE_PROVIDER_API_KEY",
                            "models": [{"id": "example-model", "name": "Example Model"}],
                        }
                    }
                }
            )
            + "\n",
            encoding="utf-8",
        )
        os.chmod(mpath, 0o600)
        return mpath

    # ---- C4: symlink hijack protection (create / overwrite / preserve / dangling / doctor --fix) ----

    def test_setup_refuses_live_and_dangling_symlink_env_without_touching_victim(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "runtime"
            target.mkdir()
            victim = root / "victim.txt"
            victim.write_text("ORIGINAL_VICTIM_CONTENT\n", encoding="utf-8")
            os.chmod(victim, 0o644)

            # Live symlink `.env -> victim` (both default preserve & --force overwrite must fail-closed)
            env_link = target / ".env"
            env_link.symlink_to(victim)

            for force_flag in (False, True):
                rc, res = cli.run_setup(
                    target_dir=target,
                    non_interactive=True,
                    force=force_flag,
                    bot_token="123456789:EXAMPLE_SETUP_TOKEN_VALUE_12345",
                )
                self.assertEqual(1, rc, f"Expected symlink refusal (force={force_flag})")
                self.assertEqual("error", res["status"])
                self.assertEqual("ORIGINAL_VICTIM_CONTENT\n", victim.read_text(encoding="utf-8"))
                self.assertEqual(0o644, stat.S_IMODE(victim.stat().st_mode))

            # Dangling symlink `.env -> nonexistent_outside` must NOT create external file
            env_link.unlink()
            outside_target = root / "must_not_be_created.txt"
            env_link.symlink_to(outside_target)
            rc_dangling, res_dangling = cli.run_setup(
                target_dir=target,
                non_interactive=True,
                force=True,
                bot_token="123456789:EXAMPLE_SETUP_TOKEN_VALUE_12345",
            )
            self.assertEqual(1, rc_dangling)
            self.assertEqual("error", res_dangling["status"])
            self.assertFalse(outside_target.exists())

    def test_doctor_fix_refuses_symlink_env_without_chmodding_victim(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            victim = root / "victim.env"
            victim.write_text(
                "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345\n"
                "AGY_TG_ALLOWED_CHATS=-1001234567890\n",
                encoding="utf-8",
            )
            os.chmod(victim, 0o644)
            env_link = root / ".env"
            env_link.symlink_to(victim)

            rc, rep = cli.run_doctor(env_file=env_link, fix=True)
            self.assertEqual(1, rc)
            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertEqual("FAIL", by_name["env_file"]["status"])
            self.assertIn("symlink", by_name["env_file"]["message"].lower())
            self.assertEqual(0o644, stat.S_IMODE(victim.stat().st_mode))

    def test_atomic_write_private_file_enforces_0600_even_under_permissive_umask(self):
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / ".env"
            old_umask = os.umask(0o000)
            try:
                cli._atomic_write_private_file(dest, "KEY=VALUE\n", mode=0o600)
            finally:
                os.umask(old_umask)
            self.assertEqual(0o600, stat.S_IMODE(dest.stat().st_mode))
            self.assertEqual([".env"], [p.name for p in Path(tmp).iterdir()])

    # ---- C4: --driver whitelist, CR/LF/NUL injection, --check-only zero writes, --driver pi ----

    def test_setup_rejects_unknown_driver_and_control_char_injection(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "runtime"
            rc_drv, res_drv = cli.run_setup(target_dir=target, non_interactive=True, driver="evil_driver")
            self.assertEqual(1, rc_drv)
            self.assertEqual("error", res_drv["status"])
            self.assertFalse(target.exists())

            secret_payload = "123456789:MOCK_INJECT_TOKEN_999\nAGY_TG_AGY_BIN=/tmp/evil"
            for kwargs in (
                {"bot_token": secret_payload},
                {"bot_token": "123:MOCK_INJECT\rAGY_TG_AGY_BIN=/tmp/evil"},
                {"bot_token": "123:MOCK_INJECT\x00evil"},
                {"pi_model": "openai/gpt-4.1\nAGY_TG_AGY_BIN=/tmp/evil"},
                {"allowed_chats": "123456789\nAGY_TG_ADMIN_USERS=999"},
                {"channels": "discord\nAGY_TG_AGY_BIN=/tmp/evil"},
                {"channel_config": "/tmp/ch.json\nAGY_TG_AGY_BIN=/tmp/evil"},
            ):
                rc, res = cli.run_setup(target_dir=target, non_interactive=True, **kwargs)
                self.assertEqual(1, rc, f"Expected control-char rejection for {kwargs}")
                self.assertEqual("error", res["status"])
                self.assertNotIn("MOCK_INJECT_TOKEN_999", json.dumps(res))
                self.assertFalse(target.exists())

    def test_setup_check_only_with_pi_and_channels_creates_zero_files_or_dirs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "no-target"
            pi_dir = root / "no-pi-agent"
            rc, res = cli.run_setup(
                target_dir=target,
                non_interactive=True,
                check_only=True,
                driver="pi",
                pi_model="example-openai/example-model",
                pi_agent_dir=str(pi_dir),
                channels="telegram,discord,feishu",
            )
            self.assertEqual(0, rc)
            self.assertEqual("check_only", res["status"])
            self.assertEqual("pi", res["driver"])
            self.assertEqual("would_create", res["pi_models_action"])
            self.assertFalse(target.exists())
            self.assertFalse(pi_dir.exists())

    def test_setup_driver_pi_writes_env_and_models_json_without_echoing_secret(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "runtime"
            pi_dir = root / "pi-agent"
            secret_tok = "123456789:MOCK_PI_SETUP_TOKEN_VALUE_12345"
            out_buf = io.StringIO()
            err_buf = io.StringIO()
            with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
                rc = cli.main(
                    [
                        "setup",
                        "--target-dir",
                        str(target),
                        "--non-interactive",
                        "--driver",
                        "pi",
                        "--pi-model",
                        "example-openai/example-model",
                        "--pi-agent-dir",
                        str(pi_dir),
                        "--bot-token",
                        secret_tok,
                        "--allowed-chats",
                        "-1001234567890",
                    ]
                )
            self.assertEqual(0, rc)
            self.assertNotIn(secret_tok, out_buf.getvalue())
            self.assertNotIn(secret_tok, err_buf.getvalue())

            env_txt = (target / ".env").read_text(encoding="utf-8")
            self.assertIn("AGY_AGENT_DRIVER=pi", env_txt)
            self.assertIn("PI_MODEL=example-openai/example-model", env_txt)
            self.assertIn(f"PI_CODING_AGENT_DIR={pi_dir}", env_txt)
            self.assertEqual(0o600, stat.S_IMODE((target / ".env").stat().st_mode))

            models_path = pi_dir / "models.json"
            self.assertTrue(models_path.is_file())
            self.assertEqual(0o600, stat.S_IMODE(models_path.stat().st_mode))
            models_doc = json.loads(models_path.read_text(encoding="utf-8"))
            self.assertIn("providers", models_doc)
            # Zero plaintext API keys
            for pobj in models_doc["providers"].values():
                self.assertTrue(cli._is_placeholder_value(pobj.get("apiKey", "")))

    # ---- C5: driver-aware doctor, browser_hub policy, studio/channels, zero leak, zero side-effects ----

    def test_doctor_pi_driver_passes_without_agy_and_agy_driver_passes_without_pi(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workdir = root / "ws"
            workdir.mkdir()
            lock_dir = root / "locks"
            lock_dir.mkdir()
            pi_bin = self._make_fake_pi(root / "bin")
            pi_dir = root / "pi-agent"
            self._write_valid_models_json(pi_dir)

            env_pi = root / ".env.pi"
            env_pi.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        "AGY_AGENT_DRIVER=pi",
                        f"AGY_PI_BIN={pi_bin}",
                        f"PI_CODING_AGENT_DIR={pi_dir}",
                        "PI_MODEL=example-provider/example-model",
                        f"AGY_TG_WORKDIR={workdir}",
                        f"AGY_TG_STATE_FILE={workdir / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={lock_dir}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_pi, 0o600)

            with mock.patch.dict(os.environ, {"PATH": "/nonexistent", "AGY_TG_AGY_BIN": ""}, clear=False):
                rc_pi, rep_pi = cli.run_doctor(env_file=env_pi)
            self.assertEqual(0, rc_pi, rep_pi)
            self.assertEqual("ok", rep_pi["status"])
            self.assertEqual("pi", rep_pi["driver"])
            by_name_pi = {c["name"]: c for c in rep_pi["checks"]}
            self.assertEqual("PASS", by_name_pi["agent_driver"]["status"])
            self.assertEqual("PASS", by_name_pi["pi_cli"]["status"])
            self.assertEqual("PASS", by_name_pi["pi_models"]["status"])
            self.assertNotIn("agy_cli", by_name_pi)

            # AGY mode passes even when pi binary and models.json do NOT exist
            agy_bin = _make_fake_agy(root / "agy-bin")
            env_agy = root / ".env.agy"
            _write_valid_env(env_agy, workdir, agy_bin, lock_dir)
            with mock.patch.dict(
                os.environ,
                {"HOME": str(root / "empty-home"), "PATH": "/nonexistent", "AGY_PI_BIN": ""},
                clear=False,
            ):
                rc_agy, rep_agy = cli.run_doctor(env_file=env_agy)
            self.assertEqual(0, rc_agy, rep_agy)
            self.assertEqual("ok", rep_agy["status"])
            by_name_agy = {c["name"]: c for c in rep_agy["checks"]}
            self.assertEqual("PASS", by_name_agy["agy_cli"]["status"])
            self.assertNotIn("pi_cli", by_name_agy)
            self.assertNotIn("pi_models", by_name_agy)

    def test_doctor_fail_closed_on_unknown_driver_corrupt_models_and_bad_google_policy_zero_leak(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workdir = root / "ws"
            workdir.mkdir()
            pi_bin = self._make_fake_pi(root / "bin")
            pi_dir = root / "pi-agent"
            pi_dir.mkdir()
            leaked_api_key = "MOCK_APIKEY_DO_NOT_LEAK_778899"
            (pi_dir / "models.json").write_text(
                f'{{"providers": {{"p1": {{"apiKey": "{leaked_api_key}", "models": [BROKEN_JSON',
                encoding="utf-8",
            )
            os.chmod(pi_dir / "models.json", 0o600)

            leaked_app_secret = "MOCK_FEISHU_APP_SECRET_445566"
            bad_ch_cfg = root / "channels.json"
            bad_ch_cfg.write_text(
                f'{{"channels": {{"fs1": {{"type": "feishu", "app_secret": "{leaked_app_secret}", BROKEN',
                encoding="utf-8",
            )
            os.chmod(bad_ch_cfg, 0o600)

            # 1. Corrupt models.json + bad google policy + corrupt channels.json -> FAIL & ZERO secret leak
            env_bad = root / ".env.bad"
            env_bad.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        "AGY_AGENT_DRIVER=pi",
                        f"AGY_PI_BIN={pi_bin}",
                        f"PI_CODING_AGENT_DIR={pi_dir}",
                        "BROWSER_HUB_GOOGLE_POLICY=unrestricted_bad",
                        f"AGY_CHANNEL_MANAGER_CONFIG={bad_ch_cfg}",
                        f"AGY_TG_WORKDIR={workdir}",
                        f"AGY_TG_STATE_FILE={workdir / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={workdir}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_bad, 0o600)

            rc, rep = cli.run_doctor(env_file=env_bad)
            self.assertEqual(1, rc)
            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertEqual("FAIL", by_name["pi_models"]["status"])
            self.assertEqual("FAIL", by_name["browser_hub"]["status"])
            self.assertEqual("FAIL", by_name["channels"]["status"])

            json_blob = json.dumps(rep)
            text_blob = cli._render_doctor_text(rep)
            for secret in (leaked_api_key, leaked_app_secret, "TEST_VALID_BOT_TOKEN_PAYLOAD_12345"):
                self.assertNotIn(secret, json_blob)
                self.assertNotIn(secret, text_blob)

            # 2. Unknown AGY_AGENT_DRIVER -> FAIL
            env_unk = root / ".env.unk"
            env_unk.write_text(
                "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345\n"
                "AGY_TG_ALLOWED_CHATS=-1001234567890\n"
                "AGY_AGENT_DRIVER=nonexistent_driver\n"
                f"AGY_TG_WORKDIR={workdir}\n",
                encoding="utf-8",
            )
            os.chmod(env_unk, 0o600)
            rc_unk, rep_unk = cli.run_doctor(env_file=env_unk)
            self.assertEqual(1, rc_unk)
            by_unk = {c["name"]: c for c in rep_unk["checks"]}
            self.assertEqual("FAIL", by_unk["agent_driver"]["status"])

    def test_doctor_channels_dep_linkage_and_env_example_placeholders_unconfigured(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            workdir = root / "ws"
            workdir.mkdir()
            agy_bin = _make_fake_agy(root / "bin")

            # Uncomment EVERY channel line from bridge/.env.example -> doctor MUST treat all as unconfigured (PASS)
            tmpl_lines = (REPO_ROOT / "bridge/.env.example").read_text(encoding="utf-8").splitlines()
            uncommented_channels = []
            for ln in tmpl_lines:
                s = ln.strip()
                if s.startswith("# AGY_CHANNEL_") or s.startswith("# AGY_TG_WEBHOOK_SECRET="):
                    uncommented_channels.append(s[2:])
            self.assertGreaterEqual(len(uncommented_channels), 15)

            env_ph = root / ".env.placeholders"
            env_ph.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        "AGY_AGENT_DRIVER=agy",
                        "BROWSER_HUB_GOOGLE_POLICY=dedicated_only",
                        f"AGY_TG_AGY_BIN={agy_bin}",
                        f"AGY_TG_WORKDIR={workdir}",
                        f"AGY_TG_STATE_FILE={workdir / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={workdir}",
                        *uncommented_channels,
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_ph, 0o600)
            rc_ph, rep_ph = cli.run_doctor(env_file=env_ph)
            self.assertEqual(0, rc_ph, rep_ph)
            by_ph = {c["name"]: c for c in rep_ph["checks"]}
            self.assertEqual("PASS", by_ph["channels"]["status"])
            self.assertIn("aiohttp=", by_ph["channels"]["message"])
            self.assertIn("lark-oapi=", by_ph["channels"]["message"])
            self.assertIn("No extra IM channels configured", by_ph["channels"]["message"])

            # Real Discord token when aiohttp is missing -> FAIL (linked dep validation)
            syn_discord_tok = "SYNTHETIC_DISCORD_" + "BOT_VAL_001"
            env_disc = root / ".env.discord"
            env_disc.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        f"AGY_CHANNEL_DISCORD_BOT_TOKEN={syn_discord_tok}",
                        f"AGY_TG_AGY_BIN={agy_bin}",
                        f"AGY_TG_WORKDIR={workdir}",
                        f"AGY_TG_STATE_FILE={workdir / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={workdir}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_disc, 0o600)
            with mock.patch.object(cli, "_probe_optional_module", return_value=False):
                rc_disc, rep_disc = cli.run_doctor(env_file=env_disc)
            self.assertEqual(1, rc_disc)
            by_disc = {c["name"]: c for c in rep_disc["checks"]}
            self.assertEqual("FAIL", by_disc["channels"]["status"])
            self.assertIn("aiohttp", by_disc["channels"]["message"])
            self.assertNotIn(syn_discord_tok, json.dumps(rep_disc))

    def test_import_zero_side_effects_and_no_real_browser_hook_compatibility(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fresh_home = root / "fresh-home"
            fresh_home.mkdir()
            workdir = root / "ws"
            workdir.mkdir()
            agy_bin = _make_fake_agy(root / "bin")
            env_path = root / ".env"
            _write_valid_env(env_path, workdir, agy_bin, workdir)

            # 1. Top-level standalone `import cli` (bridge dir on sys.path): `bridge` NOT in sys.modules, 0 dirs created
            probe_standalone = (
                "import importlib.abc, os, sys; "
                "sys.path.insert(0, sys.argv[1]); "
                "import cli; "
                "assert 'bridge' not in sys.modules, list(sys.modules); "
                "assert 'bridge.bridge' not in sys.modules; "
                "assert 'camoufox' not in sys.modules; "
                "assert 'playwright' not in sys.modules; "
                "print('OK')"
            )
            child_env = os.environ.copy()
            child_env["HOME"] = str(fresh_home)
            res1 = subprocess.run(
                [sys.executable, "-c", probe_standalone, str(BRIDGE_DIR)],
                cwd=str(root),
                env=child_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, res1.returncode, res1.stderr)
            self.assertEqual([], list(fresh_home.iterdir()), "Importing cli must create zero files/dirs in HOME")

            # 2. `import bridge.cli` + `doctor --json` under NoRealBrowser hook
            probe_pkg = (
                "import importlib.abc, json, sys\n"
                "class NoRealBrowser(importlib.abc.MetaPathFinder):\n"
                "    def find_spec(self, fullname, path, target=None):\n"
                "        if fullname.split('.', 1)[0] in ('camoufox', 'playwright'):\n"
                "            raise ImportError(f'blocked: {fullname}')\n"
                "        return None\n"
                "sys.meta_path.insert(0, NoRealBrowser())\n"
                "import bridge.cli as bcli\n"
                "assert 'bridge.bridge' not in sys.modules\n"
                "assert 'camoufox' not in sys.modules\n"
                "assert 'playwright' not in sys.modules\n"
                "rc = bcli.main(['doctor', '--env-file', sys.argv[1], '--json'])\n"
                "sys.exit(rc)\n"
            )
            res2 = subprocess.run(
                [sys.executable, "-c", probe_pkg, str(env_path)],
                cwd=str(REPO_ROOT),
                env=child_env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(0, res2.returncode, res2.stderr)
            payload = json.loads(res2.stdout)
            self.assertEqual("ok", payload["status"])
            self.assertEqual([], list(fresh_home.iterdir()), "Read-only doctor must create zero files/dirs in HOME")

    def test_runtime_bridge_files_parity_with_sync_live_mappings(self):
        sync_live_path = REPO_ROOT / "scripts/sync_live.py"
        if not sync_live_path.is_file():
            self.skipTest("scripts/sync_live.py not present in public repo")
        scripts_dir = str(REPO_ROOT / "scripts")
        if scripts_dir not in sys.path:
            sys.path.insert(0, scripts_dir)
        import sync_live  # noqa: E402

        mapped_bridge = sorted(
            entry[0].split("/", 1)[1]
            for entry in sync_live.MAPPINGS
            if entry[0].startswith("bridge/") and entry[0].endswith(".py")
        )
        self.assertEqual(sorted(cli.RUNTIME_BRIDGE_FILES), mapped_bridge)


if __name__ == "__main__":
    unittest.main()

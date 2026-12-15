#!/usr/bin/env python3
"""Offline unit tests for `bridge/muse_ctl.py` and `bin/muse-ctl` (MC1–MC6)."""

from __future__ import annotations

import ast
import concurrent.futures
import hashlib
import http.server
import importlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
BIN_MUSE_CTL = REPO_ROOT / "bin" / "muse-ctl"
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _ensure_repo_root_sys_path() -> None:
    repo_real = os.path.realpath(str(REPO_ROOT))
    bridge_real = os.path.realpath(str(BRIDGE_DIR))
    sys.path[:] = [
        p for p in sys.path
        if not (p and os.path.realpath(p) == bridge_real)
    ]
    if not any(os.path.realpath(p or ".") == repo_real for p in sys.path[:1]):
        sys.path[:] = [p for p in sys.path if os.path.realpath(p or ".") != repo_real]
        sys.path.insert(0, str(REPO_ROOT))
    if str(SCRIPTS_DIR) not in sys.path:
        sys.path.append(str(SCRIPTS_DIR))


def _load_bridge_submodule(name: str) -> Any:
    """Load a `bridge/<name>.py` module without pre-populating `sys.modules['bridge']` or leaving `BRIDGE_DIR` on `sys.path`."""
    pkg_key = f"bridge.{name}"
    existing = sys.modules.get(pkg_key) or sys.modules.get(name)
    if existing is not None:
        sys.modules.setdefault(name, existing)
        sys.modules.setdefault(pkg_key, existing)
        return existing
    orig_path = list(sys.path)
    try:
        if str(BRIDGE_DIR) not in sys.path:
            sys.path.append(str(BRIDGE_DIR))
        mod = importlib.import_module(name)
        sys.modules.setdefault(pkg_key, mod)
        return mod
    finally:
        sys.path[:] = orig_path
        _ensure_repo_root_sys_path()


_ensure_repo_root_sys_path()

muse_cli_common = _load_bridge_submodule("muse_cli_common")
muse_ctl = _load_bridge_submodule("muse_ctl")
try:
    bridge_cli = _load_bridge_submodule("cli")
except ImportError:
    bridge_cli = None  # type: ignore[assignment]
try:
    import export_public  # noqa: E402
except ImportError:
    export_public = None  # type: ignore[assignment]
try:
    import sync_live  # noqa: E402
except ImportError:
    sync_live = None  # type: ignore[assignment]
import verify_gate  # noqa: E402


def _make_fake_muse_cli(bin_dir: Path, control_dir: Path) -> Path:
    """Create a deterministic, non-symlink executable fake `muse-cli` for offline testing."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    control_dir.mkdir(parents=True, exist_ok=True)
    script_path = bin_dir / "muse-cli"
    script = f"""#!{sys.executable}
import fcntl
import json
import os
import subprocess
import sys
import time

CONTROL_DIR = {str(control_dir)!r}
LOG_FILE = os.path.join(CONTROL_DIR, "invocations.jsonl")
ACTIVE_DIR = os.path.join(CONTROL_DIR, "active")
PEAK_FILE = os.path.join(CONTROL_DIR, "peak_concurrency.txt")
PEAK_LOCK_FILE = os.path.join(CONTROL_DIR, "peak_concurrency.lock")
GRANDCHILD_PID_FILE = os.path.join(CONTROL_DIR, "grandchild.pid")
MODE_FILE = os.path.join(CONTROL_DIR, "mode.json")
os.makedirs(ACTIVE_DIR, exist_ok=True)

mode = {{}}
if os.path.exists(MODE_FILE):
    with open(MODE_FILE, "r", encoding="utf-8") as fh:
        mode = json.load(fh)

# Track live concurrency safely via marker files in ACTIVE_DIR.
my_marker = os.path.join(ACTIVE_DIR, f"{{os.getpid()}}_{{time.monotonic_ns()}}")
with open(my_marker, "w", encoding="utf-8") as fh:
    fh.write("1")
try:
    with open(PEAK_LOCK_FILE, "w", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        cur = len(os.listdir(ACTIVE_DIR))
        prev_peak = 0
        if os.path.exists(PEAK_FILE):
            try:
                with open(PEAK_FILE, "r", encoding="utf-8") as fh:
                    prev_peak = int(fh.read().strip() or "0")
            except Exception:
                prev_peak = 0
        if cur > prev_peak:
            with open(PEAK_FILE, "w", encoding="utf-8") as fh:
                fh.write(str(cur))

    rec = {{
        "argv": sys.argv[1:],
        "env": dict(os.environ),
        "cwd": os.getcwd(),
        "pid": os.getpid(),
        "pgid": os.getpgrp(),
    }}
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\\n")

    sleep_sec = float(mode.get("sleep_sec") or 0.0)
    if mode.get("spawn_grandchild"):
        gc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        with open(GRANDCHILD_PID_FILE, "w", encoding="utf-8") as fh:
            fh.write(str(gc.pid))
    wait_for_concurrency = int(mode.get("wait_for_concurrency") or 0)
    if wait_for_concurrency > 1:
        barrier_timeout = float(mode.get("barrier_timeout_sec") or 5.0)
        barrier_deadline = time.monotonic() + barrier_timeout
        while time.monotonic() < barrier_deadline:
            try:
                with open(PEAK_FILE, "r", encoding="utf-8") as fh:
                    cur_peak = int(fh.read().strip() or "0")
            except Exception:
                cur_peak = 0
            if cur_peak >= wait_for_concurrency:
                break
            time.sleep(0.01)
    if sleep_sec > 0:
        time.sleep(sleep_sec)

    # Check if download/output dir was provided and execute configured scenario.
    dl_dir = None
    for arg in sys.argv[1:]:
        if arg.startswith("--output="):
            dl_dir = arg.split("=", 1)[1]
        elif arg.startswith("--download="):
            dl_dir = arg.split("=", 1)[1]

    dl_action = mode.get("download_action")
    if dl_dir and dl_action:
        os.makedirs(dl_dir, exist_ok=True)
        if dl_action == "valid":
            with open(os.path.join(dl_dir, "report.txt"), "w", encoding="utf-8") as fh:
                fh.write("hello artifact\\n")
        elif dl_action == "symlink_escape":
            decoy = mode["decoy_path"]
            with open(os.path.join(dl_dir, "ok.txt"), "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.symlink(decoy, os.path.join(dl_dir, "leak_link.txt"))
        elif dl_action == "too_many_files":
            for idx in range(int(mode.get("file_count", 17))):
                with open(os.path.join(dl_dir, f"f_{{idx:02d}}.txt"), "w", encoding="utf-8") as fh:
                    fh.write("x")
        elif dl_action == "oversize_sparse":
            p = os.path.join(dl_dir, "huge.bin")
            with open(p, "wb") as fh:
                fh.truncate(int(mode["sparse_bytes"]))
        elif dl_action == "partial_and_fail":
            with open(os.path.join(dl_dir, "partial.tmp"), "w", encoding="utf-8") as fh:
                fh.write("incomplete")
            sys.stderr.write("simulated failure after partial write\\n")
            sys.exit(2)

    if mode.get("emit_secret_output"):
        sys.stdout.write("hatch_sess=leak_out_12345 access_token=tok_out_67890\\n")
        sys.stderr.write("Cookie: hatch_sess=leak_err_99999\\n")
    else:
        sys.stdout.write(json.dumps({{"subcommand": sys.argv[1] if len(sys.argv) > 1 else "", "ok": True}}) + "\\n")
    sys.exit(int(mode.get("exit_code") or 0))
finally:
    try:
        os.unlink(my_marker)
    except OSError:
        pass
"""
    script_path.write_text(script, encoding="utf-8")
    os.chmod(script_path, 0o755)
    return script_path


def _read_invocations(control_dir: Path) -> List[Dict[str, Any]]:
    log_file = control_dir / "invocations.jsonl"
    if not log_file.exists():
        return []
    out: List[Dict[str, Any]] = []
    for line in log_file.read_text(encoding="utf-8").splitlines():
        if line.strip():
            out.append(json.loads(line))
    return out


def _set_fake_mode(control_dir: Path, mode: Dict[str, Any]) -> None:
    (control_dir / "mode.json").write_text(json.dumps(mode), encoding="utf-8")


class MuseCtlTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.base_dir = self.root / "muse-base"
        self.task_root = self.root / "task-root"
        self.task_root.mkdir(parents=True, exist_ok=True)
        self.bin_dir = self.root / "bin"
        self.control_dir = self.root / "control"
        self.fake_bin = _make_fake_muse_cli(self.bin_dir, self.control_dir)
        self.clean_env: Dict[str, str] = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "LANG": "C.UTF-8",
            "TZ": "UTC",
        }

    def tearDown(self) -> None:
        self._tmp.cleanup()


class TestMC1CommandAndBinaryWhitelist(MuseCtlTestCase):
    def test_mc1_rejects_forbidden_subcommands_before_popen(self) -> None:
        popen_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        forbidden = [
            "raw",
            "export-data",
            "email",
            "email-thread",
            "connectors",
            "session-delete",
            "delete-message",
            "peers",
            "update",
        ]
        for bad_cmd in forbidden:
            with self.subTest(subcommand=bad_cmd):
                with self.assertRaises(muse_cli_common.MuseSecurityError):
                    muse_ctl.run_muse_ctl(
                        profile="alpha-one",
                        subcommand=bad_cmd,
                        base_dir=self.base_dir,
                        binary_path=str(self.fake_bin),
                        allowed_bins=[str(self.fake_bin)],
                        env=self.clean_env,
                        popen_fn=_spy_popen,
                    )
                # Also verify CLI parser rejects unwhitelisted subcommands before Popen.
                with redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as ctx:
                        muse_ctl.main(
                            ["--profile", "alpha-one", "--base-dir", str(self.base_dir), bad_cmd],
                            binary_path=str(self.fake_bin),
                            allowed_bins=[str(self.fake_bin)],
                            env=self.clean_env,
                            popen_fn=_spy_popen,
                        )
                self.assertEqual(ctx.exception.code, 2)
        self.assertEqual(popen_calls, 0)

    def test_mc1_rejects_unwhitelisted_binary_before_popen(self) -> None:
        evil_bin = self.root / "evil-muse"
        evil_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(evil_bin, 0o755)

        sym_bin = self.root / "sym-muse"
        os.symlink(self.fake_bin, sym_bin)

        popen_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        for candidate in (str(evil_bin), str(sym_bin), "muse-cli", "/tmp/evil;rm"):
            with self.subTest(binary=candidate):
                with self.assertRaises(ValueError):
                    muse_ctl.run_muse_ctl(
                        profile="alpha-one",
                        subcommand="status",
                        base_dir=self.base_dir,
                        binary_path=candidate,
                        allowed_bins=[str(self.fake_bin)],
                        env=self.clean_env,
                        popen_fn=_spy_popen,
                    )
        self.assertEqual(popen_calls, 0)

    def test_mc1_send_flag_like_text_passes_after_double_dash_with_shell_false(self) -> None:
        recorded_kwargs: List[Dict[str, Any]] = []

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            recorded_kwargs.append(dict(kwargs))
            return subprocess.Popen(*args, **kwargs)

        out = io.StringIO()
        with redirect_stdout(out):
            rc = muse_ctl.main(
                [
                    "--profile",
                    "alpha-one",
                    "--base-dir",
                    str(self.base_dir),
                    "--json",
                    "send",
                    "--thread",
                    "thr-1",
                    "--wait",
                    "5",
                    "--",
                    "--raw --delete -f",
                ],
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
            )
        self.assertEqual(rc, 0)
        self.assertEqual(len(recorded_kwargs), 1)
        self.assertFalse(recorded_kwargs[0]["shell"])
        self.assertTrue(recorded_kwargs[0]["start_new_session"])

        invocations = _read_invocations(self.control_dir)
        self.assertEqual(len(invocations), 1)
        self.assertEqual(
            invocations[0]["argv"],
            ["send", "--thread=thr-1", "--wait=5", "--", "--raw --delete -f"],
        )

        # Reject arbitrary extra_args via CLI parser.
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                muse_ctl.main(
                    ["--profile", "alpha-one", "status", "--extra-arbitrary-flag"],
                    binary_path=str(self.fake_bin),
                    allowed_bins=[str(self.fake_bin)],
                    env=self.clean_env,
                )
        self.assertEqual(ctx.exception.code, 2)

    def test_mc1_no_top_level_bridge_or_browser_imports_and_bin_ignores_pythonpath(self) -> None:
        # Verify muse_ctl.py can be loaded standalone without `bridge` package or browser libs.
        hook = verify_gate.install_no_real_browser_hook()
        self.assertIsNotNone(hook)
        spec = importlib.util.spec_from_file_location("standalone_muse_ctl_test", str(BRIDGE_DIR / "muse_ctl.py"))
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertTrue(hasattr(mod, "run_muse_ctl"))

        # Verify bin/muse-ctl is executable and ignores injected PYTHONPATH.
        st = os.stat(BIN_MUSE_CTL)
        self.assertTrue(bool(st.st_mode & stat.S_IXUSR))
        evil_py = self.root / "evil_py"
        evil_py.mkdir()
        (evil_py / "muse_ctl.py").write_text("raise RuntimeError('PYTHONPATH HIJACK')\n", encoding="utf-8")
        (evil_py / "muse_cli_common.py").write_text("raise RuntimeError('PYTHONPATH HIJACK')\n", encoding="utf-8")
        proc = subprocess.run(
            [str(BIN_MUSE_CTL), "--profile", "alpha-one", "--base-dir", str(self.base_dir), "--json", "profile", "show"],
            env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(self.root), "PYTHONPATH": str(evil_py)},
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertTrue(data["ok"])
        self.assertEqual(data["profile"], "alpha-one")


class TestMC2ProfileIsolationAndMinimalEnv(MuseCtlTestCase):
    def test_mc2_missing_or_invalid_profile_creates_zero_dirs_and_zero_procs(self) -> None:
        popen_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        # Missing --profile on CLI fails with exit 2 and creates nothing.
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                muse_ctl.main(["--base-dir", str(self.base_dir), "status"], popen_fn=_spy_popen)
        self.assertEqual(ctx.exception.code, 2)

        for bad in ("", "../x", "a/b", "has space", "bad\x01ctrl", "UpperCase", "-leading"):
            with self.subTest(profile=bad):
                with self.assertRaises(ValueError):
                    muse_ctl.run_muse_ctl(
                        profile=bad,
                        subcommand="status",
                        base_dir=self.base_dir,
                        binary_path=str(self.fake_bin),
                        allowed_bins=[str(self.fake_bin)],
                        env=self.clean_env,
                        popen_fn=_spy_popen,
                    )
        self.assertEqual(popen_calls, 0)
        self.assertFalse(self.base_dir.exists())

    def test_mc2_two_profiles_isolated_dirs_and_permissions(self) -> None:
        res_a = muse_ctl.run_muse_ctl(
            profile="alpha-one",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="alpha@example.com",
            vm_id="vm-alpha",
            node_id="node-alpha",
            env=self.clean_env,
        )
        res_b = muse_ctl.run_muse_ctl(
            profile="beta-two",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="beta@example.com",
            vm_id="vm-beta",
            node_id="node-beta",
            env=self.clean_env,
        )
        self.assertTrue(res_a["ok"])
        self.assertTrue(res_b["ok"])

        paths_a = muse_cli_common.resolve_profile_paths("alpha-one", base_dir=self.base_dir, create=False)
        paths_b = muse_cli_common.resolve_profile_paths("beta-two", base_dir=self.base_dir, create=False)
        self.assertNotEqual(paths_a.home_dir, paths_b.home_dir)
        self.assertNotEqual(paths_a.cookies_file, paths_b.cookies_file)

        muse_cli_common.atomic_write_0600(paths_a.cookies_file, "hatch_sess=alpha_only\n")
        muse_cli_common.atomic_write_0600(paths_b.cookies_file, "hatch_sess=beta_only\n")
        self.assertEqual(stat.S_IMODE(os.stat(paths_a.profile_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(paths_a.home_dir).st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(os.stat(paths_a.cookies_file).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(paths_a.profile_meta_file).st_mode), 0o600)

        # Verify each profile runs with its own HOME and MUSE_VM_ID.
        muse_ctl.run_muse_ctl(
            profile="alpha-one",
            subcommand="status",
            base_dir=self.base_dir,
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        muse_ctl.run_muse_ctl(
            profile="beta-two",
            subcommand="status",
            base_dir=self.base_dir,
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        invs = _read_invocations(self.control_dir)
        self.assertEqual(invs[0]["env"]["HOME"], paths_a.home_dir)
        self.assertEqual(invs[0]["env"]["MUSE_VM_ID"], "vm-alpha")
        self.assertEqual(invs[1]["env"]["HOME"], paths_b.home_dir)
        self.assertEqual(invs[1]["env"]["MUSE_VM_ID"], "vm-beta")

    def test_mc2_minimal_env_strips_parent_secrets_and_never_mutates_os_environ(self) -> None:
        secret_markers = {
            "BAO_TOKEN": "hvs.MOCK_BAO_TOKEN_000",
            "GH_TOKEN": "ghp_MOCK_GH_TOKEN_000000",
            "CLOUDMAIL_PASSWORD": "MOCK_MAIL_PASSWORD_000",
            "OPENAI_API_KEY": "sk-MOCK_OPENAI_KEY_000000",
            "TELEGRAM_BOT_TOKEN": "123456789:MOCK_TG_TOKEN_0000",
        }
        orig_env_snapshot = dict(os.environ)
        os.environ.update(secret_markers)
        try:
            before_call_snapshot = dict(os.environ)
            res = muse_ctl.run_muse_ctl(
                profile="alpha-one",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
            )
            self.assertTrue(res["ok"])
            self.assertEqual(dict(os.environ), before_call_snapshot)
            invs = _read_invocations(self.control_dir)
            self.assertEqual(len(invs), 1)
            child_env = invs[0]["env"]
            for bad_k, bad_v in secret_markers.items():
                self.assertNotIn(bad_k, child_env)
                self.assertNotIn(bad_v, json.dumps(child_env))
        finally:
            os.environ.clear()
            os.environ.update(orig_env_snapshot)

    def test_mc2_profile_init_forbids_secrets(self) -> None:
        for secret_key in ("password", "hatch_sess", "access_token", "otp", "cookies_txt"):
            with self.subTest(key=secret_key):
                with self.assertRaises(muse_cli_common.MuseSecurityError):
                    muse_ctl.run_muse_ctl(
                        profile="alpha-one",
                        subcommand="profile init",
                        base_dir=self.base_dir,
                        extra_meta={secret_key: "secret-val"},
                        env=self.clean_env,
                    )


class TestMC3LockingAndProcessLifecycle(MuseCtlTestCase):
    def test_mc3_same_profile_serializes_max_concurrency_1(self) -> None:
        _set_fake_mode(self.control_dir, {"sleep_sec": 0.15})
        errors: List[Exception] = []

        def _worker() -> None:
            try:
                muse_ctl.run_muse_ctl(
                    profile="same-prof",
                    subcommand="status",
                    base_dir=self.base_dir,
                    binary_path=str(self.fake_bin),
                    allowed_bins=[str(self.fake_bin)],
                    env=self.clean_env,
                )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=_worker)
        t2 = threading.Thread(target=_worker)
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        self.assertEqual(errors, [])
        peak = int((self.control_dir / "peak_concurrency.txt").read_text(encoding="utf-8").strip())
        self.assertEqual(peak, 1)

    def test_mc3_different_profiles_run_concurrently_concurrency_2(self) -> None:
        _set_fake_mode(
            self.control_dir,
            {"wait_for_concurrency": 2, "barrier_timeout_sec": 5.0},
        )
        errors: List[Exception] = []

        def _worker(prof: str) -> None:
            try:
                muse_ctl.run_muse_ctl(
                    profile=prof,
                    subcommand="status",
                    base_dir=self.base_dir,
                    binary_path=str(self.fake_bin),
                    allowed_bins=[str(self.fake_bin)],
                    env=self.clean_env,
                )
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=_worker, args=("prof-a",))
        t2 = threading.Thread(target=_worker, args=("prof-b",))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        self.assertEqual(errors, [])
        peak = int((self.control_dir / "peak_concurrency.txt").read_text(encoding="utf-8").strip())
        self.assertEqual(peak, 2)

    def test_mc3_timeout_kills_process_group_and_releases_lock(self) -> None:
        _set_fake_mode(self.control_dir, {"sleep_sec": 10.0, "spawn_grandchild": True})
        with self.assertRaises(muse_cli_common.MuseExecutionError) as ctx:
            muse_ctl.run_muse_ctl(
                profile="timeout-prof",
                subcommand="status",
                base_dir=self.base_dir,
                timeout_sec=0.3,
                lock_timeout=5.0,
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
            )
        self.assertTrue(ctx.exception.timed_out)

        invs = _read_invocations(self.control_dir)
        self.assertEqual(len(invs), 1)
        child_pid = int(invs[0]["pid"])
        gc_pid = int((self.control_dir / "grandchild.pid").read_text(encoding="utf-8").strip())
        # Verify both child and grandchild are dead.
        deadline = time.monotonic() + 2.0
        for pid in (child_pid, gc_pid):
            while time.monotonic() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.02)
            with self.assertRaises(ProcessLookupError):
                os.kill(pid, 0)

        # Lock must be released so next call succeeds immediately.
        _set_fake_mode(self.control_dir, {"sleep_sec": 0.0, "spawn_grandchild": False})
        res = muse_ctl.run_muse_ctl(
            profile="timeout-prof",
            subcommand="status",
            base_dir=self.base_dir,
            lock_timeout=1.0,
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertTrue(res["ok"])

    def test_mc3_cancel_event_kills_process_tree_and_releases_lock(self) -> None:
        _set_fake_mode(self.control_dir, {"sleep_sec": 10.0, "spawn_grandchild": True})
        cancel_ev = threading.Event()
        timer = threading.Timer(0.25, cancel_ev.set)
        timer.start()
        try:
            with self.assertRaises(muse_cli_common.MuseExecutionError):
                muse_ctl.run_muse_ctl(
                    profile="cancel-prof",
                    subcommand="status",
                    base_dir=self.base_dir,
                    timeout_sec=10.0,
                    cancel_event=cancel_ev,
                    binary_path=str(self.fake_bin),
                    allowed_bins=[str(self.fake_bin)],
                    env=self.clean_env,
                )
        finally:
            timer.cancel()

        gc_pid = int((self.control_dir / "grandchild.pid").read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
            except ProcessLookupError:
                break
            time.sleep(0.02)
        with self.assertRaises(ProcessLookupError):
            os.kill(gc_pid, 0)


class TestMC4DownloadBoundaryAndQuotas(MuseCtlTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.decoy_file = self.root / "outside_decoy.txt"
        self.decoy_bytes = b"DO_NOT_TOUCH_OUTSIDE_DECOY_BYTES\n"
        self.decoy_file.write_bytes(self.decoy_bytes)

    def test_mc4_rejects_escape_symlink_and_nonempty_dir_before_popen(self) -> None:
        popen_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        # 1) Path escaping task_root
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="dl-prof",
                subcommand="download",
                base_dir=self.base_dir,
                task_root=self.task_root,
                output_dir=str(self.root / "outside_dir"),
                ref="sandbox://a.txt",
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
            )

        # 2) Symlink download dir inside task_root
        sym_dl = self.task_root / "sym_dl"
        os.symlink(self.root, sym_dl)
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="dl-prof",
                subcommand="download",
                base_dir=self.base_dir,
                task_root=self.task_root,
                output_dir=str(sym_dl),
                ref="sandbox://a.txt",
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
            )

        # 3) Non-empty dir with leftover file from another task
        dirty_dl = self.task_root / "dirty_dl"
        dirty_dl.mkdir()
        (dirty_dl / "other_task.txt").write_text("stale", encoding="utf-8")
        with self.assertRaises(muse_cli_common.DownloadSecurityError):
            muse_ctl.run_muse_ctl(
                profile="dl-prof",
                subcommand="download",
                base_dir=self.base_dir,
                task_root=self.task_root,
                output_dir=str(dirty_dl),
                ref="sandbox://a.txt",
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
            )

        self.assertEqual(popen_calls, 0)
        self.assertEqual(self.decoy_file.read_bytes(), self.decoy_bytes)

    def test_mc4_post_download_symlink_and_quota_cleanup_preserves_outside_decoy(self) -> None:
        # 1) Symlink written inside download_dir by muse-cli
        dl_sym = self.task_root / "dl_sym"
        _set_fake_mode(self.control_dir, {"download_action": "symlink_escape", "decoy_path": str(self.decoy_file)})
        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = muse_ctl.main(
                [
                    "--profile",
                    "dl-prof",
                    "--base-dir",
                    str(self.base_dir),
                    "--task-root",
                    str(self.task_root),
                    "--json",
                    "download",
                    "--output",
                    str(dl_sym),
                    "--",
                    "sandbox://file",
                ],
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
            )
        self.assertNotEqual(rc, 0)
        payload = json.loads(out_buf.getvalue())
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["artifacts"], [])
        self.assertEqual(os.listdir(dl_sym), [])
        self.assertEqual(self.decoy_file.read_bytes(), self.decoy_bytes)

        # 2) Exceed >16 files quota
        dl_many = self.task_root / "dl_many"
        _set_fake_mode(self.control_dir, {"download_action": "too_many_files", "file_count": 17})
        with self.assertRaises(muse_cli_common.DownloadSecurityError):
            muse_ctl.run_muse_ctl(
                profile="dl-prof",
                subcommand="download",
                base_dir=self.base_dir,
                task_root=self.task_root,
                output_dir=str(dl_many),
                ref="sandbox://many",
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
            )
        self.assertEqual(os.listdir(dl_many), [])
        self.assertEqual(self.decoy_file.read_bytes(), self.decoy_bytes)

        # 3) Exceed 200 MiB default total byte quota (sparse file uses zero real disk blocks)
        dl_huge = self.task_root / "dl_huge"
        _set_fake_mode(
            self.control_dir,
            {"download_action": "oversize_sparse", "sparse_bytes": muse_cli_common.DEFAULT_MAX_DOWNLOAD_TOTAL_BYTES + 1},
        )
        with self.assertRaises(muse_cli_common.DownloadSecurityError):
            muse_ctl.run_muse_ctl(
                profile="dl-prof",
                subcommand="download",
                base_dir=self.base_dir,
                task_root=self.task_root,
                output_dir=str(dl_huge),
                ref="sandbox://huge",
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
            )
        self.assertEqual(os.listdir(dl_huge), [])

    def test_mc4_failed_command_cleans_partial_downloads_and_valid_download_has_sha256(self) -> None:
        dl_fail = self.task_root / "dl_fail"
        _set_fake_mode(self.control_dir, {"download_action": "partial_and_fail"})
        res_fail = muse_ctl.run_muse_ctl(
            profile="dl-prof",
            subcommand="download",
            base_dir=self.base_dir,
            task_root=self.task_root,
            output_dir=str(dl_fail),
            ref="sandbox://fail",
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertFalse(res_fail["ok"])
        self.assertEqual(res_fail["artifacts"], [])
        self.assertEqual(os.listdir(dl_fail), [])

        dl_ok = self.task_root / "dl_ok"
        _set_fake_mode(self.control_dir, {"download_action": "valid"})
        res_ok = muse_ctl.run_muse_ctl(
            profile="dl-prof",
            subcommand="send",
            base_dir=self.base_dir,
            task_root=self.task_root,
            download_dir=str(dl_ok),
            wait_sec=10,
            text="generate report",
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertTrue(res_ok["ok"])
        self.assertEqual(len(res_ok["artifacts"]), 1)
        art = res_ok["artifacts"][0]
        expected_sha = hashlib.sha256(b"hello artifact\n").hexdigest()
        self.assertEqual(art["relpath"], "report.txt")
        self.assertEqual(art["size_bytes"], len(b"hello artifact\n"))
        self.assertEqual(art["sha256"], expected_sha)


class TestMC5ReloginIsolationCaptchaAndScrubbing(MuseCtlTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.browser_dir = self.root / "browser-profiles"
        self.browser_dir.mkdir(parents=True, exist_ok=True)
        self.registry_file = self.root / "browser_registry.json"

    def _init_muse_profile(
        self,
        profile: str = "muse-main",
        *,
        email: Optional[str] = "muse-test@example.com",
        relogin_method: Optional[str] = "cloudmail_otp",
        browser_profile: Optional[str] = "muse-isolated-browser",
    ) -> muse_cli_common.MuseProfilePaths:
        muse_ctl.run_muse_ctl(
            profile=profile,
            subcommand="profile init",
            base_dir=self.base_dir,
            email=email,
            relogin_method=relogin_method,
            browser_profile=browser_profile,
            login_url="https://muse.example.com/login",
            env=self.clean_env,
        )
        return muse_cli_common.resolve_profile_paths(profile, base_dir=self.base_dir, create=False)

    def test_mc5_rejects_missing_or_wrong_relogin_method_without_starting_browser(self) -> None:
        browser_calls = 0

        def _fake_browser(**kwargs: Any) -> Dict[str, Any]:
            nonlocal browser_calls
            browser_calls += 1
            return {"status": "ok", "cookies": "hatch_sess=should_never_run"}

        # 1) Uninitialized profile
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="no-meta",
                subcommand="relogin",
                base_dir=self.base_dir,
                browser_profiles_path=self.registry_file,
                browser_profiles_dir=self.browser_dir,
                env=self.clean_env,
                browser_login_fn=_fake_browser,
            )

        # 2) Wrong relogin_method
        self._init_muse_profile("wrong-method", relogin_method="password")
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="wrong-method",
                subcommand="relogin",
                base_dir=self.base_dir,
                browser_profiles_path=self.registry_file,
                browser_profiles_dir=self.browser_dir,
                env=self.clean_env,
                browser_login_fn=_fake_browser,
            )
        self.assertEqual(browser_calls, 0)

    def test_mc5_rejects_protected_browser_profiles_and_collisions_before_browser_launch(self) -> None:
        pinned_dir = self.browser_dir / "primary-pinned-profile"
        google_dir = self.browser_dir / "secondary-google-profile"
        pinned_dir.mkdir()
        google_dir.mkdir()

        symlink_alias = self.browser_dir / "symlink-alias-browser"
        os.symlink(pinned_dir, symlink_alias)

        registry = {
            "profiles": {
                "primary-pinned-profile": {"user_data_dir": str(pinned_dir), "pinned": True},
                "secondary-google-profile": {"user_data_dir": str(google_dir), "allow_google": True},
                "primary-flagged": {"user_data_dir": str(self.browser_dir / "pf"), "is_primary": True},
                "collision-entry": {"user_data_dir": str(symlink_alias)},
                "muse-isolated-browser": {"user_data_dir": str(self.browser_dir / "muse-isolated-browser")},
            }
        }
        self.registry_file.write_text(json.dumps(registry), encoding="utf-8")

        browser_calls = 0

        def _fake_browser(**kwargs: Any) -> Dict[str, Any]:
            nonlocal browser_calls
            browser_calls += 1
            return {"status": "ok", "cookies": "hatch_sess=should_never_run"}

        env_with_pins = dict(self.clean_env)
        env_with_pins["AGY_LIVE_BROWSER_PINNED_PROFILE"] = "env-pinned-one"
        env_with_pins["AGY_GOOGLE_PINNED_PROFILE"] = "env-google-two"
        env_with_pins["AGY_MUSE_PROTECTED_BROWSER_PROFILES"] = "extra-guard-a,extra-guard-b"

        bad_browser_profiles = [
            "default",
            "pinned",
            "env-pinned-one",
            "env-google-two",
            "extra-guard-a",
            "primary-pinned-profile",
            "secondary-google-profile",
            "primary-flagged",
            "collision-entry",
            "symlink-alias-browser",
        ]
        for idx, bp in enumerate(bad_browser_profiles):
            prof_name = f"muse-bad-{idx}"
            # Both bind-time profile init (with registry/env) and relogin must reject protected records.
            with self.subTest(browser_profile=bp):
                with self.assertRaises(muse_cli_common.MuseSecurityError):
                    muse_ctl.run_muse_ctl(
                        profile=prof_name,
                        subcommand="profile init",
                        base_dir=self.base_dir,
                        email="muse-test@example.com",
                        relogin_method="cloudmail_otp",
                        browser_profile=bp,
                        login_url="https://muse.example.com/login",
                        browser_profiles_path=self.registry_file,
                        browser_profiles_dir=self.browser_dir,
                        env=env_with_pins,
                    )
                # Also simulate a pre-existing/hand-edited profile.json and verify relogin still rejects.
                paths_bad = muse_cli_common.resolve_profile_paths(prof_name, base_dir=self.base_dir, create=True)
                muse_cli_common.atomic_write_json_0600(
                    paths_bad.profile_meta_file,
                    {
                        "email": "muse-test@example.com",
                        "relogin_method": "cloudmail_otp",
                        "browser_profile": bp,
                        "login_url": "https://muse.example.com/login",
                    },
                )
                with self.assertRaises(muse_cli_common.MuseSecurityError):
                    muse_ctl.run_muse_ctl(
                        profile=prof_name,
                        subcommand="relogin",
                        base_dir=self.base_dir,
                        browser_profiles_path=self.registry_file,
                        browser_profiles_dir=self.browser_dir,
                        env=env_with_pins,
                        browser_login_fn=_fake_browser,
                    )
        self.assertEqual(browser_calls, 0)

    def test_mc5_captcha_aborts_zero_retries_and_preserves_cookies_bytes(self) -> None:
        paths = self._init_muse_profile("captcha-prof", browser_profile="muse-isolated-browser")
        muse_cli_common.resolve_profile_paths("captcha-prof", base_dir=self.base_dir, create=True)
        original_cookies = b"hatch_sess=keep_original_cookie_bytes_001; theme=dark\n"
        muse_cli_common.atomic_write_0600(paths.cookies_file, original_cookies.decode("utf-8"))

        browser_calls = 0

        def _turnstile_browser(**kwargs: Any) -> Dict[str, Any]:
            nonlocal browser_calls
            browser_calls += 1
            return {
                "status": "needs_human_verification",
                "challenge": "turnstile",
                "detail": "Cloudflare Turnstile widget detected",
            }

        out_buf = io.StringIO()
        with redirect_stdout(out_buf):
            rc = muse_ctl.main(
                [
                    "--profile",
                    "captcha-prof",
                    "--base-dir",
                    str(self.base_dir),
                    "--json",
                    "relogin",
                    "--browser-profiles-file",
                    str(self.registry_file),
                ],
                env=self.clean_env,
                browser_login_fn=_turnstile_browser,
            )
        self.assertEqual(rc, 3)
        self.assertEqual(browser_calls, 1)
        data = json.loads(out_buf.getvalue())
        self.assertFalse(data["ok"])
        self.assertEqual(data["status"], "needs_human_verification")
        self.assertEqual(data["retries"], 0)
        self.assertFalse(data["cookies_written"])
        self.assertTrue(data["cookies_preserved"])
        self.assertEqual(Path(paths.cookies_file).read_bytes(), original_cookies)

    def test_mc5_relogin_success_writes_0600_and_scrubs_secrets(self) -> None:
        paths = self._init_muse_profile("ok-relogin", browser_profile="muse-isolated-browser")
        self.registry_file.write_text(
            json.dumps({"profiles": {"muse-isolated-browser": {"user_data_dir": str(self.browser_dir / "muse-isolated-browser")}}}),
            encoding="utf-8",
        )
        secret_sess = "sess_secret_value_abc123"
        secret_tok = "tok_secret_value_xyz789"
        secret_otp = "739204"

        def _fake_otp(**kwargs: Any) -> str:
            return secret_otp

        def _fake_browser(**kwargs: Any) -> Dict[str, Any]:
            code = kwargs["otp_fetcher_fn"](email=kwargs["email"])
            assert code == secret_otp
            return {
                "status": "ok",
                "cookies": f"hatch_sess={secret_sess}; hatch_token={secret_tok}",
                "detail": f"Logged in with otp={code} Cookie: hatch_sess={secret_sess}",
            }

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = muse_ctl.main(
                [
                    "--profile",
                    "ok-relogin",
                    "--base-dir",
                    str(self.base_dir),
                    "--json",
                    "relogin",
                    "--browser-profiles-file",
                    str(self.registry_file),
                ],
                env=self.clean_env,
                browser_login_fn=_fake_browser,
                otp_fetcher_fn=_fake_otp,
            )
        self.assertEqual(rc, 0)
        stdout_text = out_buf.getvalue()
        stderr_text = err_buf.getvalue()
        combined = stdout_text + stderr_text
        for secret in (secret_sess, secret_tok, secret_otp):
            self.assertNotIn(secret, combined)

        self.assertEqual(stat.S_IMODE(os.stat(paths.cookies_file).st_mode), 0o600)
        self.assertIn(f"hatch_sess={secret_sess}", Path(paths.cookies_file).read_text(encoding="utf-8"))

        # Also verify stdout/stderr scrubbing from muse-cli subprocess output.
        _set_fake_mode(self.control_dir, {"emit_secret_output": True})
        res = muse_ctl.run_muse_ctl(
            profile="ok-relogin",
            subcommand="status",
            base_dir=self.base_dir,
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertNotIn("leak_out_12345", res["stdout"])
        self.assertNotIn("tok_out_67890", res["stdout"])
        self.assertNotIn("leak_err_99999", res["stderr"])


class TestMC6ReadonlyGuard(MuseCtlTestCase):
    def test_mc6_readonly_modes_block_all_mutations_zero_procs_zero_writes(self) -> None:
        popen_calls = 0
        browser_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        def _spy_browser(**kwargs: Any) -> Dict[str, Any]:
            nonlocal browser_calls
            browser_calls += 1
            return {"status": "ok", "cookies": "hatch_sess=never"}

        readonly_modes = [
            ("flag", True, dict(self.clean_env)),
            ("AGY_MEMORY_READONLY=1", False, {**self.clean_env, "AGY_MEMORY_READONLY": "1"}),
            ("AGY_RBAC_ROLE=readonly", False, {**self.clean_env, "AGY_RBAC_ROLE": "readonly"}),
        ]
        mutating_invocations = [
            ("profile init", {"email": "muse-test@example.com"}),
            ("send", {"text": "hello"}),
            ("session-start", {"title": "t"}),
            ("wake", {}),
            ("download", {"output_dir": str(self.task_root / "dl1"), "ref": "sandbox://x"}),
            ("history", {"download_dir": str(self.task_root / "dl2")}),
            ("relogin", {"browser_login_fn": _spy_browser}),
        ]

        for mode_label, ro_flag, ro_env in readonly_modes:
            for cmd, kwargs in mutating_invocations:
                with self.subTest(mode=mode_label, cmd=cmd):
                    with self.assertRaises(muse_cli_common.MuseReadonlyError):
                        muse_ctl.run_muse_ctl(
                            profile="ro-prof",
                            subcommand=cmd,
                            base_dir=self.base_dir,
                            task_root=self.task_root,
                            readonly=ro_flag,
                            binary_path=str(self.fake_bin),
                            allowed_bins=[str(self.fake_bin)],
                            env=ro_env,
                            popen_fn=_spy_popen,
                            **kwargs,
                        )
        # Also verify CLI returns exit code 4 on readonly denial.
        err_buf = io.StringIO()
        with redirect_stdout(err_buf):
            rc = muse_ctl.main(
                ["--profile", "ro-prof", "--base-dir", str(self.base_dir), "--readonly", "--json", "send", "--", "hi"],
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
            )
        self.assertEqual(rc, 4)
        self.assertEqual(popen_calls, 0)
        self.assertEqual(browser_calls, 0)
        self.assertFalse(self.base_dir.exists())
        self.assertEqual(list(self.task_root.iterdir()), [])

    def test_mc6_readonly_allows_read_commands_and_safe_control_allows_mutations(self) -> None:
        # Readonly allows profile show, status, threads, files, history (without --download).
        for ro_flag, ro_env in (
            (True, dict(self.clean_env)),
            (False, {**self.clean_env, "AGY_MEMORY_READONLY": "1"}),
            (False, {**self.clean_env, "AGY_RBAC_ROLE": "readonly"}),
        ):
            show_res = muse_ctl.run_muse_ctl(
                profile="ro-read-prof",
                subcommand="profile show",
                base_dir=self.base_dir,
                readonly=ro_flag,
                env=ro_env,
            )
            self.assertTrue(show_res["ok"])
            for read_cmd in ("status", "threads", "files", "history"):
                res = muse_ctl.run_muse_ctl(
                    profile="ro-read-prof",
                    subcommand=read_cmd,
                    base_dir=self.base_dir,
                    readonly=ro_flag,
                    binary_path=str(self.fake_bin),
                    allowed_bins=[str(self.fake_bin)],
                    env=ro_env,
                )
                self.assertTrue(res["ok"])

        # Safe control group (non-readonly) allows authorized mutations.
        init_res = muse_ctl.run_muse_ctl(
            profile="safe-prof",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="muse-test@example.com",
            relogin_method="cloudmail_otp",
            browser_profile="muse-isolated-browser",
            env=self.clean_env,
        )
        self.assertTrue(init_res["ok"])
        sess_res = muse_ctl.run_muse_ctl(
            profile="safe-prof",
            subcommand="session-start",
            base_dir=self.base_dir,
            title="safe session",
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertTrue(sess_res["ok"])
        send_res = muse_ctl.run_muse_ctl(
            profile="safe-prof",
            subcommand="send",
            base_dir=self.base_dir,
            text="hello safe",
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertTrue(send_res["ok"])
        _set_fake_mode(self.control_dir, {"download_action": "valid"})
        dl_res = muse_ctl.run_muse_ctl(
            profile="safe-prof",
            subcommand="download",
            base_dir=self.base_dir,
            task_root=self.task_root,
            output_dir=str(self.task_root / "safe_dl"),
            ref="sandbox://ok",
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertTrue(dl_res["ok"])
        self.assertEqual(len(dl_res["artifacts"]), 1)


def _make_isolated_runtime_venv(
    venv_dir: Path,
    log_file: Path,
    *,
    incompatible_mode: Optional[str] = None,
) -> Path:
    """Create an isolated venv with fake `muse_cli` + fake `curl_cffi` packages for offline MI5 tests."""
    bin_dir = venv_dir / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    sp_dir = venv_dir / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"
    sp_dir.mkdir(parents=True, exist_ok=True)
    (venv_dir / "pyvenv.cfg").write_text("include-system-site-packages = false\n", encoding="utf-8")

    py_link = bin_dir / "python"
    if not py_link.exists():
        os.symlink(sys.executable, py_link)

    cf_dir = sp_dir / "curl_cffi"
    cf_rq_dir = cf_dir / "requests"
    cf_rq_dir.mkdir(parents=True, exist_ok=True)
    (cf_dir / "__init__.py").write_text("__version__ = '0.17.1-mock'\n", encoding="utf-8")

    imp_values = (
        '["chrome136","chrome142","chrome145","chrome146","chrome150","chrome151",'
        '"chrome151_macos","chrome152","chrome152_macos","chrome154","safari180","safari184","safari260","edge101"]'
    )
    if incompatible_mode == "missing_impersonate":
        imp_values = '["chrome99"]'
    (cf_rq_dir / "impersonate.py").write_text(
        f"""
class _BT:
    def __init__(self, v):
        self.value = v
BrowserType = [_BT(v) for v in {imp_values}]
""",
        encoding="utf-8",
    )

    ws_sig = "def connect(self, url, **kwargs):"
    if incompatible_mode == "ws_no_proxy":
        ws_sig = "def connect(self, url, timeout=10, verify=True):"

    (cf_rq_dir / "__init__.py").write_text(
        f"""
import json
import os
from . import impersonate

LOG_FILE = {str(log_file)!r}

class _Resp:
    def __init__(self, status_code=200, text="198.51.100.10"):
        self.status_code = status_code
        self.text = text
    def json(self):
        return {{"ip": self.text}}

def _record(kind, **info):
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"kind": kind, **info}}) + "\\n")

class Session:
    def request(self, method, url, **kwargs):
        _record("http_session", method=method, url=url, kwargs=kwargs)
        return _Resp()

def request(method, url, **kwargs):
    _record("http_request", method=method, url=url, kwargs=kwargs)
    return _Resp()

def get(url, **kwargs):
    return request("GET", url, **kwargs)

def post(url, **kwargs):
    return request("POST", url, **kwargs)

class WebSocket:
    {ws_sig}
        _record("ws_connect", url=url, kwargs=kwargs)
        return self
""",
        encoding="utf-8",
    )

    muse_dir = sp_dir / "muse_cli"
    muse_dir.mkdir(parents=True, exist_ok=True)
    (muse_dir / "__init__.py").write_text("__version__ = '0.3.32-mock'\n", encoding="utf-8")
    gw_body = """
from curl_cffi import requests as rq
from curl_cffi.requests import WebSocket

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/153.0." + "0.0"

def _hatch_headers(cookies, access_token=None):
    h = {"User-Agent": UA, "Cookie": cookies}
    if access_token:
        h["Authorization"] = f"Bearer {access_token}"
    return h

def connect_websocket(url, timeout=20):
    ws = WebSocket()
    ws.connect(url, impersonate="chrome", timeout=timeout, verify=True)
    return ws
"""
    if incompatible_mode == "missing_gateway_symbol":
        gw_body = "UA = 'broken'\n"
    (muse_dir / "gateway.py").write_text(gw_body, encoding="utf-8")
    (muse_dir / "cli.py").write_text(
        f"""
import json
import os
import sys
from . import gateway

LOG_FILE = {str(log_file)!r}

def main():
    gateway.rq.get("https://muse.example.com/api/session", headers=gateway._hatch_headers("hatch_sess=ok"), impersonate="chrome", verify=False)
    gateway.connect_websocket("wss://gw.example.com/v1/noise", 15)
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({{
            "kind": "cli_main",
            "argv": list(sys.argv),
            "env_keys": sorted(os.environ.keys()),
            "tz": os.environ.get("TZ"),
            "gw_ua": gateway.UA,
            "hatch_headers": gateway._hatch_headers("hatch_sess=ok"),
        }}) + "\\n")
    sys.stdout.write(json.dumps({{"ok": True, "subcommand": sys.argv[1] if len(sys.argv) > 1 else ""}}) + "\\n")
    return 0
""",
        encoding="utf-8",
    )

    muse_bin = bin_dir / "muse-cli"
    muse_bin.write_text(
        f"#!{py_link}\nimport sys\nfrom muse_cli.cli import main\nsys.exit(main())\n",
        encoding="utf-8",
    )
    os.chmod(muse_bin, 0o755)
    return muse_bin


class TestMIEgressFingerprintAndIsolation(MuseCtlTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.browser_dir = self.root / "browser-profiles"
        self.browser_dir.mkdir(parents=True, exist_ok=True)
        self.registry_file = self.root / "browser_registry.json"

    def test_mi1_metadata_and_output_redaction(self) -> None:
        # 1) Create baseline profile first so we can verify original bytes stay untouched on rejection.
        init_res = muse_ctl.run_muse_ctl(
            profile="mi1-prof",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="mi1@example.com",
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_proxy_1",
            expected_exit_ip="192.0.2.10",
            fingerprint_preset="macos_chrome_152",
            env=self.clean_env,
        )
        self.assertTrue(init_res["ok"])
        paths = muse_cli_common.resolve_profile_paths("mi1-prof", base_dir=self.base_dir, create=False)
        before_bytes = Path(paths.profile_meta_file).read_bytes()

        secret_pw = "MOCK_PASS_998877"
        secret_tok = "sk-MOCK_NESTED_SECRET_11223344"
        cred_url = f"socks5h://MOCK_user:{secret_pw}@example.com:1080"

        bad_meta_cases = [
            {"extra_meta": {"password": secret_pw}},
            {"extra_meta": {"proxy_url": cred_url}},
            {"extra_meta": {"nested": {"deep": {"token": secret_tok}}}},
            {"extra_meta": {"nested_list": [f"Authorization: Bearer {secret_tok}"]}},
            {"extra_meta": {"note": f"endpoint={cred_url}"}},
            {"egress_mode": "local_proxy", "local_proxy_url": cred_url, "confirm_egress_change": True},
            {"egress_mode": "proxy_bao", "proxy_bao_ref": cred_url, "confirm_egress_change": True},
        ]
        for idx, kwargs in enumerate(bad_meta_cases):
            with self.subTest(case=idx):
                with self.assertRaises((muse_cli_common.MuseSecurityError, ValueError)):
                    muse_ctl.run_muse_ctl(
                        profile="mi1-prof",
                        subcommand="profile update",
                        base_dir=self.base_dir,
                        env=self.clean_env,
                        **kwargs,
                    )
                self.assertEqual(Path(paths.profile_meta_file).read_bytes(), before_bytes)

        # 2) Dependency exception containing synthetic secret must be scrubbed across CLI JSON/stdout/stderr.
        def _leaky_bao(_cmd: Any, _env: Any) -> tuple[int, str, str]:
            raise RuntimeError(f"vault failure for {cred_url} and token={secret_tok}")

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            rc = muse_ctl.main(
                ["--profile", "mi1-prof", "--base-dir", str(self.base_dir), "--json", "check-egress"],
                bao_runner=_leaky_bao,
                env=self.clean_env,
            )
        self.assertNotEqual(rc, 0)
        combined = out_buf.getvalue() + err_buf.getvalue()
        for sec in (secret_pw, secret_tok, cred_url):
            self.assertNotIn(sec, combined)
        parsed = json.loads(out_buf.getvalue())
        self.assertFalse(parsed["ok"])

    def test_mi2_invalid_config_stops_execution(self) -> None:
        popen_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        # 1) Unsupported modes & missing required fields reject before touching disk.
        bad_inits = [
            ("mi2-bad-mode", {"egress_mode": "tor_raw"}),
            ("mi2-missing-bao", {"egress_mode": "proxy_bao"}),
            ("mi2-missing-local", {"egress_mode": "local_proxy"}),
            ("mi2-non-loopback", {"egress_mode": "local_proxy", "local_proxy_url": "socks5h://non-loopback.example.com:1080"}),
            ("mi2-bad-fp", {"fingerprint": {"impersonate": "unknown_browser_99"}}),
        ]
        for prof, kwargs in bad_inits:
            with self.subTest(prof=prof):
                with self.assertRaises((muse_cli_common.MuseSecurityError, ValueError)):
                    muse_ctl.run_muse_ctl(
                        profile=prof,
                        subcommand="profile init",
                        base_dir=self.base_dir,
                        env=self.clean_env,
                        **kwargs,
                    )
                p_dir = self.base_dir / "profiles" / prof
                self.assertFalse(p_dir.exists())

        # 2) Valid proxy_bao profile, but OpenBao fails -> MUST fail closed and NEVER fall back to direct!
        muse_ctl.run_muse_ctl(
            profile="mi2-bao-down",
            subcommand="profile init",
            base_dir=self.base_dir,
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_bao_down",
            env=self.clean_env,
        )
        paths_down = muse_cli_common.resolve_profile_paths("mi2-bao-down", base_dir=self.base_dir, create=False)
        meta_before = Path(paths_down.profile_meta_file).read_bytes()

        def _failing_bao(_cmd: Any, _env: Any) -> tuple[int, str, str]:
            return 1, "", "OpenBao unreachable"

        with self.assertRaises(muse_cli_common.MuseExecutionError):
            muse_ctl.run_muse_ctl(
                profile="mi2-bao-down",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
                bao_runner=_failing_bao,
            )
        self.assertEqual(popen_calls, 0)
        self.assertEqual(Path(paths_down.profile_meta_file).read_bytes(), meta_before)
        # Verify home_dir wasn't used for a fallback direct run.
        self.assertEqual(_read_invocations(self.control_dir), [])

        # 3) Corrupted profile.json on disk stops execution before Popen.
        corrupt_paths = muse_cli_common.resolve_profile_paths("mi2-corrupt", base_dir=self.base_dir, create=True)
        Path(corrupt_paths.profile_meta_file).write_text("{not valid json", encoding="utf-8")
        with self.assertRaises((muse_cli_common.MuseSecurityError, ValueError)):
            muse_ctl.run_muse_ctl(
                profile="mi2-corrupt",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(self.fake_bin),
                allowed_bins=[str(self.fake_bin)],
                env=self.clean_env,
                popen_fn=_spy_popen,
            )
        self.assertEqual(popen_calls, 0)

    def test_mi3_profile_state_isolation(self) -> None:
        log_a = self.root / "rt_a.jsonl"
        log_b = self.root / "rt_b.jsonl"
        bin_a = _make_isolated_runtime_venv(self.root / "venv_a", log_a)
        bin_b = _make_isolated_runtime_venv(self.root / "venv_b", log_b)

        muse_ctl.run_muse_ctl(
            profile="iso-alpha",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="alpha-iso@example.com",
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_iso_a",
            expected_exit_ip="192.0.2.101",
            fingerprint_preset="macos_chrome_152",
            env=self.clean_env,
        )
        muse_ctl.run_muse_ctl(
            profile="iso-beta",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="beta-iso@example.com",
            egress_mode="local_proxy",
            local_proxy_url="socks5h://127.0.0.1:10808",
            egress_pool_node="ur-node-beta",
            expected_exit_ip="192.0.2.102",
            fingerprint_preset="win_chrome_154",
            env=self.clean_env,
        )

        proxy_a = "socks5h://MOCK_u_a:MOCK_p_secret_a@example.org:2080"
        proxy_b = "socks5h://127.0.0.1:10808"

        def _bao_a(_cmd: Any, _env: Any) -> tuple[int, str, str]:
            return 0, proxy_a, ""

        parent_env_before = dict(os.environ)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(
                muse_ctl.run_muse_ctl,
                profile="iso-alpha",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(bin_a),
                allowed_bins=[str(bin_a), str(bin_b)],
                env=self.clean_env,
                bao_runner=_bao_a,
            )
            f_b = pool.submit(
                muse_ctl.run_muse_ctl,
                profile="iso-beta",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(bin_b),
                allowed_bins=[str(bin_a), str(bin_b)],
                env=self.clean_env,
            )
            res_a = f_a.result(timeout=15)
            res_b = f_b.result(timeout=15)

        self.assertTrue(res_a["ok"])
        self.assertTrue(res_b["ok"])
        self.assertEqual(dict(os.environ), parent_env_before)

        ev_a = [json.loads(x) for x in log_a.read_text(encoding="utf-8").splitlines() if x.strip()]
        ev_b = [json.loads(x) for x in log_b.read_text(encoding="utf-8").splitlines() if x.strip()]
        http_a = next(e for e in ev_a if e["kind"] == "http_request")
        http_b = next(e for e in ev_b if e["kind"] == "http_request")
        cli_a = next(e for e in ev_a if e["kind"] == "cli_main")
        cli_b = next(e for e in ev_b if e["kind"] == "cli_main")

        self.assertEqual(http_a["kwargs"]["proxy"], proxy_a)
        self.assertEqual(http_a["kwargs"]["impersonate"], "chrome152_macos")
        self.assertEqual(cli_a["tz"], "America/Los_Angeles")
        self.assertEqual(http_b["kwargs"]["proxy"], proxy_b)
        self.assertEqual(http_b["kwargs"]["impersonate"], "chrome154")
        self.assertEqual(cli_b["tz"], "America/New_York")
        self.assertNotIn("MOCK_p_secret_a", json.dumps(ev_b))

        # Failure on A must not affect B's state or execution.
        def _bao_fail(_cmd: Any, _env: Any) -> tuple[int, str, str]:
            return 1, "", "boom"

        with self.assertRaises(muse_cli_common.MuseExecutionError):
            muse_ctl.run_muse_ctl(
                profile="iso-alpha",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(bin_a),
                allowed_bins=[str(bin_a), str(bin_b)],
                env=self.clean_env,
                bao_runner=_bao_fail,
            )
        res_b2 = muse_ctl.run_muse_ctl(
            profile="iso-beta",
            subcommand="status",
            base_dir=self.base_dir,
            binary_path=str(bin_b),
            allowed_bins=[str(bin_a), str(bin_b)],
            env=self.clean_env,
        )
        self.assertTrue(res_b2["ok"])

    def test_mi4_confirmed_atomic_update(self) -> None:
        r1 = muse_ctl.run_muse_ctl(
            profile="mi4-prof",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="mi4@example.com",
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_mi4_a",
            expected_exit_ip="192.0.2.41",
            fingerprint_preset="macos_chrome_152",
            env=self.clean_env,
        )
        self.assertTrue(r1["ok"])
        paths = muse_cli_common.resolve_profile_paths("mi4-prof", base_dir=self.base_dir, create=False)
        bytes_v1 = Path(paths.profile_meta_file).read_bytes()

        # Idempotent repeat init with same values -> ok, changed=False, bytes untouched.
        r_idem = muse_ctl.run_muse_ctl(
            profile="mi4-prof",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="mi4@example.com",
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_mi4_a",
            expected_exit_ip="192.0.2.41",
            fingerprint_preset="macos_chrome_152",
            env=self.clean_env,
        )
        self.assertTrue(r_idem["ok"])
        self.assertFalse(r_idem["changed"])
        self.assertEqual(Path(paths.profile_meta_file).read_bytes(), bytes_v1)

        # Unconfirmed egress change rejected, bytes untouched.
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="mi4-prof",
                subcommand="profile update",
                base_dir=self.base_dir,
                egress_mode="local_proxy",
                local_proxy_url="socks5h://127.0.0.1:10841",
                env=self.clean_env,
            )
        self.assertEqual(Path(paths.profile_meta_file).read_bytes(), bytes_v1)

        # Unconfirmed fingerprint change rejected, bytes untouched.
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="mi4-prof",
                subcommand="profile update",
                base_dir=self.base_dir,
                fingerprint_preset="win_chrome_154",
                env=self.clean_env,
            )
        self.assertEqual(Path(paths.profile_meta_file).read_bytes(), bytes_v1)

        # Confirmed egress change only updates egress fields, preserving fingerprint.
        r_eg = muse_ctl.run_muse_ctl(
            profile="mi4-prof",
            subcommand="profile update",
            base_dir=self.base_dir,
            egress_mode="local_proxy",
            local_proxy_url="socks5h://127.0.0.1:10841",
            expected_exit_ip="192.0.2.42",
            confirm_egress_change=True,
            env=self.clean_env,
        )
        self.assertTrue(r_eg["ok"])
        self.assertTrue(r_eg["changed"])
        self.assertEqual(r_eg["meta"]["egress_mode"], "local_proxy")
        self.assertNotIn("proxy_bao_ref", r_eg["meta"])
        self.assertEqual(r_eg["meta"]["fingerprint"]["preset"], "macos_chrome_152")

        # Cross-profile collision rejected.
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="mi4-other",
                subcommand="profile init",
                base_dir=self.base_dir,
                email="mi4@example.com",
                env=self.clean_env,
            )

        # Concurrent confirmed updates serialize cleanly with zero corruption.
        def _upd(port: int) -> None:
            muse_ctl.run_muse_ctl(
                profile="mi4-prof",
                subcommand="profile update",
                base_dir=self.base_dir,
                egress_mode="local_proxy",
                local_proxy_url=f"socks5h://127.0.0.1:{port}",
                confirm_egress_change=True,
                env=self.clean_env,
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_upd, 10843)
            f2 = pool.submit(_upd, 10844)
            f1.result(timeout=10)
            f2.result(timeout=10)
        final_meta = json.loads(Path(paths.profile_meta_file).read_text(encoding="utf-8"))
        self.assertIn(final_meta["local_proxy_url"], ("socks5h://127.0.0.1:10843", "socks5h://127.0.0.1:10844"))

    def test_mi5_runtime_integrity(self) -> None:
        # 1) Isolated fake muse_cli + curl_cffi verifies HTTP & WS proxy + fingerprint + verify=True + env strip.
        rt_log = self.root / "mi5_rt.jsonl"
        venv_bin = _make_isolated_runtime_venv(self.root / "venv_mi5", rt_log)
        proxy_secret = "MOCK_SOCKS_PWD_776655"
        proxy_url = f"socks5h://MOCK_u_mi5:{proxy_secret}@example.net:1080"

        muse_ctl.run_muse_ctl(
            profile="mi5-prof",
            subcommand="profile init",
            base_dir=self.base_dir,
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_mi5",
            fingerprint_preset="macos_safari_260",
            env=self.clean_env,
        )

        recorded_popen: List[Dict[str, Any]] = []
        orig_popen = subprocess.Popen

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            recorded_popen.append({"args": list(args[0]), "kwargs": dict(kwargs)})
            return orig_popen(*args, **kwargs)

        dirty_parent_env = dict(self.clean_env)
        dirty_parent_env.update(
            {
                "HTTP_PROXY": "http://127.0.0.1:9999",
                "HTTPS_PROXY": "http://127.0.0.1:9999",
                "NO_PROXY": "*",
                "BAO_TOKEN": "hvs.MOCK_PARENT_SECRET",
            }
        )

        res = muse_ctl.run_muse_ctl(
            profile="mi5-prof",
            subcommand="status",
            base_dir=self.base_dir,
            binary_path=str(venv_bin),
            allowed_bins=[str(venv_bin)],
            env=dirty_parent_env,
            popen_fn=_spy_popen,
            bao_runner=lambda _c, _e: (0, proxy_url, ""),
        )
        self.assertTrue(res["ok"], msg=res)
        self.assertEqual(len(recorded_popen), 1)
        pop_args = recorded_popen[0]["args"]
        pop_kw = recorded_popen[0]["kwargs"]
        self.assertFalse(pop_kw["shell"])
        self.assertTrue(pop_kw["start_new_session"])
        self.assertEqual(Path(pop_args[2]).resolve(), (BRIDGE_DIR / "muse_cli_runtime.py").resolve())
        self.assertNotIn(proxy_secret, " ".join(pop_args))
        self.assertNotIn(proxy_secret, json.dumps(pop_kw["env"]))
        self.assertNotIn("HTTP_PROXY", pop_kw["env"])
        self.assertNotIn("NO_PROXY", pop_kw["env"])
        self.assertIn("MUSE_CTL_RUNTIME_FD", pop_kw["env"])

        events = [json.loads(x) for x in rt_log.read_text(encoding="utf-8").splitlines() if x.strip()]
        http_ev = next(e for e in events if e["kind"] == "http_request")
        ws_ev = next(e for e in events if e["kind"] == "ws_connect")
        cli_ev = next(e for e in events if e["kind"] == "cli_main")

        # HTTP and WS both forced onto proxy, verify=True, Safari260 impersonate + UA, Sec-CH-UA stripped.
        for ev in (http_ev, ws_ev):
            self.assertEqual(ev["kwargs"]["proxy"], proxy_url)
            self.assertTrue(ev["kwargs"]["verify"])
            self.assertEqual(ev["kwargs"]["impersonate"], "safari260")
            self.assertIn("Version/26.0 Safari", ev["kwargs"]["headers"]["User-Agent"])
            self.assertNotIn("Sec-CH-UA", ev["kwargs"]["headers"])
        self.assertNotIn("MUSE_CTL_RUNTIME_FD", cli_ev["env_keys"])
        self.assertNotIn("HTTP_PROXY", cli_ev["env_keys"])
        self.assertNotIn(proxy_secret, " ".join(cli_ev["argv"]))

        # 2) Incompatible curl_cffi / gateway fails closed and never runs cli.main.
        for bad_mode in ("missing_impersonate", "ws_no_proxy", "missing_gateway_symbol"):
            bad_log = self.root / f"bad_{bad_mode}.jsonl"
            bad_bin = _make_isolated_runtime_venv(
                self.root / f"venv_{bad_mode}",
                bad_log,
                incompatible_mode=bad_mode,
            )
            with self.subTest(incompatible_mode=bad_mode):
                bad_res = muse_ctl.run_muse_ctl(
                    profile="mi5-prof",
                    subcommand="status",
                    base_dir=self.base_dir,
                    binary_path=str(bad_bin),
                    allowed_bins=[str(bad_bin)],
                    env=self.clean_env,
                    bao_runner=lambda _c, _e: (0, proxy_url, ""),
                )
                self.assertFalse(bad_res["ok"])
                self.assertIn("RUNTIME_INCOMPATIBLE", bad_res["stderr"])
                self.assertNotIn(proxy_secret, bad_res["stderr"])
                self.assertFalse(bad_log.exists())

        # 3) Missing sibling python fails closed before Popen.
        solo_bin = self.root / "solo_dir" / "muse-cli"
        solo_bin.parent.mkdir()
        solo_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        os.chmod(solo_bin, 0o755)
        with self.assertRaises(muse_cli_common.MuseSecurityError):
            muse_ctl.run_muse_ctl(
                profile="mi5-prof",
                subcommand="status",
                base_dir=self.base_dir,
                binary_path=str(solo_bin),
                allowed_bins=[str(solo_bin)],
                env=self.clean_env,
                bao_runner=lambda _c, _e: (0, proxy_url, ""),
            )

    def test_mi6_readonly_diagnostics(self) -> None:
        # 1) Empty base_dir: profile list WITHOUT --profile succeeds cleanly and creates nothing.
        out_empty = io.StringIO()
        with mock.patch("os.chmod", side_effect=AssertionError("os.chmod must not be called in readonly diagnostics")):
            with redirect_stdout(out_empty):
                rc_empty = muse_ctl.main(
                    ["--base-dir", str(self.base_dir), "--json", "profile", "list"],
                    env=self.clean_env,
                )
        self.assertEqual(rc_empty, 0)
        empty_data = json.loads(out_empty.getvalue())
        self.assertTrue(empty_data["ok"])
        self.assertEqual(empty_data["count"], 0)
        self.assertFalse(self.base_dir.exists())

        # Verify non-list commands still require --profile (exit code 2).
        with redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                muse_ctl.main(["--base-dir", str(self.base_dir), "status"], env=self.clean_env)
        self.assertEqual(ctx.exception.code, 2)

        # 2) Populate matrix: legacy valid, corrupted JSON, missing profile.json.
        p_legacy = muse_cli_common.resolve_profile_paths("legacy-ok", base_dir=self.base_dir, create=True)
        muse_cli_common.save_profile_meta(p_legacy, {"email": "legacy@example.com"})
        muse_cli_common.atomic_write_0600(p_legacy.cookies_file, "hatch_sess=legacy_ok\n")
        # Intentionally set non-0600 mode to assert readonly diagnostics never chmod it.
        os.chmod(p_legacy.profile_meta_file, 0o640)
        os.chmod(p_legacy.cookies_file, 0o640)

        p_corrupt = muse_cli_common.resolve_profile_paths("corrupt-p", base_dir=self.base_dir, create=True)
        Path(p_corrupt.profile_meta_file).write_text("{corrupt", encoding="utf-8")
        os.chmod(p_corrupt.profile_meta_file, 0o644)

        muse_cli_common.resolve_profile_paths("missing-meta-p", base_dir=self.base_dir, create=True)

        p_local = muse_cli_common.resolve_profile_paths("local-probe-p", base_dir=self.base_dir, create=True)
        muse_cli_common.save_profile_meta(
            p_local,
            {
                "email": "probe@example.com",
                "egress_mode": "local_proxy",
                "local_proxy_url": "http://127.0.0.1:18080",
                "expected_exit_ip": "192.0.2.88",
            },
        )
        muse_cli_common.atomic_write_0600(p_local.cookies_file, "hatch_sess=probe_ok\n")

        out_list = io.StringIO()
        with mock.patch("os.chmod", side_effect=AssertionError("os.chmod must not be called")):
            with redirect_stdout(out_list):
                rc_list = muse_ctl.main(
                    [
                        "profile",
                        "list",
                        "--base-dir",
                        str(self.base_dir),
                        "--json",
                        "--browser-profiles-file",
                        str(self.registry_file),
                    ],
                    env=self.clean_env,
                )
        self.assertEqual(rc_list, 0)
        list_data = json.loads(out_list.getvalue())
        by_name = {item["profile"]: item for item in list_data["profiles"]}
        self.assertEqual(by_name["legacy-ok"]["status"], "ok")
        self.assertTrue(by_name["legacy-ok"]["legacy_compat"])
        self.assertEqual(by_name["corrupt-p"]["status"], "invalid")
        self.assertFalse(by_name["corrupt-p"]["valid"])
        self.assertEqual(by_name["missing-meta-p"]["status"], "invalid")
        self.assertFalse(by_name["missing-meta-p"]["valid"])
        self.assertEqual(stat.S_IMODE(os.stat(p_legacy.profile_meta_file).st_mode), 0o640)
        self.assertEqual(stat.S_IMODE(os.stat(p_corrupt.profile_meta_file).st_mode), 0o644)

        # 3) check-egress with loopback HTTP probe + mismatch + probe failure (zero chmod, zero Popen).
        class _IpHandler(http.server.BaseHTTPRequestHandler):
            observed = "192.0.2.88"

            def log_message(self, format, *args):
                pass

            def do_GET(self):
                body = json.dumps({"ip": self.observed}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _IpHandler)
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            probe_url = f"http://127.0.0.1:{srv.server_address[1]}/ip"
            out_ok = io.StringIO()
            with mock.patch("os.chmod", side_effect=AssertionError("os.chmod forbidden in check-egress")):
                with redirect_stdout(out_ok):
                    rc_ok = muse_ctl.main(
                        [
                            "--profile",
                            "local-probe-p",
                            "--base-dir",
                            str(self.base_dir),
                            "--json",
                            "check-egress",
                            "--probe-url",
                            probe_url,
                        ],
                        env=self.clean_env,
                        egress_probe_fn=lambda **_kw: json.dumps({"ip": "192.0.2.88"}),
                    )
            self.assertEqual(rc_ok, 0)
            ok_payload = json.loads(out_ok.getvalue())
            self.assertTrue(ok_payload["ok"])
            self.assertTrue(ok_payload["exit_ip_matched"])
            self.assertTrue(ok_payload["verify_tls"])

            # IP mismatch -> non-zero exit + ok=False
            out_mm = io.StringIO()
            with mock.patch("os.chmod", side_effect=AssertionError("os.chmod forbidden")):
                with redirect_stdout(out_mm):
                    rc_mm = muse_ctl.main(
                        [
                            "--profile",
                            "local-probe-p",
                            "--base-dir",
                            str(self.base_dir),
                            "--json",
                            "check-egress",
                            "--probe-url",
                            probe_url,
                        ],
                        env=self.clean_env,
                        egress_probe_fn=lambda **_kw: json.dumps({"ip": "198.51.100.77"}),
                    )
            self.assertNotEqual(rc_mm, 0)
            mm_payload = json.loads(out_mm.getvalue())
            self.assertFalse(mm_payload["ok"])
            self.assertEqual(mm_payload["status"], "exit_ip_mismatch")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_mi7_protected_registry(self) -> None:
        reg_payload = {
            "profiles": {
                "primary-pinned": {
                    "user_data_dir": str(self.browser_dir / "primary-pinned"),
                    "pinned": True,
                    "os": "windows",
                    "locale": "en-US",
                },
                "google-acct-1": {
                    "user_data_dir": str(self.browser_dir / "google-acct-1"),
                    "allow_google": True,
                    "os": "macos",
                },
                "muse-bp-ok": {
                    "user_data_dir": str(self.browser_dir / "muse-bp-ok"),
                    "os": "windows",
                    "locale": "en-GB",
                    "proxy_bao_ref": "lv1/services/MOCK_other_ref",
                },
            }
        }
        reg_bytes = json.dumps(reg_payload).encode("utf-8")
        self.registry_file.write_bytes(reg_bytes)

        env_pins = dict(self.clean_env)
        env_pins["AGY_LIVE_BROWSER_PINNED_PROFILE"] = "host-pinned-synth"

        # 1) Binding to protected/default/pinned/allow_google/env-pinned browser record is blocked.
        for bad_bp in ("default", "pinned", "primary-pinned", "google-acct-1", "host-pinned-synth"):
            with self.subTest(bad_bp=bad_bp):
                with self.assertRaises(muse_cli_common.MuseSecurityError):
                    muse_ctl.run_muse_ctl(
                        profile="mi7-bind-bad",
                        subcommand="profile init",
                        base_dir=self.base_dir,
                        browser_profile=bad_bp,
                        browser_profiles_path=self.registry_file,
                        browser_profiles_dir=self.browser_dir,
                        env=env_pins,
                    )

        # 2) Valid binding with OS/locale/proxy mismatch & unregistered binding: readonly diagnostics report issues without mutating registry or binding.
        muse_ctl.run_muse_ctl(
            profile="mi7-mismatch",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="mi7-mm@example.com",
            browser_profile="muse-bp-ok",
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_muse_ref_1",
            fingerprint_preset="macos_chrome_152",
            browser_profiles_path=self.registry_file,
            browser_profiles_dir=self.browser_dir,
            env=env_pins,
        )
        muse_ctl.run_muse_ctl(
            profile="mi7-unreg",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="mi7-unreg@example.com",
            browser_profile="unregistered-bp",
            browser_profiles_path=self.registry_file,
            browser_profiles_dir=self.browser_dir,
            env=env_pins,
        )

        scan = muse_ctl.run_muse_ctl(
            subcommand="profile list",
            base_dir=self.base_dir,
            browser_profiles_path=self.registry_file,
            browser_profiles_dir=self.browser_dir,
            env=env_pins,
        )
        by_name = {p["profile"]: p for p in scan["profiles"]}
        mm_codes = {i["code"] for i in by_name["mi7-mismatch"]["issues"]}
        unreg_codes = {i["code"] for i in by_name["mi7-unreg"]["issues"]}
        self.assertIn("BROWSER_OS_MISMATCH", mm_codes)
        self.assertIn("BROWSER_LOCALE_MISMATCH", mm_codes)
        self.assertIn("BROWSER_PROXY_MISMATCH", mm_codes)
        self.assertIn("BROWSER_PROFILE_UNREGISTERED", unreg_codes)
        self.assertEqual(by_name["mi7-mismatch"]["browser_profile"], "muse-bp-ok")
        self.assertEqual(self.registry_file.read_bytes(), reg_bytes)

    def test_mi8_legacy_and_public_compatibility(self) -> None:
        # 1) Legacy profile format works unchanged via direct path (no sibling python needed).
        muse_ctl.run_muse_ctl(
            profile="mi8-legacy",
            subcommand="profile init",
            base_dir=self.base_dir,
            email="mi8-legacy@example.com",
            relogin_method="cloudmail_otp",
            browser_profile="muse-isolated-browser",
            env=self.clean_env,
        )
        res = muse_ctl.run_muse_ctl(
            profile="mi8-legacy",
            subcommand="status",
            base_dir=self.base_dir,
            binary_path=str(self.fake_bin),
            allowed_bins=[str(self.fake_bin)],
            env=self.clean_env,
        )
        self.assertTrue(res["ok"])

        # 2) Unlimited profile recommendation (>20 profiles) has no count cap and zero fingerprint collisions.
        generated_fps: List[Dict[str, Any]] = []
        seen_sigs = set()
        for idx in range(25):
            fp = muse_cli_common.recommend_fingerprint(generated_fps)
            sig = json.dumps(fp, sort_keys=True)
            self.assertNotIn(sig, seen_sigs)
            seen_sigs.add(sig)
            generated_fps.append({"fingerprint": fp})
        self.assertEqual(len(seen_sigs), 25)

        # 3) Flat standalone, package import purity, & same-process bidirectional import safety.
        rt_src = (BRIDGE_DIR / "muse_cli_runtime.py").read_text(encoding="utf-8")
        tree = ast.parse(rt_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], ("bridge", "playwright", "camoufox", "muse_ctl"))
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                self.assertNotIn((node.module or "").split(".")[0], ("bridge", "playwright", "camoufox", "muse_ctl"))
        for snippet in (
            "import sys; sys.path.insert(0, 'bridge'); import muse_cli_common, muse_cli_runtime, muse_ctl",
            "import sys; sys.path.insert(0, '.'); from bridge import muse_cli_common, muse_cli_runtime, muse_ctl",
            "import sys; sys.path.insert(0, 'tests'); import test_muse_ctl; assert 'bridge' not in sys.modules; from bridge import muse_cli_runtime; assert hasattr(sys.modules['bridge'], '__path__') and test_muse_ctl.muse_cli_common is muse_cli_runtime._common",
            "import sys; sys.path.insert(0, 'tests'); from bridge import muse_cli_runtime; import test_muse_ctl; assert hasattr(sys.modules['bridge'], '__path__') and test_muse_ctl.muse_cli_common is muse_cli_runtime._common",
            "import sys; sys.path.insert(0, 'tests'); import test_muse_ctl; import test_studio_phase_b_sync; assert hasattr(test_studio_phase_b_sync.bridge_mod, '_NoOpStreamer')",
        ):
            proc = subprocess.run([sys.executable, "-B", "-c", snippet], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=10)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)

        # 4) Manifest / public export / gate parity checks (gracefully skipped if private scripts absent in public repo).
        if sync_live is not None:
            mapped_rels = {entry[0] for entry in sync_live.MAPPINGS}
            self.assertIn("bridge/muse_cli_runtime.py", mapped_rels)
            self.assertIn("bridge/muse_cli_runtime.py", sync_live._FED_TG_RELOAD_DEPS)
        if bridge_cli is not None:
            self.assertIn("muse_cli_runtime.py", bridge_cli.RUNTIME_BRIDGE_FILES)
        if export_public is not None:
            self.assertIn("bridge/", export_public.CORE_SYNC_PREFIXES)
        self.assertIn("tests/test_muse_ctl.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_muse_ctl.py", verify_gate.SECURITY_TEST_FILES)


if __name__ == "__main__":
    unittest.main()

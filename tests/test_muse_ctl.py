#!/usr/bin/env python3
"""Offline unit tests for `bridge/muse_ctl.py` and `bin/muse-ctl` (MC1–MC6)."""

from __future__ import annotations

import hashlib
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

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
BIN_MUSE_CTL = REPO_ROOT / "bin" / "muse-ctl"
SCRIPTS_DIR = REPO_ROOT / "scripts"

for _p in (str(REPO_ROOT), str(BRIDGE_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import muse_cli_common  # noqa: E402
import muse_ctl  # noqa: E402
import verify_gate  # noqa: E402


def _make_fake_muse_cli(bin_dir: Path, control_dir: Path) -> Path:
    """Create a deterministic, non-symlink executable fake `muse-cli` for offline testing."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    control_dir.mkdir(parents=True, exist_ok=True)
    script_path = bin_dir / "muse-cli"
    script = f"""#!{sys.executable}
import json
import os
import subprocess
import sys
import time

CONTROL_DIR = {str(control_dir)!r}
LOG_FILE = os.path.join(CONTROL_DIR, "invocations.jsonl")
ACTIVE_DIR = os.path.join(CONTROL_DIR, "active")
PEAK_FILE = os.path.join(CONTROL_DIR, "peak_concurrency.txt")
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
        _set_fake_mode(self.control_dir, {"sleep_sec": 0.3})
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
        time.sleep(0.1)
        for pid in (child_pid, gc_pid):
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
        time.sleep(0.1)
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
            self._init_muse_profile(prof_name, browser_profile=bp)
            with self.subTest(browser_profile=bp):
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


if __name__ == "__main__":
    unittest.main()

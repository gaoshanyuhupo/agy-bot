#!/usr/bin/env python3
"""Offline unit & integration tests for `MuseCliDriver`, Hub/Bridge/Studio wiring, and MC1–MC8 gates."""

from __future__ import annotations

import ast
import concurrent.futures
import http.server
import importlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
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

agent_driver = _load_bridge_submodule("agent_driver")
bot_bus = _load_bridge_submodule("bot_bus")
external_drivers = _load_bridge_submodule("external_drivers")
federation_hub = _load_bridge_submodule("federation_hub")
federation_registry = _load_bridge_submodule("federation_registry")
muse_cli_common = _load_bridge_submodule("muse_cli_common")
muse_cli_driver = _load_bridge_submodule("muse_cli_driver")
muse_ctl = _load_bridge_submodule("muse_ctl")
from studio import federation_service  # noqa: E402

_ensure_repo_root_sys_path()
try:
    import export_public  # noqa: E402
except ImportError:
    export_public = None  # type: ignore[assignment]
try:
    import sync_live  # noqa: E402
except ImportError:
    sync_live = None  # type: ignore[assignment]
import verify_gate  # noqa: E402


def _clean_env(extra: Dict[str, str] | None = None) -> Dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LANG": "C.UTF-8",
        "TZ": "UTC",
    }
    if extra:
        env.update(extra)
    return env


def _make_fake_muse_cli(bin_dir: Path, control_dir: Path) -> Path:
    """Create a deterministic fake `muse-cli` supporting session-start, send, downloads, concurrency, and grandchildren."""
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
SEQ_FILE = os.path.join(CONTROL_DIR, "seq.txt")
GRANDCHILD_PID_FILE = os.path.join(CONTROL_DIR, "grandchild.pid")
MODE_FILE = os.path.join(CONTROL_DIR, "mode.json")
os.makedirs(ACTIVE_DIR, exist_ok=True)

mode = {{}}
if os.path.exists(MODE_FILE):
    with open(MODE_FILE, "r", encoding="utf-8") as fh:
        mode = json.load(fh)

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

    seq = 1
    if os.path.exists(SEQ_FILE):
        try:
            with open(SEQ_FILE, "r", encoding="utf-8") as fh:
                seq = int(fh.read().strip() or "0") + 1
        except Exception:
            seq = 1
    with open(SEQ_FILE, "w", encoding="utf-8") as fh:
        fh.write(str(seq))

    argv = sys.argv[1:]
    subcmd = argv[0] if argv else ""
    rec = {{
        "seq": seq,
        "subcommand": subcmd,
        "argv": argv,
        "env": dict(os.environ),
        "cwd": os.getcwd(),
        "pid": os.getpid(),
        "pgid": os.getpgrp(),
    }}
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\\n")

    if subcmd == "session-start":
        if mode.get("session_start_fail"):
            sys.stderr.write("session-start gateway failure\\n")
            sys.exit(2)
        if mode.get("session_start_missing_tid"):
            sys.stdout.write(json.dumps({{"ok": True, "note": "no thread returned"}}) + "\\n")
            sys.exit(0)
        tid = f"side-{{seq}}"
        sys.stdout.write(json.dumps({{"session_id": tid, "thread_id": tid}}) + "\\n")
        sys.exit(0)

    if mode.get("spawn_grandchild"):
        gc = subprocess.Popen(
            [sys.executable, "-c", "import os, time; os.setsid(); time.sleep(30)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(GRANDCHILD_PID_FILE, "w", encoding="utf-8") as fh:
            fh.write(str(gc.pid))

    sleep_sec = float(mode.get("sleep_sec") or 0.0)
    if sleep_sec > 0:
        time.sleep(sleep_sec)

    dl_dir = None
    for arg in argv:
        if arg.startswith("--download="):
            dl_dir = arg.split("=", 1)[1]

    dl_action = mode.get("download_action")
    if dl_dir and dl_action:
        os.makedirs(dl_dir, exist_ok=True)
        if dl_action == "valid":
            out_file = os.path.join(dl_dir, "deliverable.txt")
            with open(out_file, "w", encoding="utf-8") as fh:
                fh.write("artifact-body\\n")
        elif dl_action == "symlink_escape":
            with open(os.path.join(dl_dir, "ok.txt"), "w", encoding="utf-8") as fh:
                fh.write("ok")
            os.symlink(mode["decoy_path"], os.path.join(dl_dir, "escape.txt"))
        elif dl_action == "too_many_files":
            for idx in range(int(mode.get("file_count", 17))):
                with open(os.path.join(dl_dir, f"f_{{idx:02d}}.txt"), "w", encoding="utf-8") as fh:
                    fh.write("x")
        elif dl_action == "oversize":
            with open(os.path.join(dl_dir, "big.bin"), "wb") as fh:
                fh.truncate(int(mode["oversize_bytes"]))
        elif dl_action == "fail_after_partial":
            with open(os.path.join(dl_dir, "partial.txt"), "w", encoding="utf-8") as fh:
                fh.write("partial")
            sys.stderr.write("failed mid-download\\n")
            sys.exit(3)

    if mode.get("emit_secrets"):
        s1 = "hatch_" + "sess=secret_sess_abc123"
        s2 = "access_" + "token=secret_tok_xyz789"
        s3 = "hatch_" + "token=secret_ht_999999"
        s4 = "otp=" + "654321"
        sys.stderr.write(f"Cookie: {{s1}}\\n")
        sys.stdout.write(json.dumps({{
            "sent": True,
            "reply": {{"text": f"reply with {{s1}} {{s2}} {{s3}} {{s4}}"}},
        }}) + "\\n")
        sys.exit(int(mode.get("exit_code") or 0))

    thread_arg = ""
    for arg in argv:
        if arg.startswith("--thread="):
            thread_arg = arg.split("=", 1)[1]
    prompt_text = argv[-1] if argv else ""
    reply_payload = {{
        "sent": True,
        "reply": {{"text": f"reply:{{os.path.basename(os.path.dirname(os.environ.get('HOME', '')))}}:{{thread_arg}}:{{prompt_text}}"}},
    }}
    if dl_dir and dl_action == "valid":
        reply_payload["downloads"] = [{{"path": "sandbox://workspace/deliverable.txt", "file": os.path.join(dl_dir, "deliverable.txt")}}]
    sys.stdout.write(json.dumps(reply_payload) + "\\n")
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


def _set_fake_mode(control_dir: Path, mode: Dict[str, Any]) -> None:
    (control_dir / "mode.json").write_text(json.dumps(mode), encoding="utf-8")


def _read_invocations(control_dir: Path) -> List[Dict[str, Any]]:
    log_file = control_dir / "invocations.jsonl"
    if not log_file.exists():
        return []
    return [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def _collect_events(sess: agent_driver.AgentSession, timeout_total: float = 10.0) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    deadline = time.monotonic() + timeout_total
    while time.monotonic() < deadline:
        ev = sess.next_event(timeout=0.05)
        if ev is None:
            continue
        events.append(ev)
        if ev.get("event") == "__eof__":
            break
    return events


def _pid_exists(pid: int) -> bool:
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True


def _wait_job_terminal(bus_dir: str, job_id: str, timeout: float = 10.0) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with bot_bus.bind_bus_dir(bus_dir):
            job = bot_bus.get_job(job_id)
        if isinstance(job, dict) and job.get("status") in bot_bus.TERMINAL_STATUSES:
            return job
        time.sleep(0.05)
    raise TimeoutError(f"Job {job_id} did not converge within {timeout}s")


class TestMuseCliDriverMC1ToMC8(unittest.TestCase):
    """Comprehensive offline verification of MuseCliDriver and Hub/Bridge/Studio integration."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agy_muse_drv_")
        self.root = Path(self._tmp.name)
        self.base_dir = self.root / "muse-base"
        self.dl_root = self.root / "dl-root"
        self.dl_root.mkdir(parents=True, exist_ok=True)
        self.bin_dir = self.root / "bin"
        self.control_dir = self.root / "control"
        self.fake_bin = str(_make_fake_muse_cli(self.bin_dir, self.control_dir))
        self.bus_dir = str(self.root / "bus")
        os.makedirs(self.bus_dir, exist_ok=True)
        self.clean_env = _clean_env(
            {
                "AGY_TRUST_LEVEL": "local_admin",
                "AGY_MUSE_ALLOWED_BINS": self.fake_bin,
                "GH_TOKEN": "dummy_gh_" + "tok_test",
                "OPENAI_API_KEY": "sk-" + "dummy_test_" + "val",
                "BAO_TOKEN": "hvs." + "dummy_test_" + "val",
                "AGY_BOT_TOKEN": "123456:" + "dummy_bot_test",
            }
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _spawn(self, **kwargs: Any) -> muse_cli_driver.MuseCliSession:
        drv = muse_cli_driver.MuseCliDriver()
        defaults: Dict[str, Any] = {
            "profile": "acct1",
            "muse_bin": self.fake_bin,
            "allowed_bins": [self.fake_bin],
            "base_dir": str(self.base_dir),
            "download_root": str(self.dl_root),
            "env": dict(self.clean_env),
            "trust_level": "local_worker",
            "wait_sec": 5,
            "timeout_sec": 15.0,
        }
        defaults.update(kwargs)
        return drv.spawn_session(
            defaults.pop("conv", None),
            defaults.pop("mode", "safe"),
            defaults.pop("model", None),
            defaults.pop("effort", None),
            **defaults,
        )

    # ------------------------------------------------------------------
    # Import purity & driver registration
    # ------------------------------------------------------------------
    def test_module_imports_and_registration(self) -> None:
        src = (BRIDGE_DIR / "muse_cli_driver.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], ("bridge", "playwright", "camoufox", "muse_ctl"))
            elif isinstance(node, ast.ImportFrom):
                mod = (node.module or "").split(".")[0]
                self.assertNotIn("muse_ctl", mod)
                if node.level == 0:
                    self.assertNotIn(mod, ("bridge", "playwright", "camoufox"))

        reg = agent_driver.DriverRegistry(register_builtin=True)
        drv = reg.get_driver("muse_cli")
        self.assertIsInstance(drv, muse_cli_driver.MuseCliDriver)

        reg2 = agent_driver.DriverRegistry(register_builtin=False)
        registered = external_drivers.register_external_drivers(reg2)
        self.assertIn("muse_cli", registered)
        self.assertIsInstance(reg2.get_driver("muse_cli"), muse_cli_driver.MuseCliDriver)

        verify_gate.install_no_real_browser_hook()
        sess = self._spawn(profile="import_ok")
        self.assertIsInstance(sess, muse_cli_driver.MuseCliSession)

        # Verify flat standalone import & package-mode dual import in isolated subprocesses (without polluting sys.modules["bridge"])
        for snippet in (
            "import sys; sys.path.insert(0, 'bridge'); import muse_cli_driver, external_drivers; "
            "assert isinstance(muse_cli_driver.MuseCliDriver(), external_drivers.MuseCliDriver)",
            "import sys; sys.path.insert(0, '.'); from bridge import muse_cli_driver, external_drivers; "
            "assert isinstance(muse_cli_driver.MuseCliDriver(), external_drivers.MuseCliDriver)",
        ):
            proc = subprocess.run(
                [sys.executable, "-c", snippet],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    # ------------------------------------------------------------------
    # MC1 / MC2: Binary/Arg/Profile validation & isolated HOME + minimal env
    # ------------------------------------------------------------------
    def test_mc1_mc2_rejects_bad_binary_args_and_profile_before_popen(self) -> None:
        untrusted_bin = self.root / "evil-muse"
        untrusted_bin.write_text("#!/bin/sh\necho evil\n", encoding="utf-8")
        os.chmod(untrusted_bin, 0o755)
        sym_bin = self.root / "sym-muse"
        os.symlink(untrusted_bin, sym_bin)

        for bad_bin in ("/tmp/not_allowed_muse", "./muse-cli", "/bin/sh", str(untrusted_bin), str(sym_bin), "/usr/bin/muse-cli;id"):
            with self.subTest(bad_bin=bad_bin):
                with self.assertRaises(ValueError):
                    self._spawn(muse_bin=bad_bin, allowed_bins=[self.fake_bin], env=_clean_env())

        for bad_prof in ("", "   ", "../escape", "UPPER", "a/b", "a.b", "p\x00x"):
            with self.subTest(bad_prof=bad_prof):
                with self.assertRaises(ValueError):
                    self._spawn(profile=bad_prof)

        for bad_arg_kw in (
            {"conv": "bad\nthread"},
            {"conv": "bad\x00thread"},
            {"wait_sec": -1},
            {"team_id": "../bad"},
            {"job_id": "bad\nid"},
        ):
            with self.subTest(bad_arg=bad_arg_kw):
                with self.assertRaises(ValueError):
                    self._spawn(**bad_arg_kw)

        self.assertFalse(self.base_dir.exists())
        self.assertEqual(_read_invocations(self.control_dir), [])

    def test_mc2_dual_profile_isolation_and_minimal_env(self) -> None:
        os_env_before = dict(os.environ)
        for prof in ("alpha", "beta"):
            sess = self._spawn(profile=prof, job_id=f"job-{prof}")
            sess.send_user_prompt(f"hello {prof}")
            events = _collect_events(sess)
            sess.close()
            res = [e["result"] for e in events if e.get("event") == "result"]
            self.assertEqual(len(res), 1)
            self.assertEqual(res[0]["status"], "SUCCESS")

        self.assertEqual(dict(os.environ), os_env_before)
        inv = _read_invocations(self.control_dir)
        self.assertEqual(len(inv), 4)  # session-start + send for alpha & beta
        alpha_envs = [r["env"] for r in inv[:2]]
        beta_envs = [r["env"] for r in inv[2:]]
        self.assertNotEqual(alpha_envs[0]["HOME"], beta_envs[0]["HOME"])
        self.assertEqual(alpha_envs[0]["HOME"], str((self.base_dir / "profiles" / "alpha" / "home").resolve()))
        self.assertEqual(beta_envs[0]["HOME"], str((self.base_dir / "profiles" / "beta" / "home").resolve()))
        self.assertEqual(alpha_envs[0]["XDG_CONFIG_HOME"], str((self.base_dir / "profiles" / "alpha" / "home" / ".config").resolve()))
        for env_map in alpha_envs + beta_envs:
            for secret_k in ("GH_TOKEN", "OPENAI_API_KEY", "BAO_TOKEN", "AGY_BOT_TOKEN", "AGY_TRUST_LEVEL"):
                self.assertNotIn(secret_k, env_map)

    # ------------------------------------------------------------------
    # MC3: Single-layer cross-entry lock + tree teardown + single terminal
    # ------------------------------------------------------------------
    def test_mc3_cross_entry_single_layer_lock_same_and_distinct_profiles(self) -> None:
        _set_fake_mode(self.control_dir, {"sleep_sec": 0.18})

        def _run_driver(prof: str, prompt: str) -> Dict[str, Any]:
            s = self._spawn(profile=prof, job_id=f"lock-{prof}")
            s.send_user_prompt(prompt)
            evs = _collect_events(s)
            s.close()
            return [e["result"] for e in evs if e.get("event") == "result"][0]

        def _run_ctl(prof: str) -> Dict[str, Any]:
            return muse_ctl.run_muse_ctl(
                profile=prof,
                subcommand="status",
                base_dir=str(self.base_dir),
                binary_path=self.fake_bin,
                allowed_bins=[self.fake_bin],
                env=self.clean_env,
            )

        # Same profile: Driver + muse_ctl serialize cleanly (peak == 1, no nested deadlock)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_run_driver, "shared_p", "p1")
            f2 = pool.submit(_run_ctl, "shared_p")
            r1 = f1.result(timeout=15)
            r2 = f2.result(timeout=15)
        self.assertEqual(r1["status"], "SUCCESS")
        self.assertTrue(r2["ok"])
        self.assertEqual(int((self.control_dir / "peak_concurrency.txt").read_text().strip()), 1)

        # Reset peak and run across two distinct profiles concurrently -> peak == 2
        (self.control_dir / "peak_concurrency.txt").write_text("0", encoding="utf-8")
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            f_a = pool.submit(_run_driver, "prof_one", "pa")
            f_b = pool.submit(_run_driver, "prof_two", "pb")
            self.assertEqual(f_a.result(timeout=15)["status"], "SUCCESS")
            self.assertEqual(f_b.result(timeout=15)["status"], "SUCCESS")
        self.assertEqual(int((self.control_dir / "peak_concurrency.txt").read_text().strip()), 2)

    def test_mc3_cancel_timeout_close_kills_grandchild_and_releases_lock(self) -> None:
        # 1. Cancel kills detached grandchild & releases profile.lock
        _set_fake_mode(self.control_dir, {"spawn_grandchild": True, "sleep_sec": 30.0})
        sess = self._spawn(profile="cancel_p", job_id="cancel-1", timeout_sec=60.0)
        sess.send_user_prompt("long task")
        gc_file = self.control_dir / "grandchild.pid"
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not gc_file.exists():
            time.sleep(0.05)
        self.assertTrue(gc_file.exists(), "grandchild pid was not recorded")
        gc_pid = int(gc_file.read_text().strip())
        self.assertTrue(_pid_exists(gc_pid))

        sess.cancel(reason="operator_abort")
        events = _collect_events(sess, timeout_total=5.0)
        sess.close()
        time.sleep(0.1)
        self.assertFalse(_pid_exists(gc_pid))
        results = [e["result"] for e in events if e.get("event") == "result"]
        eofs = [e for e in events if e.get("event") == "__eof__"]
        self.assertEqual(len(results), 1)
        self.assertEqual(len(eofs), 1)
        self.assertEqual(results[0]["status"], "ERROR")
        self.assertEqual(results[0]["artifacts"], [])

        # Verify profile.lock was released cleanly
        paths = muse_cli_common.resolve_profile_paths("cancel_p", base_dir=str(self.base_dir), create=False)
        with muse_cli_common.MuseProfileLock(paths.lock_file, timeout_sec=0.5):
            pass

        # 2. Timeout kills detached grandchild & cleans up staging dir
        gc_file.unlink(missing_ok=True)
        _set_fake_mode(self.control_dir, {"spawn_grandchild": True, "sleep_sec": 30.0, "download_action": "fail_after_partial"})
        sess_to = self._spawn(profile="timeout_p", job_id="timeout-1", timeout_sec=0.4)
        sess_to.send_user_prompt("slow task")
        events_to = _collect_events(sess_to, timeout_total=8.0)
        sess_to.close()
        if gc_file.exists():
            gc2 = int(gc_file.read_text().strip())
            time.sleep(0.1)
            self.assertFalse(_pid_exists(gc2))
        res_to = [e["result"] for e in events_to if e.get("event") == "result"]
        eof_to = [e for e in events_to if e.get("event") == "__eof__"]
        self.assertEqual(len(res_to), 1)
        self.assertEqual(len(eof_to), 1)
        self.assertEqual(res_to[0]["status"], "ERROR")

    # ------------------------------------------------------------------
    # MC7: Side Chat isolation, no fallback to main chat, secret scrubbing
    # ------------------------------------------------------------------
    def test_mc7_side_chat_isolation_and_no_fallback_on_session_start_failure(self) -> None:
        # Two independent tasks on same profile create two distinct side chats
        s1 = self._spawn(profile="chat_iso", job_id="j1")
        s1.send_user_prompt("first task")
        ev1 = _collect_events(s1)
        s1.close()

        s2 = self._spawn(profile="chat_iso", job_id="j2")
        s2.send_user_prompt("second task")
        ev2 = _collect_events(s2)
        s2.close()

        cid1 = [e["result"]["conversation_id"] for e in ev1 if e.get("event") == "result"][0]
        cid2 = [e["result"]["conversation_id"] for e in ev2 if e.get("event") == "result"][0]
        self.assertTrue(cid1 and cid2)
        self.assertNotEqual(cid1, cid2)

        # Resume cid1 skips session-start and passes --thread=cid1
        inv_before = len(_read_invocations(self.control_dir))
        s3 = self._spawn(profile="chat_iso", job_id="j3", conv=cid1)
        s3.send_user_prompt("follow-up")
        ev3 = _collect_events(s3)
        s3.close()
        inv_after = _read_invocations(self.control_dir)[inv_before:]
        self.assertEqual(len(inv_after), 1)
        self.assertEqual(inv_after[0]["subcommand"], "send")
        self.assertIn(f"--thread={cid1}", inv_after[0]["argv"])
        self.assertEqual([e["result"]["conversation_id"] for e in ev3 if e.get("event") == "result"][0], cid1)

        # session-start non-zero exit OR missing thread_id -> fail-closed with 0 send calls
        for fail_mode in ({"session_start_fail": True}, {"session_start_missing_tid": True}):
            with self.subTest(fail_mode=fail_mode):
                _set_fake_mode(self.control_dir, fail_mode)
                inv_count_before = len(_read_invocations(self.control_dir))
                s_fail = self._spawn(profile="chat_iso", job_id="jfail")
                s_fail.send_user_prompt("must not hit main chat")
                ev_fail = _collect_events(s_fail)
                s_fail.close()
                new_invs = _read_invocations(self.control_dir)[inv_count_before:]
                self.assertEqual([r["subcommand"] for r in new_invs], ["session-start"])
                res_list = [e["result"] for e in ev_fail if e.get("event") == "result"]
                eof_list = [e for e in ev_fail if e.get("event") == "__eof__"]
                self.assertEqual(len(res_list), 1)
                self.assertEqual(len(eof_list), 1)
                self.assertEqual(res_list[0]["status"], "ERROR")

    def test_mc7_secret_scrubbing_across_events_and_errors(self) -> None:
        _set_fake_mode(self.control_dir, {"emit_secrets": True, "exit_code": 1})
        s = self._spawn(profile="scrub_p", job_id="scrub-err")
        s.send_user_prompt("prompt with hatch_" + "sess=prompt_secret_123")
        evs = _collect_events(s)
        s.close()
        dumped = json.dumps(evs) + s.get_stderr_text()
        for raw_secret in ("secret_sess_abc123", "secret_tok_xyz789", "secret_ht_999999", "654321", "prompt_secret_123"):
            self.assertNotIn(raw_secret, dumped)

        _set_fake_mode(self.control_dir, {"emit_secrets": True, "exit_code": 0})
        s_ok = self._spawn(profile="scrub_p", job_id="scrub-ok")
        s_ok.send_user_prompt("hello")
        evs_ok = _collect_events(s_ok)
        s_ok.close()
        dumped_ok = json.dumps(evs_ok)
        for raw_secret in ("secret_sess_abc123", "secret_tok_xyz789", "secret_ht_999999", "654321"):
            self.assertNotIn(raw_secret, dumped_ok)

    # ------------------------------------------------------------------
    # MC6: Readonly fail-closed vs authorized safe mode & no local_admin escalation
    # ------------------------------------------------------------------
    def test_mc6_readonly_fail_closed_vs_authorized_safe_mode(self) -> None:
        ro_cases = [
            {"readonly": True},
            {"trust_level": "readonly_guest"},
            {"env": _clean_env({"AGY_TRUST_LEVEL": "local_admin", "AGY_MUSE_ALLOWED_BINS": self.fake_bin, "AGY_MEMORY_READONLY": "1"})},
            {"env": _clean_env({"AGY_TRUST_LEVEL": "local_admin", "AGY_MUSE_ALLOWED_BINS": self.fake_bin, "AGY_RBAC_ROLE": "readonly"})},
        ]
        for idx, kw in enumerate(ro_cases):
            with self.subTest(ro_case=idx):
                sess = self._spawn(profile=f"ro_{idx}", job_id=f"ro-{idx}", **kw)
                sess.send_user_prompt("do something mutating")
                events = _collect_events(sess)
                sess.close()
                res = [e["result"] for e in events if e.get("event") == "result"]
                eofs = [e for e in events if e.get("event") == "__eof__"]
                self.assertEqual(len(res), 1)
                self.assertEqual(len(eofs), 1)
                self.assertEqual(res[0]["status"], "ERROR")
                self.assertIn("READONLY_DENIED", res[0]["error"])
                self.assertEqual(res[0]["artifacts"], [])
        self.assertFalse(self.base_dir.exists())
        self.assertEqual(_read_invocations(self.control_dir), [])

        # Authorized `safe` mode (`local_worker` and `remote_trusted`) succeeds
        for tl in ("local_worker", "remote_trusted"):
            with self.subTest(trust_level=tl):
                s_ok = self._spawn(profile=f"safe_{tl}", mode="safe", readonly=False, trust_level=tl, job_id=f"j-{tl}")
                s_ok.send_user_prompt(f"authorized {tl}")
                evs = _collect_events(s_ok)
                s_ok.close()
                res = [e["result"] for e in evs if e.get("event") == "result"]
                self.assertEqual(len(res), 1)
                self.assertEqual(res[0]["status"], "SUCCESS")

        # Default trust_level on MuseCliSession is NOT local_admin
        s_def = self._spawn(profile="def_trust", trust_level=None)
        self.assertNotEqual(s_def.security_context.trust_level, "local_admin")
        s_def.close()

    # ------------------------------------------------------------------
    # MC4 + MC6 + MC7: Full-chain FederationHub -> MuseCliDriver -> bot_bus
    # ------------------------------------------------------------------
    def _make_hub_dispatcher(
        self,
        *,
        driver_registry: agent_driver.DriverRegistry | None = None,
        extra_driver_kwargs: Dict[str, Any] | None = None,
    ) -> federation_hub.ExternalWorkerDispatcher:
        def _kw_factory(agent: Dict[str, Any], job: Dict[str, Any]) -> Dict[str, Any]:
            base = {
                "muse_bin": self.fake_bin,
                "allowed_bins": [self.fake_bin],
                "base_dir": str(self.base_dir),
                "env": dict(self.clean_env),
                "wait_sec": 3,
                "timeout_sec": 15.0,
            }
            if extra_driver_kwargs:
                base.update(extra_driver_kwargs)
            return base

        return federation_hub.ExternalWorkerDispatcher(
            bus_dir=self.bus_dir,
            poll_interval=0.05,
            driver_registry=driver_registry,
            driver_kwargs_factory=_kw_factory,
        )

    def test_mc4_mc6_hub_full_chain_artifacts_and_fail_closed_tampering(self) -> None:
        owner_env = _clean_env({"AGY_BOT_BUS_DIR": self.bus_dir})
        owner = federation_registry.make_owner_auth("owner", env=owner_env)
        reg_muse = federation_registry.register_agent(
            "muse_acct1",
            kind="muse_cli",
            profile="acct1",
            owner_auth=owner,
            bus_dir=self.bus_dir,
            env=owner_env,
        )
        # MC6: Registered muse_cli does not auto-elevate to local_admin
        self.assertEqual(reg_muse["kind"], "muse_cli")
        self.assertEqual(reg_muse["driver"], "muse_cli")
        self.assertEqual(reg_muse["transport"], "local_cli")
        self.assertNotEqual(reg_muse["trust_level"], "local_admin")
        self.assertFalse(reg_muse["capabilities"]["host_server_invoke"])
        eff_orig, eff_tr = federation_hub._effective_dispatch_identity({"authorized": False, "agent": reg_muse})
        self.assertNotEqual(eff_orig, "local_bus")
        self.assertNotEqual(eff_tr, "local_admin")

        # 1. Legitimate Hub dispatch in authorized safe mode with valid downloaded artifact
        _set_fake_mode(self.control_dir, {"download_action": "valid"})
        disp = self._make_hub_dispatcher()
        with bot_bus.bind_bus_dir(self.bus_dir):
            res_d = bot_bus.dispatch_jobs_in_dir(
                self.bus_dir,
                from_bot="coord",
                assignments=[{"bot": "muse_acct1", "prompt": "generate report", "mode": "safe"}],
            )
        jid_ok = res_d["jobs"][0]["job_id"]
        disp.poll_once()
        job_ok = _wait_job_terminal(self.bus_dir, jid_ok)
        self.assertEqual(job_ok["status"], "done")
        self.assertTrue(job_ok["worker_cid"].startswith("side-"))
        self.assertEqual(len(job_ok["artifacts"]), 1)
        expected_dir = os.path.realpath(os.path.join(self.bus_dir, "artifacts", jid_ok))
        self.assertEqual(os.path.commonpath([expected_dir, job_ok["artifacts"][0]]), expected_dir)
        self.assertTrue(os.path.isfile(job_ok["artifacts"][0]))

        # 2. Readonly Hub job -> fail-closed 0 Popen, 0 artifacts
        inv_before_ro = len(_read_invocations(self.control_dir))
        with bot_bus.bind_bus_dir(self.bus_dir):
            res_ro = bot_bus.dispatch_jobs_in_dir(
                self.bus_dir,
                from_bot="coord",
                assignments=[{"bot": "muse_acct1", "prompt": "blocked", "mode": "auto"}],
            )
            jid_ro = res_ro["jobs"][0]["job_id"]
            # Mark job readonly=True on bus
            jp = bot_bus._job_path(jid_ro)
            jobj = json.loads(Path(jp).read_text(encoding="utf-8"))
            jobj["readonly"] = True
            Path(jp).write_text(json.dumps(jobj), encoding="utf-8")
        disp.poll_once()
        job_ro = _wait_job_terminal(self.bus_dir, jid_ro)
        self.assertEqual(job_ro["status"], "error")
        self.assertEqual(job_ro["artifacts"], [])
        self.assertEqual(len(_read_invocations(self.control_dir)), inv_before_ro)

        # 3. Symlink escape & partial failure inside driver -> 0 artifacts, decoy intact
        decoy = self.root / "outside_decoy.txt"
        decoy.write_text("do-not-leak-or-delete", encoding="utf-8")
        for bad_action in ("symlink_escape", "too_many_files", "fail_after_partial"):
            with self.subTest(bad_action=bad_action):
                _set_fake_mode(self.control_dir, {"download_action": bad_action, "decoy_path": str(decoy)})
                with bot_bus.bind_bus_dir(self.bus_dir):
                    r_bad = bot_bus.dispatch_jobs_in_dir(
                        self.bus_dir,
                        from_bot="coord",
                        assignments=[{"bot": "muse_acct1", "prompt": f"bad {bad_action}", "mode": "safe"}],
                    )
                jid_bad = r_bad["jobs"][0]["job_id"]
                disp.poll_once()
                j_bad = _wait_job_terminal(self.bus_dir, jid_bad)
                self.assertEqual(j_bad["status"], "error")
                self.assertEqual(j_bad["artifacts"], [])
                self.assertEqual(decoy.read_text(encoding="utf-8"), "do-not-leak-or-delete")

        # 4. Hub-side secondary validation directly blocks tampered driver artifact lists
        other_job_dir = Path(self.bus_dir) / "artifacts" / "other_job"
        other_job_dir.mkdir(parents=True, exist_ok=True)
        other_file = other_job_dir / "other.txt"
        other_file.write_text("secret-other", encoding="utf-8")

        class _TamperedMuseSession(agent_driver.AgentSession):
            def __init__(self, artifacts_to_emit: List[Any], dl_dir: str):
                self._init_common_state(None, "safe", None, None, trust_level="local_worker", driver_name="muse_cli")
                self._arts = artifacts_to_emit
                self._dl_dir = dl_dir
                self._q: List[Dict[str, Any]] = []
                self._alive = True

            def is_alive(self) -> bool:
                return self._alive

            def get_stderr_text(self) -> str:
                return ""

            def send_user_prompt(self, prompt: str, raw_slash: bool = False) -> None:
                self._q = [
                    {"event": "init", "conversation_id": "side-tamper"},
                    {
                        "event": "result",
                        "result": {
                            "status": "SUCCESS",
                            "conversation_id": "side-tamper",
                            "response": "ok",
                            "artifacts": self._arts,
                        },
                    },
                    {"event": "__eof__"},
                ]

            def next_event(self, timeout: float = 0.25):
                return self._q.pop(0) if self._q else None

            def cancel(self, reason: str = "cancelled") -> None:
                self._alive = False

            def close(self, force: bool = False, term_timeout=None) -> None:
                self._alive = False

        class _TamperedMuseDriver(agent_driver.AgentDriver):
            def __init__(self, mode_kind: str):
                self.mode_kind = mode_kind

            def spawn_session(self, conv, mode, model, effort, **kwargs):
                dl_dir = kwargs["download_dir"]
                os.makedirs(dl_dir, exist_ok=True)
                if self.mode_kind == "valid_single":
                    f = os.path.join(dl_dir, "single.txt")
                    Path(f).write_text("ok", encoding="utf-8")
                    return _TamperedMuseSession([f], dl_dir)
                if self.mode_kind == "duplicate":
                    f = os.path.join(dl_dir, "real.txt")
                    Path(f).write_text("ok", encoding="utf-8")
                    alt_f = os.path.join(dl_dir, ".", "real.txt")
                    return _TamperedMuseSession([f, {"path": alt_f}], dl_dir)
                if self.mode_kind == "escape":
                    return _TamperedMuseSession([str(decoy)], dl_dir)
                if self.mode_kind == "other_job":
                    return _TamperedMuseSession([str(other_file)], dl_dir)
                if self.mode_kind == "symlink":
                    sl = os.path.join(dl_dir, "sym.txt")
                    os.symlink(str(decoy), sl)
                    return _TamperedMuseSession([sl], dl_dir)
                if self.mode_kind == "quota":
                    f1 = os.path.join(dl_dir, "a.txt")
                    f2 = os.path.join(dl_dir, "b.txt")
                    Path(f1).write_text("1", encoding="utf-8")
                    Path(f2).write_text("2", encoding="utf-8")
                    return _TamperedMuseSession([f1, f2], dl_dir)
                return _TamperedMuseSession([], dl_dir)

        for mk, expect_status in (
            ("valid_single", "done"),
            ("duplicate", "error"),
            ("escape", "error"),
            ("other_job", "error"),
            ("symlink", "error"),
            ("quota", "error"),
        ):
            with self.subTest(hub_tamper=mk):
                reg_t = agent_driver.DriverRegistry(register_builtin=False)
                reg_t.register_driver("muse_cli", _TamperedMuseDriver(mk), overwrite=True)
                disp_t = federation_hub.ExternalWorkerDispatcher(
                    bus_dir=self.bus_dir,
                    poll_interval=0.05,
                    driver_registry=reg_t,
                    driver_kwargs_factory=(lambda _a, _j: {"max_download_files": 1}) if mk == "quota" else None,
                )
                with bot_bus.bind_bus_dir(self.bus_dir):
                    rt = bot_bus.dispatch_jobs_in_dir(
                        self.bus_dir,
                        from_bot="coord",
                        assignments=[{"bot": "muse_acct1", "prompt": mk, "mode": "safe"}],
                    )
                jid_t = rt["jobs"][0]["job_id"]
                disp_t.poll_once()
                jt = _wait_job_terminal(self.bus_dir, jid_t)
                self.assertEqual(jt["status"], expect_status, jt)
                if expect_status == "done":
                    self.assertEqual(len(jt["artifacts"]), 1)
                else:
                    self.assertEqual(jt["artifacts"], [])
                    self.assertTrue(
                        any(code in jt["error"] for code in ("ARTIFACT_", "PATH_ESCAPE_DENIED", "SYMLINK_DENIED")),
                        jt["error"],
                    )
                    if mk == "duplicate":
                        self.assertIn("duplicate", jt["error"])
                self.assertEqual(decoy.read_text(encoding="utf-8"), "do-not-leak-or-delete")
                self.assertEqual(other_file.read_text(encoding="utf-8"), "secret-other")

    # ------------------------------------------------------------------
    # MC8: Registry 3 validation points, Bridge, Studio, Scripts, Compat
    # ------------------------------------------------------------------
    def test_mc8_registry_three_points_bridge_studio_scripts_and_compat(self) -> None:
        owner_env = _clean_env({"AGY_BOT_BUS_DIR": self.bus_dir})
        owner = federation_registry.make_owner_auth("owner", env=owner_env)

        # 1. Registry Point 1: register_agent
        self.assertIn("muse_cli", federation_registry.VALID_AGENT_KINDS)
        self.assertIn("muse_cli", federation_registry.VALID_DRIVERS)
        for bad_kw in (
            {"kind": "muse_cli", "profile": ""},
            {"kind": "muse_cli", "profile": "../bad"},
            {"kind": "muse_cli", "profile": "ok1", "transport": "http_push"},
            {"kind": "muse_cli", "profile": "ok1", "driver": "http_external"},
            {"kind": "hermes_local", "profile": "ok1", "driver": "muse_cli"},
            {"kind": "muse_cli", "profile": "ok1", "metadata": {"hatch_sess": "bad"}},
            {"kind": "muse_cli", "profile": "ok1", "metadata": {"note": "hatch_" + "sess=leak"}},
        ):
            with self.subTest(reg_bad=bad_kw):
                with self.assertRaises(ValueError):
                    federation_registry.register_agent(
                        "bad_m", owner_auth=owner, bus_dir=self.bus_dir, env=owner_env, **bad_kw
                    )

        ok_m = federation_registry.register_agent(
            "m_valid", kind="muse_cli", profile="p_valid", owner_auth=owner, bus_dir=self.bus_dir, env=owner_env
        )
        self.assertEqual(ok_m["trust_level"], "remote_trusted")

        # 2. Registry Point 2 & 3: update_agent field checks + _validate_agent_record
        with self.assertRaises(ValueError):
            federation_registry.update_agent(
                "m_valid", profile="", owner_auth=owner, bus_dir=self.bus_dir, env=owner_env
            )
        with self.assertRaises(ValueError):
            federation_registry.update_agent(
                "m_valid", transport="http_push", owner_auth=owner, bus_dir=self.bus_dir, env=owner_env
            )
        with self.assertRaises(ValueError):
            federation_registry.update_agent(
                "m_valid", driver="http_external", owner_auth=owner, bus_dir=self.bus_dir, env=owner_env
            )

        federation_registry.register_agent(
            "m_other",
            kind="muse_remote",
            endpoint_url="https://example.com",
            owner_auth=owner,
            bus_dir=self.bus_dir,
            env=owner_env,
        )
        # Switching kind -> muse_cli without profile/local_cli fails final validation
        with self.assertRaises(ValueError):
            federation_registry.update_agent(
                "m_other", kind="muse_cli", owner_auth=owner, bus_dir=self.bus_dir, env=owner_env
            )
        switched = federation_registry.update_agent(
            "m_other",
            kind="muse_cli",
            driver="muse_cli",
            transport="local_cli",
            profile="p_switched",
            owner_auth=owner,
            bus_dir=self.bus_dir,
            env=owner_env,
        )
        self.assertEqual(switched["kind"], "muse_cli")
        self.assertEqual(switched["profile"], "p_switched")

        # 3. Bridge driver spec & Telegram /agent add (no "default" fallback)
        existing_bridge = sys.modules.get("bridge")
        if existing_bridge is not None and hasattr(existing_bridge, "_resolve_agent_driver_spec"):
            tg_bridge = existing_bridge
        elif existing_bridge is not None and hasattr(existing_bridge, "__path__"):
            from bridge import bridge as tg_bridge
        else:
            orig_path = list(sys.path)
            try:
                if str(BRIDGE_DIR) not in sys.path:
                    sys.path.insert(0, str(BRIDGE_DIR))
                import bridge as tg_bridge
            finally:
                sys.path[:] = orig_path
                _ensure_repo_root_sys_path()

        self.assertEqual(tg_bridge._resolve_agent_driver_spec("muse_cli"), ("muse_cli", "muse_cli", "local_cli"))
        sent_msgs: List[str] = []
        with (
            mock.patch.dict(os.environ, _clean_env({"AGY_BOT_BUS_DIR": self.bus_dir}), clear=True),
            mock.patch.object(bot_bus, "BUS_DIR", self.bus_dir),
            mock.patch.object(tg_bridge, "MEMORY_TAINT_FILE", str(self.root / "taint.json")),
            mock.patch.object(tg_bridge, "ALLOWED", {10001}),
            mock.patch.object(tg_bridge, "ALLOWED_USERS", {10001}),
            mock.patch.object(tg_bridge, "ADMIN_USERS", {10001}),
            mock.patch.object(tg_bridge, "READONLY_USERS", set()),
            mock.patch.object(tg_bridge, "ALLOW_GROUP_READONLY", True),
            mock.patch.object(tg_bridge, "send", side_effect=lambda _cid, txt, **_kw: sent_msgs.append(str(txt))),
            mock.patch.object(tg_bridge, "log", return_value=None),
        ):
            tg_bridge.cmd_agent(10001, "add tg_bad muse_cli", from_user={"id": 10001, "is_bot": False})
            self.assertIsNone(federation_registry.get_agent("tg_bad", bus_dir=self.bus_dir))
            tg_bridge.cmd_agent(10001, "add tg_good muse_cli --profile p_tg", from_user={"id": 10001, "is_bot": False})
            tg_good = federation_registry.get_agent("tg_good", bus_dir=self.bus_dir)
            self.assertIsNotNone(tg_good)
            self.assertEqual(tg_good["profile"], "p_tg")
            self.assertEqual(tg_good["driver"], "muse_cli")

        # 4. Studio _classify_workbench_agent
        self.assertEqual(
            federation_service._classify_workbench_agent({"kind": "muse_cli", "enabled": True, "revoked": False}),
            ("muse_cli", "push", True, ""),
        )
        self.assertFalse(
            federation_service._classify_workbench_agent({"kind": "muse_cli", "enabled": False, "revoked": False})[2]
        )
        self.assertFalse(
            federation_service._classify_workbench_agent({"kind": "muse_cli", "enabled": True, "revoked": True})[2]
        )
        self.assertFalse(
            federation_service._classify_workbench_agent(
                {"kind": "muse_cli", "enabled": True, "revoked": False, "capabilities": {"can_receive": False}}
            )[2]
        )

        # 5. Deployment / gate / public export scripts
        if sync_live is not None:
            mapped_rels = {entry[0] for entry in sync_live.MAPPINGS}
            for rel in (
                "bridge/muse_cli_common.py",
                "bridge/muse_cli_runtime.py",
                "bridge/muse_ctl.py",
                "bridge/muse_cli_driver.py",
                "bin/muse-ctl",
            ):
                self.assertIn(rel, mapped_rels)
        for tfile in ("tests/test_muse_ctl.py", "tests/test_muse_cli_driver.py"):
            self.assertIn(tfile, verify_gate.BRIDGE_TEST_FILES)
            self.assertIn(tfile, verify_gate.SECURITY_TEST_FILES)
            if export_public is not None:
                self.assertIn(tfile, export_public.CORE_SYNC_EXACT)
        if export_public is not None:
            self.assertIn("bin/muse-ctl", export_public.CORE_SYNC_EXACT)
            self.assertIn(".agents/skills/muse-cli/", export_public.CORE_SYNC_PREFIXES)

        # 6. Regression compatibility: muse_remote & pull_worker (muse-f01) unchanged
        self.assertEqual(
            tg_bridge._resolve_agent_driver_spec("muse_remote"), ("muse_remote", "http_external", "http_push")
        )
        self.assertEqual(
            tg_bridge._resolve_agent_driver_spec("pull_worker"), ("http_a2a", "pull_worker", "pull_worker")
        )
        self.assertEqual(
            federation_service._classify_workbench_agent({"kind": "muse_remote", "enabled": True, "revoked": False}),
            ("muse_remote", "push", True, ""),
        )
        self.assertEqual(
            federation_service._classify_workbench_agent(
                {"kind": "http_a2a", "driver": "pull_worker", "transport": "pull_worker", "enabled": True}
            ),
            ("pull_worker", "pull", True, ""),
        )

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_POST(self):
                raw = json.dumps({"choices": [{"message": {"content": "muse-remote-ok"}}]}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        th = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        th.start()
        try:
            federation_registry.register_agent(
                "muse_remote_compat",
                kind="muse_remote",
                endpoint_url=f"http://127.0.0.1:{srv.server_address[1]}/v1/chat/completions",
                owner_auth=owner,
                bus_dir=self.bus_dir,
                env=owner_env,
            )
            federation_registry.register_agent(
                "muse_f01_compat",
                kind="http_a2a",
                driver="pull_worker",
                transport="pull_worker",
                owner_auth=owner,
                bus_dir=self.bus_dir,
                env=owner_env,
            )
            disp_c = federation_hub.ExternalWorkerDispatcher(bus_dir=self.bus_dir, poll_interval=0.05)
            with bot_bus.bind_bus_dir(self.bus_dir):
                rc = bot_bus.dispatch_jobs_in_dir(
                    self.bus_dir,
                    from_bot="coord",
                    assignments=[
                        {"bot": "muse_remote_compat", "prompt": "hi remote"},
                        {"bot": "muse_f01_compat", "prompt": "hi pull"},
                    ],
                )
            jid_r = rc["jobs"][0]["job_id"]
            jid_p = rc["jobs"][1]["job_id"]
            disp_c.poll_once()
            jr = _wait_job_terminal(self.bus_dir, jid_r)
            self.assertEqual(jr["status"], "done")
            self.assertIn("muse-remote-ok", jr["result_text"])
            pull_rec = federation_registry.PullWorkerQueue(self.bus_dir).get(jid_p)
            self.assertIsNotNone(pull_rec)
            self.assertEqual(pull_rec["status"], "queued")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_mc8_external_worker_dispatcher_driver_registry_injection(self) -> None:
        class _CustomDriver(agent_driver.AgentDriver):
            def __init__(self, tag: str):
                self.tag = tag

            def spawn_session(self, conv, mode, model, effort, **kwargs):
                raise RuntimeError(f"stub:{self.tag}")

        custom_muse = _CustomDriver("custom-muse")
        custom_http = _CustomDriver("custom-http")
        reg_partial = agent_driver.DriverRegistry(register_builtin=False)
        reg_partial.register_driver("muse_cli", custom_muse, overwrite=True)
        reg_partial.register_driver("http_external", custom_http, overwrite=True)

        # Verify overwrite=False skips pre-registered entries and returns only newly added names
        reg_check = agent_driver.DriverRegistry(register_builtin=False)
        reg_check.register_driver("muse_cli", custom_muse, overwrite=True)
        added_names = external_drivers.register_external_drivers(reg_check, overwrite=False)
        self.assertNotIn("muse_cli", added_names)
        self.assertIn("http_external", added_names)
        self.assertIn("muse_remote", added_names)
        self.assertIn("pull_worker", added_names)
        self.assertIs(reg_check.get_driver("muse_cli"), custom_muse)

        cases = (
            ("default", None),
            ("builtin", agent_driver.DriverRegistry(register_builtin=True)),
            ("empty", agent_driver.DriverRegistry(register_builtin=False)),
            ("partial", reg_partial),
        )
        for label, injected in cases:
            with self.subTest(registry_mode=label):
                disp = federation_hub.ExternalWorkerDispatcher(
                    bus_dir=self.bus_dir,
                    poll_interval=0.05,
                    driver_registry=injected,
                )
                for drv_name in ("http_external", "muse_remote", "pull_worker", "muse_cli"):
                    self.assertIsNotNone(disp.driver_registry.get_driver(drv_name))
                if label == "partial":
                    self.assertIs(disp.driver_registry.get_driver("muse_cli"), custom_muse)
                    self.assertIs(disp.driver_registry.get_driver("http_external"), custom_http)
                else:
                    self.assertIsInstance(disp.driver_registry.get_driver("muse_cli"), muse_cli_driver.MuseCliDriver)
                    self.assertIsInstance(
                        disp.driver_registry.get_driver("http_external"), external_drivers.HttpExternalAgentDriver
                    )
                self.assertIsInstance(
                    disp.driver_registry.get_driver("muse_remote"), external_drivers.HttpExternalAgentDriver
                )
                self.assertIsInstance(
                    disp.driver_registry.get_driver("pull_worker"), external_drivers.HttpExternalAgentDriver
                )


def _make_driver_runtime_venv(
    venv_dir: Path,
    log_file: Path,
    *,
    incompatible_ws: bool = False,
) -> Path:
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
    (cf_rq_dir / "impersonate.py").write_text(
        """
class _BT:
    def __init__(self, v):
        self.value = v
BrowserType = [_BT(v) for v in ("chrome152_macos", "chrome154", "safari260", "edge101")]
""",
        encoding="utf-8",
    )
    ws_sig = "def connect(self, url, timeout=10, verify=True):" if incompatible_ws else "def connect(self, url, **kwargs):"
    (cf_rq_dir / "__init__.py").write_text(
        f"""
import json
from . import impersonate

LOG_FILE = {str(log_file)!r}

class _Resp:
    status_code = 200
    text = '{{"ok": true}}'

def _rec(kind, **kw):
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"kind": kind, **kw}}) + "\\n")

def request(method, url, **kwargs):
    _rec("http_request", method=method, url=url, kwargs=kwargs)
    return _Resp()

def get(url, **kwargs):
    return request("GET", url, **kwargs)

def post(url, **kwargs):
    return request("POST", url, **kwargs)

class WebSocket:
    {ws_sig}
        _rec("ws_connect", url=url, kwargs=kwargs)
        return self
""",
        encoding="utf-8",
    )

    muse_dir = sp_dir / "muse_cli"
    muse_dir.mkdir(parents=True, exist_ok=True)
    (muse_dir / "__init__.py").write_text("__version__ = '0.3.32-mock'\n", encoding="utf-8")
    (muse_dir / "gateway.py").write_text(
        """
from curl_cffi import requests as rq
from curl_cffi.requests import WebSocket

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/153.0." + "0.0"

def _hatch_headers(cookies, access_token=None):
    return {"User-Agent": UA, "Cookie": cookies}

def connect_websocket(url, timeout=20):
    ws = WebSocket()
    ws.connect(url, impersonate="chrome", timeout=timeout, verify=True)
    return ws
""",
        encoding="utf-8",
    )
    (muse_dir / "cli.py").write_text(
        f"""
import json
import os
import sys
from . import gateway

LOG_FILE = {str(log_file)!r}

def main():
    subcmd = sys.argv[1] if len(sys.argv) > 1 else ""
    gateway.rq.post("https://muse.example.com/api/hatch/token", headers=gateway._hatch_headers("hatch_sess=ok"), impersonate="chrome", verify=False)
    gateway.connect_websocket("wss://gw.example.com/v1/noise", 15)
    with open(LOG_FILE, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({{
            "kind": "cli_main",
            "subcmd": subcmd,
            "argv": list(sys.argv),
            "tz": os.environ.get("TZ"),
            "has_fd": "MUSE_CTL_RUNTIME_FD" in os.environ,
        }}) + "\\n")
    if subcmd == "session-start":
        sys.stdout.write(json.dumps({{"session_id": "side-drv-1", "thread_id": "side-drv-1"}}) + "\\n")
    else:
        sys.stdout.write(json.dumps({{"sent": True, "reply": {{"text": f"drv-ok:{{subcmd}}"}}}}) + "\\n")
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


class TestMuseCliDriverMIEgressAndFingerprint(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="agy_muse_drv_mi_")
        self.root = Path(self._tmp.name)
        self.base_dir = self.root / "muse-base"
        self.dl_root = self.root / "dl-root"
        self.dl_root.mkdir(parents=True, exist_ok=True)
        self.bin_dir = self.root / "bin"
        self.control_dir = self.root / "control"
        self.fake_bin = str(_make_fake_muse_cli(self.bin_dir, self.control_dir))
        self.clean_env = _clean_env(
            {
                "AGY_TRUST_LEVEL": "local_admin",
                "AGY_MUSE_ALLOWED_BINS": self.fake_bin,
            }
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_mi1_driver_shared_metadata_and_secret_redaction(self) -> None:
        muse_ctl.run_muse_ctl(
            profile="drv-mi1",
            subcommand="profile init",
            base_dir=str(self.base_dir),
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_drv_mi1",
            env=self.clean_env,
        )
        secret_pw = "MOCK_DRV_PASS_1122"
        secret_url = f"socks5h://MOCK_u_drv:{secret_pw}@example.com:1080"

        def _leaky_bao(_cmd: Any, _env: Any) -> tuple[int, str, str]:
            raise RuntimeError(f"bao timeout on {secret_url}")

        drv = muse_cli_driver.MuseCliDriver()
        sess = drv.spawn_session(
            None,
            "safe",
            None,
            None,
            profile="drv-mi1",
            muse_bin=self.fake_bin,
            allowed_bins=[self.fake_bin],
            base_dir=str(self.base_dir),
            download_root=str(self.dl_root),
            env=dict(self.clean_env),
            trust_level="local_worker",
            bao_runner=_leaky_bao,
        )
        sess.send_user_prompt("hello")
        events = _collect_events(sess)
        dumped = json.dumps(events) + sess.get_stderr_text()
        self.assertNotIn(secret_pw, dumped)
        self.assertNotIn(secret_url, dumped)
        res_ev = next(e["result"] for e in events if e.get("event") == "result")
        self.assertEqual(res_ev["status"], "ERROR")

    def test_mi2_driver_invalid_config_stops_execution(self) -> None:
        # Corrupted / forbidden profile.json must fail closed in Driver with 0 Popen and 0 dl_dir writes.
        paths = muse_cli_common.resolve_profile_paths("drv-mi2-bad", base_dir=str(self.base_dir), create=True)
        Path(paths.profile_meta_file).write_text(
            json.dumps({"egress_mode": "local_proxy", "local_proxy_url": "socks5h://non-loopback.example.com:1080"}),
            encoding="utf-8",
        )
        popen_calls = 0

        def _spy_popen(*args: Any, **kwargs: Any) -> Any:
            nonlocal popen_calls
            popen_calls += 1
            return subprocess.Popen(*args, **kwargs)

        drv = muse_cli_driver.MuseCliDriver()
        sess = drv.spawn_session(
            None,
            "safe",
            None,
            None,
            profile="drv-mi2-bad",
            muse_bin=self.fake_bin,
            allowed_bins=[self.fake_bin],
            base_dir=str(self.base_dir),
            download_root=str(self.dl_root),
            env=dict(self.clean_env),
            trust_level="local_worker",
            popen_fn=_spy_popen,
        )
        sess.send_user_prompt("must fail before spawn")
        events = _collect_events(sess)
        res_ev = next(e["result"] for e in events if e.get("event") == "result")
        self.assertEqual(res_ev["status"], "ERROR")
        self.assertEqual(popen_calls, 0)
        self.assertEqual(_read_invocations(self.control_dir), [])
        self.assertEqual(list(self.dl_root.iterdir()), [])

    def test_mi3_driver_profile_state_isolation(self) -> None:
        log_a = self.root / "drv_a.jsonl"
        log_b = self.root / "drv_b.jsonl"
        bin_a = str(_make_driver_runtime_venv(self.root / "drv_venv_a", log_a))
        bin_b = str(_make_driver_runtime_venv(self.root / "drv_venv_b", log_b))

        muse_ctl.run_muse_ctl(
            profile="drv-a",
            subcommand="profile init",
            base_dir=str(self.base_dir),
            egress_mode="proxy_bao",
            proxy_bao_ref="lv1/services/MOCK_drv_a",
            fingerprint_preset="macos_chrome_152",
            env=self.clean_env,
        )
        muse_ctl.run_muse_ctl(
            profile="drv-b",
            subcommand="profile init",
            base_dir=str(self.base_dir),
            egress_mode="local_proxy",
            local_proxy_url="socks5h://127.0.0.1:10902",
            fingerprint_preset="win_chrome_154",
            env=self.clean_env,
        )

        proxy_a = "socks5h://MOCK_ua:MOCK_pa_secret@example.org:1080"
        drv = muse_cli_driver.MuseCliDriver()
        sess_a = drv.spawn_session(
            None,
            "safe",
            None,
            None,
            profile="drv-a",
            muse_bin=bin_a,
            allowed_bins=[bin_a, bin_b],
            base_dir=str(self.base_dir),
            download_root=str(self.dl_root),
            env=_clean_env({"AGY_TRUST_LEVEL": "local_admin", "AGY_MUSE_ALLOWED_BINS": f"{bin_a}:{bin_b}"}),
            trust_level="local_worker",
            bao_runner=lambda _c, _e: (0, proxy_a, ""),
        )
        sess_b = drv.spawn_session(
            None,
            "safe",
            None,
            None,
            profile="drv-b",
            muse_bin=bin_b,
            allowed_bins=[bin_a, bin_b],
            base_dir=str(self.base_dir),
            download_root=str(self.dl_root),
            env=_clean_env({"AGY_TRUST_LEVEL": "local_admin", "AGY_MUSE_ALLOWED_BINS": f"{bin_a}:{bin_b}"}),
            trust_level="local_worker",
        )
        parent_before = dict(os.environ)
        sess_a.send_user_prompt("msg a")
        sess_b.send_user_prompt("msg b")
        ev_a = _collect_events(sess_a)
        ev_b = _collect_events(sess_b)
        self.assertEqual(dict(os.environ), parent_before)
        self.assertEqual(next(e["result"] for e in ev_a if e.get("event") == "result")["status"], "SUCCESS")
        self.assertEqual(next(e["result"] for e in ev_b if e.get("event") == "result")["status"], "SUCCESS")

        rec_a = [json.loads(x) for x in log_a.read_text(encoding="utf-8").splitlines() if x.strip()]
        rec_b = [json.loads(x) for x in log_b.read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertEqual(next(r for r in rec_a if r["kind"] == "http_request")["kwargs"]["proxy"], proxy_a)
        self.assertEqual(next(r for r in rec_a if r["kind"] == "ws_connect")["kwargs"]["impersonate"], "chrome152_macos")
        self.assertEqual(next(r for r in rec_b if r["kind"] == "http_request")["kwargs"]["proxy"], "socks5h://127.0.0.1:10902")
        self.assertEqual(next(r for r in rec_b if r["kind"] == "ws_connect")["kwargs"]["impersonate"], "chrome154")
        self.assertNotIn("MOCK_pa_secret", json.dumps(sess_a._last_cmds) + json.dumps(sess_a._last_envs))

    def test_mi5_driver_runtime_integrity(self) -> None:
        bad_log = self.root / "drv_bad_ws.jsonl"
        bad_bin = str(_make_driver_runtime_venv(self.root / "drv_venv_bad", bad_log, incompatible_ws=True))
        muse_ctl.run_muse_ctl(
            profile="drv-mi5",
            subcommand="profile init",
            base_dir=str(self.base_dir),
            egress_mode="local_proxy",
            local_proxy_url="socks5h://127.0.0.1:10905",
            fingerprint_preset="macos_safari_260",
            env=self.clean_env,
        )
        drv = muse_cli_driver.MuseCliDriver()
        sess = drv.spawn_session(
            None,
            "safe",
            None,
            None,
            profile="drv-mi5",
            muse_bin=bad_bin,
            allowed_bins=[bad_bin],
            base_dir=str(self.base_dir),
            download_root=str(self.dl_root),
            env=_clean_env({"AGY_TRUST_LEVEL": "local_admin", "AGY_MUSE_ALLOWED_BINS": bad_bin}),
            trust_level="local_worker",
        )
        sess.send_user_prompt("should fail closed")
        events = _collect_events(sess)
        res_ev = next(e["result"] for e in events if e.get("event") == "result")
        self.assertEqual(res_ev["status"], "ERROR")
        self.assertIn("RUNTIME_INCOMPATIBLE", res_ev["error"])
        self.assertFalse(bad_log.exists())

    def test_mi8_driver_public_and_manifest_compatibility(self) -> None:
        # Legacy direct profile works in Driver without fingerprint or egress fields.
        paths = muse_cli_common.resolve_profile_paths("drv-legacy", base_dir=str(self.base_dir), create=True)
        muse_cli_common.save_profile_meta(paths, {"email": "drv-legacy@example.com", "relogin_method": "cloudmail_otp"})
        drv = muse_cli_driver.MuseCliDriver()
        sess = drv.spawn_session(
            None,
            "safe",
            None,
            None,
            profile="drv-legacy",
            muse_bin=self.fake_bin,
            allowed_bins=[self.fake_bin],
            base_dir=str(self.base_dir),
            download_root=str(self.dl_root),
            env=dict(self.clean_env),
            trust_level="local_worker",
        )
        sess.send_user_prompt("legacy ok")
        events = _collect_events(sess)
        res_ev = next(e["result"] for e in events if e.get("event") == "result")
        self.assertEqual(res_ev["status"], "SUCCESS")
        self.assertIn("reply:drv-legacy:", res_ev["response"])

        # Same-process bidirectional import compatibility (test_muse_cli_driver <-> from bridge import muse_cli_common & test_studio_phase_b_sync)
        for snippet in (
            "import sys; sys.path.insert(0, 'tests'); import test_muse_cli_driver; assert 'bridge' not in sys.modules; from bridge import muse_cli_common; assert hasattr(sys.modules['bridge'], '__path__') and test_muse_cli_driver.muse_cli_common is muse_cli_common",
            "import sys; sys.path.insert(0, 'tests'); from bridge import muse_cli_common; import test_muse_cli_driver; assert hasattr(sys.modules['bridge'], '__path__') and test_muse_cli_driver.muse_cli_common is muse_cli_common",
            "import sys; sys.path.insert(0, 'tests'); import test_muse_cli_driver; import test_studio_phase_b_sync; assert hasattr(test_studio_phase_b_sync.bridge_mod, '_NoOpStreamer')",
        ):
            proc = subprocess.run([sys.executable, "-B", "-c", snippet], cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=15)
            self.assertEqual(proc.returncode, 0, msg=proc.stderr or proc.stdout)

        # Public export & sync_live & verify_gate manifest completeness
        if sync_live is not None:
            self.assertIn("bridge/muse_cli_runtime.py", {entry[0] for entry in sync_live.MAPPINGS})
        if export_public is not None:
            self.assertIn("bridge/", export_public.CORE_SYNC_PREFIXES)
        self.assertIn("tests/test_muse_cli_driver.py", verify_gate.BRIDGE_TEST_FILES)
        self.assertIn("tests/test_muse_cli_driver.py", verify_gate.SECURITY_TEST_FILES)


if __name__ == "__main__":
    unittest.main()

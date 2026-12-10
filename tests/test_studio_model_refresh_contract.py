#!/usr/bin/env python3
"""Prod-Release P1-P4 / P8 Contract Tests for Non-Blocking Model Catalog & Studio API Fallbacks."""

from __future__ import annotations

import concurrent.futures
import io
import json
import logging
import os
from pathlib import Path
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

import aiohttp
from aiohttp.test_utils import TestClient, TestServer

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bot_bus  # noqa: E402
import gateway_adapter  # noqa: E402
from studio.auth import (  # noqa: E402
    StudioAuthManager,
    hash_password_scrypt,
    save_users_file_atomic,
)
from studio.data_sources import StudioDataSources  # noqa: E402
from studio.server import BOT_CONTROL_KEY, CHAT_SERVICE_KEY, create_app  # noqa: E402
from tests.test_gateway_adapter import _load_isolated_bridge  # noqa: E402
from tests.test_native_model_migration import _bind_account_cache  # noqa: E402

BOT_TOKEN_TEST = "123456789:EXAMPLE_P1P8_MODEL_REFRESH_0001"
ADMIN_UID = 111111111
READONLY_UID = 222222222
ONLINE_BOT = "example_refresh_bot"
OFFLINE_BOT = "example_offline_bot"
ADMIN_PASS = "EXAMPLE_P1P8_ADMIN_PASS_01"
RO_PASS = "EXAMPLE_P1P8_RO_PASS_01"


class _ControlledClock:
    """Deterministic positive monotonic clock for testing TTL, cooldown, and deadlines."""

    def __init__(self, start: float = 1000.0) -> None:
        self._lock = threading.Lock()
        self._now = float(start)

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, delta_s: float) -> float:
        with self._lock:
            self._now += float(delta_s)
            return self._now


def _write_gateways_file(path: Path, count: int = 15, *, static_models: bool = False) -> None:
    gateways = []
    for idx in range(count):
        gw: dict[str, object] = {
            "id": f"gw_{idx:02d}",
            "name": f"Gateway {idx:02d}",
            "base_url": f"https://gw{idx:02d}.example.invalid/v1",
            "dialect": "openai_strict",
            "enabled": True,
            "api_key_cmd": [sys.executable, "-c", "print('MOCK_CMD_KEY')"],
            "models": [f"static-gw{idx:02d}-m1"] if static_models else [],
        }
        gateways.append(gw)
    path.write_text(json.dumps({"gateways": gateways}), encoding="utf-8")


def _isolated_bridge_with_state(tmp: Path, gw_file: Path):
    proj_dir = tmp / "repos" / "proj-alpha"
    proj_dir.mkdir(parents=True, exist_ok=True)
    projects_dir = tmp / "projects"
    projects_dir.mkdir(parents=True, exist_ok=True)
    (projects_dir / "proj-alpha.json").write_text(
        json.dumps(
            {
                "id": "proj-alpha",
                "name": "Project Alpha",
                "projectResources": {"resources": [{"folderUri": f"file://{proj_dir}"}]},
            }
        ),
        encoding="utf-8",
    )
    bridge = _load_isolated_bridge(
        str(tmp),
        {
            "AGY_AGENT_DRIVER": "agy",
            "AGY_TG_GATEWAYS_FILE": str(gw_file),
        },
    )
    bridge.GATEWAYS_FILE = str(gw_file)
    bridge.GATEWAYS_JSON = ""
    bridge.PROJECTS_DIR = str(projects_dir)
    bridge.WORKDIR = str(proj_dir)
    bridge.BOT_META = {"handle": ONLINE_BOT, "username": ONLINE_BOT, "first_name": "RefreshBot"}
    bridge.state[bridge.PRIMARY_SCOPE_KEY] = {
        "model": None,
        "effort": None,
        "project": "proj-alpha",
        "workdir": str(proj_dir),
    }
    bridge.save_state = lambda: None
    return bridge, proj_dir, projects_dir


class TestStudioModelRefreshContract(unittest.TestCase):
    """P1, P2, P3, P8 backend non-blocking catalog refresh & boundary tests."""

    def test_P1_meta_config_do_not_wait_for_gateway_or_native_discovery(self) -> None:
        cases = [
            ("cold_no_static", False, "cold"),
            ("cold_with_static", True, "cold"),
            ("stale_with_static", True, "stale"),
        ]
        for label, has_static, native_mode in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                gw_file = tmp / "gateways.json"
                _write_gateways_file(gw_file, count=15, static_models=has_static)
                bridge, _, _ = _isolated_bridge_with_state(tmp, gw_file)
                mgr = _bind_account_cache(self, bridge, td)

                if native_mode == "stale":
                    owner = mgr.active_cache_owner()
                    mgr.publish_catalog(
                        owner,
                        [{"id": "gemini-4-neon", "display_name": "Gemini 4 Neon", "provenance": "native"}],
                        "success",
                        observed_at_epoch=time.time() - 12000.0,
                    )

                probe_release = threading.Event()
                cli_release = threading.Event()
                sync_probe_threads: list[int] = []
                sync_key_threads: list[int] = []

                def _blocking_http(url, **_kwargs):
                    sync_probe_threads.append(threading.get_ident())
                    probe_release.wait(timeout=5.0)
                    return SimpleNamespace(
                        status_code=200,
                        json=lambda: {"data": [{"id": "discovered-1"}]},
                    )

                def _blocking_subproc(argv, **_kwargs):
                    if len(argv) >= 2 and argv[1] == "models":
                        sync_probe_threads.append(threading.get_ident())
                        cli_release.wait(timeout=5.0)
                        return SimpleNamespace(
                            returncode=0,
                            stdout="gemini-4-hydrogen-high\tHydrogen High\n",
                        )
                    sync_key_threads.append(threading.get_ident())
                    return SimpleNamespace(returncode=0, stdout="MOCK_KEY")

                caller_tid = threading.get_ident()
                with (
                    mock.patch.object(gateway_adapter.requests, "get", side_effect=_blocking_http),
                    mock.patch.object(gateway_adapter.subprocess, "run", side_effect=_blocking_subproc),
                    mock.patch.object(bridge.subprocess, "run", side_effect=_blocking_subproc),
                ):
                    try:
                        for endpoint in ("/ipc/meta", "/ipc/bot/config", "providers_catalog"):
                            with self.subTest(endpoint=endpoint):
                                t0 = time.monotonic()
                                if endpoint == "/ipc/meta":
                                    payload = bridge._studio_ipc_get_meta()
                                    self.assertTrue(payload["projects"])
                                    self.assertIn("proj-alpha", [p["id"] for p in payload["projects"]])
                                    self.assertTrue(payload["efforts"])
                                    if has_static:
                                        self.assertIn("static-gw00-m1", [m["id"] for m in payload["models"]])
                                    if native_mode == "stale":
                                        self.assertIn("gemini-4-neon", [m["id"] for m in payload["models"]])
                                elif endpoint == "/ipc/bot/config":
                                    payload = bridge._studio_ipc_get_bot_config()
                                    self.assertTrue(payload["projects"])
                                    self.assertIn("proj-alpha", [p["id"] for p in payload["projects"]])
                                    self.assertTrue(payload["efforts"])
                                else:
                                    provs = bridge._get_agy_providers_catalog(force_refresh=False)
                                    self.assertIsInstance(provs, list)
                                elapsed = time.monotonic() - t0
                                self.assertLess(elapsed, 1.0, f"{endpoint} blocked for {elapsed:.3f}s")
                                # Events are still NOT released — caller thread must never execute probe/CLI/key_cmd
                                self.assertFalse(probe_release.is_set())
                                self.assertFalse(cli_release.is_set())
                                self.assertNotIn(caller_tid, sync_probe_threads)
                                self.assertNotIn(caller_tid, sync_key_threads)
                    finally:
                        probe_release.set()
                        cli_release.set()
                        # Let background threads unwind cleanly before TempDir cleanup
                        time.sleep(0.05)

    def test_P2_singleflight_debounce_failure_recovery_and_config_generation_fence(self) -> None:
        clock = _ControlledClock(1000.0)
        rt = gateway_adapter.GatewayRuntimeState(
            catalog_ttl_s=90.0,
            max_catalog_workers=4,
            catalog_batch_deadline_s=15.0,
            catalog_refresh_cooldown_s=10.0,
        )
        gws = {
            f"gw_{i:02d}": gateway_adapter.GatewayConfig(
                id=f"gw_{i:02d}",
                name=f"GW {i:02d}",
                base_url=f"https://gw{i:02d}.example.invalid/v1",
                models=(f"static-{i:02d}",),
                enabled=True,
            )
            for i in range(10)
        }

        with mock.patch.object(gateway_adapter.time, "monotonic", side_effect=clock):
            # 1. 50 concurrent non-blocking reads while first wave hangs/fails
            probe_gate = threading.Event()
            active_workers = 0
            max_workers_seen = 0
            probe_count = 0
            w_lock = threading.Lock()
            should_fail = True

            def _probe(url, **_kwargs):
                nonlocal active_workers, max_workers_seen, probe_count
                with w_lock:
                    probe_count += 1
                    active_workers += 1
                    max_workers_seen = max(max_workers_seen, active_workers)
                try:
                    probe_gate.wait(timeout=2.0)
                    if should_fail:
                        raise RuntimeError("transient upstream outage")
                    return SimpleNamespace(
                        status_code=200,
                        json=lambda: {"data": [{"id": "live-m1"}]},
                    )
                finally:
                    with w_lock:
                        active_workers -= 1

            with mock.patch.object(gateway_adapter.requests, "get", side_effect=_probe):
                with concurrent.futures.ThreadPoolExecutor(max_workers=20) as caller_pool:
                    futs = [
                        caller_pool.submit(
                            rt.refresh_gateway_catalogs,
                            gws,
                            force_refresh=False,
                            non_blocking=True,
                        )
                        for _ in range(50)
                    ]
                    results = [f.result(timeout=2.0) for f in futs]

                # While probe is STILL blocked, read lock is NOT held and cached reads work immediately
                snap_while_blocked = rt.get_cached_gateway_catalogs(gws)
                self.assertEqual(len(snap_while_blocked), 10)
                self.assertEqual(len(results), 50)
                # Single-flight: only 1 batch in flight!
                with rt._lock:
                    self.assertLessEqual(len(rt._inflight_batches), 1)

                probe_gate.set()
                # Wait for background batch to settle
                deadline = time.time() + 3.0
                while time.time() < deadline:
                    with rt._lock:
                        if not rt._inflight_batches:
                            break
                    time.sleep(0.01)

                self.assertEqual(probe_count, 10, "50 concurrent reads must coalesce to 1 batch of 10 probes")
                self.assertLessEqual(max_workers_seen, 4)

                # 2. Failure released in-flight; within cooldown (<10s), NO retry storm
                clock.advance(5.0)
                for _ in range(10):
                    rt.refresh_gateway_catalogs(gws, force_refresh=False, non_blocking=True)
                time.sleep(0.03)
                self.assertEqual(probe_count, 10, "No retry probes allowed during cooldown")

                # 3. Past cooldown (>=10s), retry succeeds and publishes atomically
                should_fail = False
                clock.advance(6.0)  # +11s total
                rt.refresh_gateway_catalogs(gws, force_refresh=False, non_blocking=True)
                deadline = time.time() + 3.0
                while time.time() < deadline:
                    with rt._lock:
                        if not rt._inflight_batches and len(rt._catalog_cache) == 10:
                            break
                    time.sleep(0.01)
                self.assertEqual(probe_count, 20)

            # 4. Caller mutating returned list must NOT pollute cache
            cat_copy = rt.get_cached_gateway_catalogs(gws)
            cat_copy["gw_00"].append("tampered-model")
            cat_copy["gw_00"].clear()
            cat_fresh = rt.get_cached_gateway_catalogs(gws)
            self.assertIn("live-m1", cat_fresh["gw_00"])
            self.assertNotIn("tampered-model", cat_fresh["gw_00"])

            # 5. Config generation fence: stale gen=1 probe finishing after config change/disable/delete
            old_probe_entered = threading.Event()
            old_probe_release = threading.Event()

            def _stale_gen_probe(url, **_kwargs):
                old_probe_entered.set()
                old_probe_release.wait(timeout=3.0)
                return SimpleNamespace(
                    status_code=200,
                    json=lambda: {"data": [{"id": "stale-forbidden-model"}, {"id": "live-ok"}]},
                )

            clock.advance(100.0)  # expire TTL
            with mock.patch.object(gateway_adapter.requests, "get", side_effect=_stale_gen_probe):
                rt.refresh_gateway_catalogs(
                    {"gw_00": gws["gw_00"], "gw_01": gws["gw_01"]},
                    force_refresh=False,
                    non_blocking=True,
                )
                self.assertTrue(old_probe_entered.wait(timeout=2.0))

                # Mutate gw_00 to exclude "stale-forbidden-model", disable gw_01, delete gw_02+
                mutated_gws = {
                    "gw_00": gateway_adapter.GatewayConfig(
                        id="gw_00",
                        name="GW 00 Updated",
                        base_url="https://gw00-v2.example.invalid/v1",
                        exclude_models=("stale-forbidden-*",),
                        models=("new-static",),
                        enabled=True,
                    ),
                    "gw_01": gateway_adapter.GatewayConfig(
                        id="gw_01",
                        name="GW 01 Disabled",
                        base_url="https://gw01.example.invalid/v1",
                        enabled=False,
                    ),
                }
                rt.sync_gateways(mutated_gws)
                old_probe_release.set()
                time.sleep(0.05)

            after = rt.get_cached_gateway_catalogs(mutated_gws)
            self.assertNotIn("gw_01", after)
            self.assertNotIn("stale-forbidden-model", after["gw_00"])
            self.assertNotIn("live-ok", after["gw_00"])
            self.assertEqual(["new-static"], after["gw_00"])

    def test_P3_force_refresh_is_bounded_and_preserves_driver_catalog_contract(self) -> None:
        clock = _ControlledClock(2000.0)
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            gw_file = tmp / "gateways.json"
            gws_list = []
            for idx in range(12):
                gws_list.append(
                    {
                        "id": f"gw_{idx:02d}",
                        "name": f"GW {idx:02d}",
                        "base_url": f"https://gw{idx:02d}.example.invalid/v1",
                        "enabled": True,
                        "models": ["shared-model", "gemini-4-neon"] if idx == 0 else (["shared-model"] if idx == 1 else []),
                    }
                )
            # 1 failing, 1 disabled, 1 static-only (with forbidden key cmd), 1 hanging
            gws_list.append(
                {
                    "id": "gw_fail",
                    "name": "GW Fail",
                    "base_url": "https://gwfail.example.invalid/v1",
                    "enabled": True,
                    "models": ["fail-fallback"],
                }
            )
            gws_list.append(
                {
                    "id": "gw_disabled",
                    "name": "GW Disabled",
                    "base_url": "https://gwdis.example.invalid/v1",
                    "enabled": False,
                    "models": ["disabled-secret-m"],
                }
            )
            gws_list.append(
                {
                    "id": "gw_static",
                    "name": "GW Static",
                    "base_url": "https://gwstatic.example.invalid/v1",
                    "enabled": True,
                    "static_models_only": True,
                    "api_key_cmd": ["false"],
                    "models": ["static-only-m", "excluded-m"],
                    "exclude_models": ["excluded-*"],
                }
            )
            gws_list.append(
                {
                    "id": "gw_hang",
                    "name": "GW Hang",
                    "base_url": "https://gwhang.example.invalid/v1",
                    "enabled": True,
                    "models": [],
                }
            )
            gw_file.write_text(json.dumps({"gateways": gws_list}), encoding="utf-8")

            bridge, _, _ = _isolated_bridge_with_state(tmp, gw_file)
            bridge.agy_native_models = lambda use_cache=True, non_blocking=False: [
                ("gemini-4-neon", "Gemini 4 Neon")
            ]

            # 1. Pre-populate fresh cache so force_refresh=True must bypass valid TTL
            with mock.patch.object(gateway_adapter.time, "monotonic", side_effect=clock):
                with mock.patch.object(
                    gateway_adapter.requests,
                    "get",
                    return_value=SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "old-ttl-model"}]}),
                ):
                    gws_map = bridge._get_gateways_map()
                    bridge._gateway_runtime.refresh_gateway_catalogs(
                        {k: v for k, v in gws_map.items() if k != "gw_hang"},
                        force_refresh=True,
                    )

                # Advance clock by only 5s (< 90s TTL): normal read would use cache; force_refresh=True MUST bypass TTL!
                clock.advance(5.0)

                hang_release = threading.Event()
                active_cnt = 0
                max_concurrent = 0
                cnt_lock = threading.Lock()
                probe_urls: list[str] = []

                def _controlled_probe(url, **_kwargs):
                    nonlocal active_cnt, max_concurrent
                    if "gwstatic" in url:
                        raise AssertionError("static_models_only gateway must never issue HTTP probe")
                    with cnt_lock:
                        probe_urls.append(url)
                        active_cnt += 1
                        max_concurrent = max(max_concurrent, active_cnt)
                    try:
                        if "gwfail" in url:
                            raise OSError("upstream 502")
                        if "gwhang" in url:
                            # Advance fake clock past deadline so bounded wait exits cleanly
                            clock.advance(16.0)
                            hang_release.wait(timeout=3.0)
                            return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "too-late"}]})
                        time.sleep(0.01)
                        return SimpleNamespace(
                            status_code=200,
                            json=lambda: {"data": [{"id": "fresh-model-v2"}]},
                        )
                    finally:
                        with cnt_lock:
                            active_cnt -= 1

                def _forbid_key_cmd(*_a, **_kw):
                    raise AssertionError("api_key_cmd must never run for static_models_only gateway")

                try:
                    with (
                        mock.patch.object(gateway_adapter.requests, "get", side_effect=_controlled_probe),
                        mock.patch.object(gateway_adapter.subprocess, "run", side_effect=_forbid_key_cmd),
                    ):
                        t0 = time.perf_counter()
                        models = bridge.agy_models(include_gateways=True, force_refresh=True)
                        elapsed_real = time.perf_counter() - t0
                finally:
                    hang_release.set()

                self.assertLess(elapsed_real, 2.0, "Bounded deadline exit must not wait on hanging tail task")
                self.assertLessEqual(max_concurrent, 4, "Worker concurrency must stay <= K=4")
                self.assertFalse(any("gwstatic" in u for u in probe_urls))
                self.assertFalse(any("gwdis" in u for u in probe_urls))

                slugs = [s for s, _ in models]
                # Disambiguation & filter & enabled checks
                self.assertIn("gw:gw_00:gemini-4-neon", slugs)
                self.assertIn("gw:gw_00:shared-model", slugs)
                self.assertIn("gw:gw_01:shared-model", slugs)
                self.assertIn("static-only-m", slugs)
                self.assertNotIn("excluded-m", slugs)
                self.assertNotIn("disabled-secret-m", slugs)
                self.assertNotIn("too-late", slugs)
                self.assertIn("fail-fallback", slugs)

                # 2. include_gateways=False must schedule zero gateway probes
                probe_urls.clear()
                with mock.patch.object(gateway_adapter.requests, "get", side_effect=_controlled_probe):
                    only_native = bridge.agy_models(include_gateways=False, force_refresh=False)
                self.assertEqual([("gemini-4-neon", "Gemini 4 Neon")], only_native)
                self.assertEqual([], probe_urls)

                # 3. PiDriver mode never injects agy gateways
                fake_pi = SimpleNamespace(
                    list_pi_models=lambda: [("pi-prov/pi-model-1", "Pi Model 1")],
                    list_pi_providers=lambda: [{"id": "pi-prov", "models": [{"slug": "pi-prov/pi-model-1"}]}],
                )
                with (
                    mock.patch.object(bridge, "pi_driver", fake_pi),
                    mock.patch.dict(os.environ, {"AGY_AGENT_DRIVER": "pi"}),
                    mock.patch.object(
                        bridge, "_get_gateways_map", side_effect=AssertionError("Pi mode must not touch gateways")
                    ),
                ):
                    pi_models = bridge.agy_models(include_gateways=True, force_refresh=False)
                self.assertEqual([("pi-prov/pi-model-1", "Pi Model 1")], pi_models)

            # 4. Write validation (PATCH) still rejects disabled, excluded, invalid `gw:`, and discovery failure
            with mock.patch.object(bridge, "_get_gateways_map", return_value=gws_map):
                self.assertFalse(bridge.studio_ipc_handlers._is_allowed_bot_config_model("gw:gw_disabled:disabled-secret-m"))
                self.assertFalse(bridge.studio_ipc_handlers._is_allowed_bot_config_model("gw:gw_static:excluded-m"))
                self.assertFalse(bridge.studio_ipc_handlers._is_allowed_bot_config_model("gw:nonexistent:any-model"))
                with mock.patch.object(gateway_adapter.requests, "get", side_effect=OSError("discovery down")):
                    self.assertFalse(bridge.studio_ipc_handlers._is_allowed_bot_config_model("gw:gw_02:arbitrary-unverified"))

            # 5. Controlled-clock 15 x 3.5s parallel batch <= ceil(15/4)*3.5 + 1 = 15s
            rt_15 = gateway_adapter.GatewayRuntimeState(
                catalog_ttl_s=90.0,
                max_catalog_workers=4,
                catalog_batch_deadline_s=15.0,
            )
            gws_15 = {
                f"g15_{i:02d}": gateway_adapter.GatewayConfig(
                    id=f"g15_{i:02d}",
                    name=f"G15 {i:02d}",
                    base_url=f"https://g15-{i:02d}.example.invalid/v1",
                    enabled=True,
                )
                for i in range(15)
            }
            clock_15 = _ControlledClock(3000.0)
            wave_lock = threading.Lock()
            wave_done = 0
            wave_max_c = 0
            wave_cur_c = 0

            def _probe_3_5s(url, **_kw):
                nonlocal wave_done, wave_max_c, wave_cur_c
                with wave_lock:
                    wave_cur_c += 1
                    wave_max_c = max(wave_max_c, wave_cur_c)
                try:
                    time.sleep(0.01)
                    with wave_lock:
                        wave_done += 1
                        if wave_done % 4 == 1:
                            clock_15.advance(3.5)
                    return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "m35"}]})
                finally:
                    with wave_lock:
                        wave_cur_c -= 1

            with mock.patch.object(gateway_adapter.time, "monotonic", side_effect=clock_15):
                start_fake = clock_15()
                res_15 = rt_15.refresh_gateway_catalogs(
                    gws_15, force_refresh=True, http_get=_probe_3_5s
                )
                elapsed_fake = clock_15() - start_fake
            self.assertEqual(len(res_15), 15)
            self.assertTrue(all(v == ["m35"] for v in res_15.values()))
            self.assertLessEqual(wave_max_c, 4)
            self.assertLessEqual(elapsed_fake, 15.0)

    def test_P8_refresh_errors_redact_and_public_export_preserves_boundaries(self) -> None:
        secret_marker = "sk-" + "SYNTH_P8_CREDENTIAL_MARKER_998877"
        secret_url = "https://alice:topsecretpass@example.com/v1?api_key=" + secret_marker
        priv_path = "/home/" + "alice/.env"
        log_buf = io.StringIO()
        handler = logging.StreamHandler(log_buf)
        gw_logger = logging.getLogger("agy.gateway_adapter")
        gw_logger.addHandler(handler)
        bridge_logs: list[str] = []

        try:
            with tempfile.TemporaryDirectory() as td:
                tmp = Path(td)
                gw_file = tmp / "gateways.json"
                _write_gateways_file(gw_file, count=1, static_models=False)
                bridge, _, _ = _isolated_bridge_with_state(tmp, gw_file)
                bridge.log = lambda msg: bridge_logs.append(str(msg))
                _bind_account_cache(self, bridge, td)

                def _leaky_http(*_a, **_kw):
                    raise RuntimeError(f"boom url={secret_url} path={priv_path} token={secret_marker}")

                def _leaky_native(*_a, **_kw):
                    raise RuntimeError(f"native boom path={priv_path} token={secret_marker}")

                rt = gateway_adapter.GatewayRuntimeState()
                gws = bridge._get_gateways_map()
                with mock.patch.object(gateway_adapter.requests, "get", side_effect=_leaky_http):
                    rt.refresh_gateway_catalogs(gws, force_refresh=True, non_blocking=False)

                with (
                    mock.patch.object(bridge, "agy_native_models", side_effect=_leaky_native),
                    mock.patch.object(gateway_adapter.requests, "get", side_effect=_leaky_http),
                ):
                    meta = bridge._studio_ipc_get_meta()
                    cfg = bridge._studio_ipc_get_bot_config()
                    bridge._warmup_models_cache()

                combined_logs = log_buf.getvalue() + "\n" + "\n".join(bridge_logs)
                combined_json = json.dumps({"meta": meta, "cfg": cfg})
                for forbidden in (secret_marker, "topsecretpass", "alice:topsecretpass", priv_path, "Traceback"):
                    self.assertNotIn(forbidden, combined_logs)
                    self.assertNotIn(forbidden, combined_json)
        finally:
            gw_logger.removeHandler(handler)

        # Public export boundary check:
        # - In private repo (where host-private scripts/export_public.py exists), assert whitelist coverage.
        # - In exported public repo (where scripts/export_public.py is intentionally omitted), assert all files landed.
        expected_public_files = (
            "tests/test_studio_model_refresh_contract.py",
            "webui/src/botEventScheduler.ts",
            "webui/src/workspaceMetaRefresh.ts",
            "webui/tests/workspaceMetaRefresh.test.mjs",
            "webui/tests/appBotEvents.test.mjs",
        )
        export_script = REPO_ROOT / "scripts" / "export_public.py"
        if export_script.exists():
            import export_public  # noqa: E402

            self.assertIn("tests/test_studio_model_refresh_contract.py", export_public.CORE_SYNC_EXACT)
            for rel in expected_public_files[1:]:
                self.assertTrue(
                    any(rel.startswith(prefix) for prefix in export_public.CORE_SYNC_PREFIXES),
                    f"{rel} must be covered by CORE_SYNC_PREFIXES",
                )
        else:
            for rel in expected_public_files:
                self.assertTrue((REPO_ROOT / rel).is_file(), f"exported public repo missing {rel}")

    def test_B1_subset_catalog_reads_and_patch_validation_do_not_evict_peers_or_invalidate_inflight(
        self,
    ) -> None:
        clock = _ControlledClock(4000.0)
        rt = gateway_adapter.GatewayRuntimeState(
            catalog_ttl_s=90.0,
            max_catalog_workers=4,
            catalog_batch_deadline_s=5.0,
            catalog_refresh_cooldown_s=0.0,
        )
        gws = {
            "gw_a": gateway_adapter.GatewayConfig(
                id="gw_a",
                name="GW A",
                base_url="https://gwa.example.invalid/v1",
                models=("static-a",),
                enabled=True,
            ),
            "gw_b": gateway_adapter.GatewayConfig(
                id="gw_b",
                name="GW B",
                base_url="https://gwb.example.invalid/v1",
                models=("static-b",),
                enabled=True,
            ),
        }
        with mock.patch.object(gateway_adapter.time, "monotonic", side_effect=clock):
            rt.sync_gateways(gws)
            gen_initial = rt.config_generation
            with rt._lock:
                rt._catalog_cache["gw_a"] = (clock(), ["dyn-a"])
                rt._catalog_hashes["gw_a"] = rt._config_hashes["gw_a"]
                rt._catalog_cache["gw_b"] = (clock(), ["dyn-b"])
                rt._catalog_hashes["gw_b"] = rt._config_hashes["gw_b"]
                rt._key_cache["gw_b"] = (time.time(), "KEY_B_MASKED")
            rt.update_quirks("gw_b", {"strip_stream_options": True}, dialect="openai_strict")

            # 1. Subset read on gw_a must NOT evict gw_b's catalog/key/quirks or bump generation
            sub_a = rt.get_cached_gateway_catalogs({"gw_a": gws["gw_a"]})
            self.assertEqual({"gw_a": ["dyn-a"]}, sub_a)
            self.assertEqual(gen_initial, rt.config_generation)
            after_all = rt.get_cached_gateway_catalogs(gws)
            self.assertEqual({"gw_a": ["dyn-a"], "gw_b": ["dyn-b"]}, after_all)
            self.assertEqual({"strip_stream_options": True}, rt.get_quirks("gw_b", dialect="openai_strict"))
            with rt._lock:
                self.assertIn("gw_b", rt._key_cache)

            # 2. Full in-flight refresh on A+B must NOT be invalidated by subset read or PATCH validation
            clock.advance(120.0)  # expire TTL
            probe_entered = threading.Event()
            probe_release = threading.Event()

            def _blocking_probe(url, **_kwargs):
                probe_entered.set()
                probe_release.wait(timeout=3.0)
                if "gwa" in url:
                    return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "live-a"}]})
                return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "live-b"}]})

            try:
                rt.refresh_gateway_catalogs(
                    gws, force_refresh=False, non_blocking=True, http_get=_blocking_probe
                )
                self.assertTrue(probe_entered.wait(timeout=2.0))

                # Subset reads & bridge PATCH validation while full batch is in flight
                self.assertEqual(
                    {"gw_a": ["dyn-a"]},
                    rt.get_cached_gateway_catalogs({"gw_a": gws["gw_a"]}),
                )
                self.assertEqual(gen_initial, rt.config_generation)
                with tempfile.TemporaryDirectory() as td:
                    tmp = Path(td)
                    gw_file = tmp / "gateways.json"
                    gw_file.write_text(
                        json.dumps(
                            {
                                "gateways": [
                                    {
                                        "id": "gw_a",
                                        "name": "GW A",
                                        "base_url": "https://gwa.example.invalid/v1",
                                        "models": ["static-a"],
                                        "enabled": True,
                                    },
                                    {
                                        "id": "gw_b",
                                        "name": "GW B",
                                        "base_url": "https://gwb.example.invalid/v1",
                                        "models": ["static-b"],
                                        "enabled": True,
                                    },
                                ]
                            }
                        ),
                        encoding="utf-8",
                    )
                    bridge, _, _ = _isolated_bridge_with_state(tmp, gw_file)
                    bridge._gateway_runtime = rt
                    self.assertTrue(
                        bridge.studio_ipc_handlers._is_allowed_bot_config_model("gw:gw_a:dyn-a")
                    )
                    self.assertTrue(
                        bridge.studio_ipc_handlers._is_allowed_bot_config_model("gw:gw_b:dyn-b")
                    )
            finally:
                probe_release.set()

            deadline = time.time() + 3.0
            while time.time() < deadline:
                with rt._lock:
                    if not rt._inflight_batches:
                        break
                time.sleep(0.01)

            final_all = rt.get_cached_gateway_catalogs(gws)
            self.assertEqual({"gw_a": ["live-a", "static-a"], "gw_b": ["live-b", "static-b"]}, final_all)
            self.assertEqual(gen_initial, rt.config_generation)

    def test_B2_global_bounded_workers_and_queue_across_generations_and_deadlines(self) -> None:
        # (a) Cross-generation churn while K=4 workers stay blocked
        rt_gen = gateway_adapter.GatewayRuntimeState(
            max_catalog_workers=4,
            max_catalog_queue_size=16,
            catalog_batch_deadline_s=2.0,
            catalog_refresh_cooldown_s=0.0,
        )
        release_gen = threading.Event()
        gen_cond = threading.Condition()
        active_gen = 0
        peak_gen = 0
        entered_gen = 0

        def _make_gws(suffix: str, count: int = 4) -> dict[str, gateway_adapter.GatewayConfig]:
            return {
                f"g{i}": gateway_adapter.GatewayConfig(
                    id=f"g{i}",
                    name=f"G{i}",
                    base_url=f"https://g{i}-{suffix}.example.invalid/v1",
                    models=(f"static-{suffix}-{i}",),
                    enabled=True,
                )
                for i in range(count)
            }

        def _held_http(url, **_kwargs):
            nonlocal active_gen, peak_gen, entered_gen
            with gen_cond:
                active_gen += 1
                entered_gen += 1
                peak_gen = max(peak_gen, active_gen)
                gen_cond.notify_all()
            try:
                release_gen.wait(timeout=4.0)
                return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "ok-m"}]})
            finally:
                with gen_cond:
                    active_gen -= 1
                    gen_cond.notify_all()

        try:
            gws_0 = _make_gws("v0", count=4)
            rt_gen.refresh_gateway_catalogs(gws_0, non_blocking=True, http_get=_held_http)
            with gen_cond:
                self.assertTrue(gen_cond.wait_for(lambda: entered_gen >= 4, timeout=2.0))

            # Churn 5 more generations while the initial 4 workers remain held
            latest_gws = gws_0
            for idx in range(1, 6):
                latest_gws = _make_gws(f"v{idx}", count=4)
                t0 = time.monotonic()
                snap = rt_gen.refresh_gateway_catalogs(
                    latest_gws, non_blocking=True, http_get=_held_http
                )
                self.assertLess(time.monotonic() - t0, 1.0)
                self.assertEqual(len(snap), 4)
                stats = rt_gen.catalog_worker_stats()
                self.assertLessEqual(stats["active_workers"], 4)
                self.assertLessEqual(stats["worker_threads"], 4)
                self.assertLessEqual(stats["pending_tasks"], rt_gen.max_catalog_queue_size)

            self.assertLessEqual(peak_gen, 4)
            # Ordinary IPC/cached read returns immediately without waiting on held workers
            t_read = time.monotonic()
            cached_snap = rt_gen.get_cached_gateway_catalogs(latest_gws)
            self.assertLess(time.monotonic() - t_read, 1.0)
            self.assertEqual(len(cached_snap), 4)
        finally:
            release_gen.set()
            with gen_cond:
                self.assertTrue(gen_cond.wait_for(lambda: active_gen == 0, timeout=3.0))

        # Wait briefly for queued latest-gen work to settle after release
        deadline_settle = time.time() + 3.0
        while time.time() < deadline_settle:
            st = rt_gen.catalog_worker_stats()
            if st["active_workers"] == 0 and st["pending_tasks"] == 0:
                break
            time.sleep(0.01)
        self.assertLessEqual(peak_gen, 4)
        self.assertEqual(0, rt_gen.catalog_worker_stats()["pending_tasks"])

        # (b) Same-generation repeated force_refresh past deadline must keep global workers <= K=4
        rt_dl = gateway_adapter.GatewayRuntimeState(
            max_catalog_workers=4,
            max_catalog_queue_size=12,
            catalog_batch_deadline_s=0.15,
            catalog_refresh_cooldown_s=0.0,
        )
        release_dl = threading.Event()
        dl_cond = threading.Condition()
        active_dl = 0
        peak_dl = 0
        phase = "hold"

        def _dl_http(url, **_kwargs):
            nonlocal active_dl, peak_dl
            with dl_cond:
                active_dl += 1
                peak_dl = max(peak_dl, active_dl)
                dl_cond.notify_all()
            try:
                if phase == "hold":
                    release_dl.wait(timeout=4.0)
                    return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "late-m"}]})
                return SimpleNamespace(status_code=200, json=lambda: {"data": [{"id": "recovered-m"}]})
            finally:
                with dl_cond:
                    active_dl -= 1
                    dl_cond.notify_all()

        gws_dl = _make_gws("dl", count=4)
        try:
            for _ in range(4):
                t0 = time.monotonic()
                rt_dl.refresh_gateway_catalogs(
                    gws_dl, force_refresh=True, http_get=_dl_http, max_deadline_s=0.06
                )
                self.assertLess(time.monotonic() - t0, 1.0)
                st = rt_dl.catalog_worker_stats()
                self.assertLessEqual(st["active_workers"], 4)
                self.assertLessEqual(st["worker_threads"], 4)
                self.assertLessEqual(st["pending_tasks"], rt_dl.max_catalog_queue_size)
            self.assertLessEqual(peak_dl, 4)
        finally:
            release_dl.set()
            with dl_cond:
                self.assertTrue(dl_cond.wait_for(lambda: active_dl == 0, timeout=3.0))

        # After tail tasks drain, a fresh force_refresh recovers normally
        phase = "recover"
        recovered = rt_dl.refresh_gateway_catalogs(
            gws_dl, force_refresh=True, http_get=_dl_http, max_deadline_s=2.0
        )
        self.assertEqual(len(recovered), 4)
        for gid in gws_dl:
            self.assertIn("recovered-m", recovered[gid])
        self.assertLessEqual(peak_dl, 4)


class TestStudioModelsConfigFallbackAPI(unittest.IsolatedAsyncioTestCase):
    """P4 Studio `/api/models` & `/api/bots/{handle}/config` fallback, schema, auth, and owner fences."""

    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="agy_p4_refresh_")
        self.tmp = Path(self._td.name)
        self.config_dir = self.tmp / "studio-config"
        self.bridge_dir = self.tmp / "bridge-env"
        self.bus_dir = self.tmp / "bot_bus"
        self.projects_dir = self.tmp / "projects"
        self.proj_dir = self.tmp / "repos" / "safe-proj"
        self.audit_log = self.config_dir / "audit.jsonl"

        for d in (
            self.config_dir,
            self.bridge_dir,
            self.bus_dir / "jobs",
            self.bus_dir / "inbox",
            self.projects_dir,
            self.proj_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

        (self.projects_dir / "safe-proj.json").write_text(
            json.dumps(
                {
                    "id": "safe-proj",
                    "name": "Safe Project",
                    "projectResources": {"resources": [{"folderUri": f"file://{self.proj_dir}"}]},
                }
            ),
            encoding="utf-8",
        )
        (self.bridge_dir / ".env").write_text(
            f"AGY_TG_BOT_TOKEN={BOT_TOKEN_TEST}\n"
            f"AGY_TG_ADMIN_USERS={ADMIN_UID}\n"
            f"AGY_TG_READONLY_USERS={READONLY_UID}\n"
            f"AGY_TG_ALLOWED_CHATS={ADMIN_UID},{READONLY_UID}\n",
            encoding="utf-8",
        )
        now_i = int(time.time())
        users_doc = {
            "admin_user": {
                "username": "admin_user",
                "role": "admin",
                "bot": "main",
                "user_id": ADMIN_UID,
                "enabled": True,
                "must_change_password": False,
                "password_version": 1,
                "password_hash": hash_password_scrypt(ADMIN_PASS),
                "created_at": now_i,
                "updated_at": now_i,
            },
            "ro_user": {
                "username": "ro_user",
                "role": "readonly",
                "bot": "main",
                "user_id": READONLY_UID,
                "enabled": True,
                "must_change_password": False,
                "password_version": 1,
                "password_hash": hash_password_scrypt(RO_PASS),
                "created_at": now_i,
                "updated_at": now_i,
            },
        }
        save_users_file_atomic(self.config_dir / "users.json", users_doc)

        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "AGY_TG_BOT_EFFORT": "",
                "AGY_TG_BOT_MODEL": "",
                "OPENBAO_CONFIG_PATH": "",
                "BAO_ADDR": "",
                "VAULT_ADDR": "",
                "BAO_TOKEN": "",
                "VAULT_TOKEN": "",
                "AGY_TG_GATEWAYS_FILE": "",
                "AGY_TG_GATEWAYS_JSON": "",
            },
            clear=False,
        )
        self._env_patch.start()
        self._bus_patches = [
            mock.patch.object(bot_bus, "BUS_DIR", str(self.bus_dir)),
            mock.patch.object(bot_bus, "JOBS_DIR", str(self.bus_dir / "jobs")),
            mock.patch.object(bot_bus, "CONFIG_FILE", str(self.bus_dir / "team_config.json")),
            mock.patch.object(bot_bus, "ROSTER_FILE", str(self.bus_dir / "roster.json")),
            mock.patch.object(bot_bus, "LOCK_FILE", str(self.bus_dir / "bus.lock")),
            mock.patch.object(bot_bus, "INBOX_DIR", str(self.bus_dir / "inbox")),
        ]
        for p in self._bus_patches:
            p.start()

        now = time.time()
        (self.bus_dir / "roster.json").write_text(
            json.dumps(
                {
                    "version": 1,
                    "bots": {
                        ONLINE_BOT: {
                            "handle": ONLINE_BOT,
                            "display_name": "Online Refresh Bot",
                            "role": "worker",
                            "pid": os.getpid(),
                            "last_seen": now,
                            "busy": False,
                            "active_model": "gemini-4-neon",
                            "effective_model": "gemini-4-neon",
                            "model_mode": "custom",
                            "default_effort": "medium",
                            "default_project": "safe-proj",
                            "workdir": str(self.proj_dir),
                            "allowed_chats": [ADMIN_UID],
                            "ipc_sock": str(self.bus_dir / "ipc" / f"{ONLINE_BOT}.sock"),
                        },
                        OFFLINE_BOT: {
                            "handle": OFFLINE_BOT,
                            "display_name": "Offline Refresh Bot",
                            "role": "worker",
                            "pid": os.getpid(),
                            "last_seen": now - 7200,
                            "busy": False,
                            "active_model": "gemini-4-neon",
                            "effective_model": "gemini-4-neon",
                        },
                    },
                }
            ),
            encoding="utf-8",
        )

        self.auth_mgr = StudioAuthManager(
            auth_mode="password",
            config_dir=self.config_dir,
            bridge_dir=self.bridge_dir,
        )
        self.data_sources = StudioDataSources(
            bus_dir=self.bus_dir,
            projects_dir=self.projects_dir,
            schedules_file=self.tmp / "schedules.json",
            cost_ledger_file=self.tmp / "cost_ledger.json",
            cost_config_file=self.tmp / "cost_config.json",
            quota_cache_file=self.tmp / "quota.json",
            brain_root=self.tmp / "brain",
            summaries_db=self.tmp / "summaries.db",
            meta_file=self.tmp / "meta.json",
        )
        self.app = create_app(
            auth_mgr=self.auth_mgr,
            data_sources=self.data_sources,
            audit_log_path=self.audit_log,
            event_watcher_interval=0.0,
        )
        self.server = TestServer(self.app)
        self.client = TestClient(self.server)
        await self.client.start_server()

    async def asyncTearDown(self) -> None:
        await self.client.close()
        for p in reversed(self._bus_patches):
            p.stop()
        self._env_patch.stop()
        self._td.cleanup()

    def _origin(self) -> str:
        return f"http://{self.server.host}:{self.server.port}"

    async def _login(self, username: str, password: str) -> TestClient:
        jar = aiohttp.CookieJar(unsafe=True)
        cli = TestClient(self.server, cookie_jar=jar)
        await cli.start_server()
        resp = await cli.post(
            "/api/auth/login",
            json={"username": username, "password": password},
            headers={"Origin": self._origin()},
        )
        if resp.status != 200:
            await cli.close()
        self.assertEqual(resp.status, 200)
        return cli

    async def test_P4_models_config_fallback_schema_auth_and_owner_fences(self) -> None:
        admin_cli = await self._login("admin_user", ADMIN_PASS)
        ro_cli = await self._login("ro_user", RO_PASS)
        try:
            # 1. Unauthenticated -> 401 studio_auth (never falls back to usable response)
            r_unauth_m = await self.client.get(f"/api/models?bot={ONLINE_BOT}")
            self.assertEqual(r_unauth_m.status, 401)
            self.assertEqual((await r_unauth_m.json()).get("source"), "studio_auth")

            r_unauth_c = await self.client.get(f"/api/bots/{ONLINE_BOT}/config")
            self.assertEqual(r_unauth_c.status, 401)
            self.assertEqual((await r_unauth_c.json()).get("source"), "studio_auth")

            # 2. No IPC endpoint -> legal offline fallback with allowed projects, efforts, ipc_online=False, can_edit=False
            r_noipc_m = await admin_cli.get(f"/api/models?bot={OFFLINE_BOT}")
            self.assertEqual(r_noipc_m.status, 200)
            d_noipc_m = await r_noipc_m.json()
            self.assertFalse(d_noipc_m["ipc_online"])
            self.assertEqual([p["id"] for p in d_noipc_m["projects"]], ["safe-proj"])
            self.assertTrue(isinstance(d_noipc_m["efforts"], list) and d_noipc_m["efforts"])

            r_noipc_c = await admin_cli.get(f"/api/bots/{OFFLINE_BOT}/config")
            self.assertEqual(r_noipc_c.status, 200)
            d_noipc_c = await r_noipc_c.json()
            self.assertFalse(d_noipc_c["ipc_online"])
            self.assertFalse(d_noipc_c["can_edit"])
            self.assertEqual([p["id"] for p in d_noipc_c["projects"]], ["safe-proj"])

            # 3. IPC timeout / 500 -> preserves timeout budget (5s for /api/models) & falls back cleanly
            recorded_timeouts: list[tuple[str, float]] = []
            chat_svc = self.app[CHAT_SERVICE_KEY]
            bot_ctrl = self.app[BOT_CONTROL_KEY]

            async def _timeout_ipc(*, path: str, timeout_sec: float = 20.0, **_kw):
                recorded_timeouts.append((path, timeout_sec))
                return 504, {"ok": False, "error": "timeout"}

            with (
                mock.patch.object(
                    chat_svc, "_resolve_ipc_endpoint", return_value=(ONLINE_BOT, "/tmp/fake.sock", "tok")
                ),
                mock.patch.object(chat_svc, "_ipc_request_json", side_effect=_timeout_ipc),
                mock.patch.object(bot_ctrl, "_resolve_bot_ipc", return_value=("/tmp/fake.sock", "tok")),
                mock.patch.object(bot_ctrl, "_ipc_request_json", side_effect=_timeout_ipc),
            ):
                r_to_m = await admin_cli.get(f"/api/models?bot={ONLINE_BOT}")
                r_to_c = await admin_cli.get(f"/api/bots/{ONLINE_BOT}/config")
                self.assertEqual(r_to_m.status, 200)
                self.assertEqual(r_to_c.status, 200)
                d_to_m = await r_to_m.json()
                d_to_c = await r_to_c.json()
                self.assertFalse(d_to_m["ipc_online"])
                self.assertFalse(d_to_c["ipc_online"])
                self.assertFalse(d_to_c["can_edit"])
                self.assertEqual([p["id"] for p in d_to_m["projects"]], ["safe-proj"])
                self.assertEqual([p["id"] for p in d_to_c["projects"]], ["safe-proj"])
                self.assertIn(("/ipc/meta", 5.0), recorded_timeouts)
                self.assertIn(("/ipc/bot/config", 20.0), recorded_timeouts)

            # 4. 120-model cap + owner fence + readonly vs admin can_edit
            owner_a = {"account_id": "acc-a", "lifecycle_generation": "gen-1"}
            owner_b = {"account_id": "acc-b", "lifecycle_generation": "gen-2"}
            big_models = [
                {"id": f"native-{i:03d}", "label": f"Native {i:03d}", "provenance": "native"}
                for i in range(150)
            ]
            meta_ok = {
                "ok": True,
                "handle": ONLINE_BOT,
                "models": big_models,
                "model_catalog": {**owner_a, "outcome": "success", "freshness": "fresh"},
                "projects": [{"id": "safe-proj", "name": "Safe Project"}],
                "efforts": ["low", "medium", "high"],
                "effective_model": "native-000",
                "default_effort": "medium",
            }
            cfg_ok = {**meta_ok, "role": "worker", "model_mode": "custom", "configured_model": "native-000"}

            # Owner stable -> 120 models cap, admin can_edit=True, readonly can_edit=False
            with (
                mock.patch.object(self.data_sources, "active_cache_owner_ro", return_value=owner_a),
                mock.patch.object(
                    chat_svc, "_resolve_ipc_endpoint", return_value=(ONLINE_BOT, "/tmp/fake.sock", "tok")
                ),
                mock.patch.object(chat_svc, "_ipc_request_json", return_value=(200, meta_ok)),
                mock.patch.object(bot_ctrl, "_resolve_bot_ipc", return_value=("/tmp/fake.sock", "tok")),
                mock.patch.object(bot_ctrl, "_ipc_request_json", return_value=(200, cfg_ok)),
            ):
                d_ad_m = await (await admin_cli.get(f"/api/models?bot={ONLINE_BOT}")).json()
                self.assertEqual(len(d_ad_m["models"]), 120)
                self.assertTrue(d_ad_m["ipc_online"])

                d_ad_c = await (await admin_cli.get(f"/api/bots/{ONLINE_BOT}/config")).json()
                self.assertEqual(len(d_ad_c["models"]), 120)
                self.assertTrue(d_ad_c["can_edit"])

                d_ro_c = await (await ro_cli.get(f"/api/bots/{ONLINE_BOT}/config")).json()
                self.assertFalse(d_ro_c["can_edit"])

            # Owner changed mid-read (owner_before != owner_after) -> native models fenced out!
            owners = iter([owner_a, owner_b, owner_a, owner_b])
            with (
                mock.patch.object(self.data_sources, "active_cache_owner_ro", side_effect=lambda: next(owners)),
                mock.patch.object(
                    chat_svc, "_resolve_ipc_endpoint", return_value=(ONLINE_BOT, "/tmp/fake.sock", "tok")
                ),
                mock.patch.object(chat_svc, "_ipc_request_json", return_value=(200, meta_ok)),
                mock.patch.object(bot_ctrl, "_resolve_bot_ipc", return_value=("/tmp/fake.sock", "tok")),
                mock.patch.object(bot_ctrl, "_ipc_request_json", return_value=(200, cfg_ok)),
            ):
                d_fence_m = await (await admin_cli.get(f"/api/models?bot={ONLINE_BOT}")).json()
                self.assertEqual(d_fence_m["models"], [])
                self.assertEqual(d_fence_m["model_catalog"]["freshness"], "never")
                self.assertIsNone(d_fence_m["model_catalog"]["account_id"])
                d_fence_c = await (await admin_cli.get(f"/api/bots/{ONLINE_BOT}/config")).json()
                self.assertEqual(d_fence_c["models"], [])
                self.assertEqual(d_fence_c["model_catalog"]["freshness"], "never")
        finally:
            await admin_cli.close()
            await ro_cli.close()


if __name__ == "__main__":
    unittest.main()

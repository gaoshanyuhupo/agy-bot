#!/usr/bin/env python3
"""Milestone 2 Offline Contract Tests — AGY Studio Multi-Google-Account API & Multi-Plan Costs.

Covers Pre-Flight Contracts C1, C2, C5, C6, C7, C8:
- C1: Four-layer Studio write gate (Origin, Sec-Fetch-Site, Content-Type 415, <=32 KiB 413,
      Auth 401, must_change_password 403, X-Studio-CSRF 403, readonly RBAC 403),
      per-session OAuth flow isolation (admin B -> 403, zero auth_url/state leak),
      anti-symlink 0600 JSONL audit log with zero secret/path leakage, and strictly
      desensitized GET /api/google-accounts & GET /api/costs payloads.
- C2: Session logout (`/api/auth/logout`) and `app.on_cleanup` automatically terminate
      and reap active headless OAuth subprocesses (0 orphan processes); wrong state -> 400;
      replay submit -> 409.
- C5: Account activation triggers Bridge UDS IPC `/ipc/accounts/recycle` (with graceful
      degradation when offline sockets exist, never rolling back switch) + SSE `accounts_updated`.
- C6: Per-account PATCH weekly reset UTC anchor preserves global default; `GET /api/costs`
      is 100% backward-compatible with legacy ledgers/configs and filters cleanly by
      `account_id` and `plan_tier` with `by_account_month`, `by_plan_month`, `accounts_quota`.
- 100% offline (`TemporaryDirectory` + mocked subprocess/HTTP + cleared AGY_* env vars).
"""

from __future__ import annotations

import datetime
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from aiohttp.test_utils import TestClient, TestServer

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import cost_usage  # noqa: E402
import google_accounts as ga  # noqa: E402
import studio_ipc  # noqa: E402
from studio.auth import (  # noqa: E402
    StudioAuthManager,
    hash_password_scrypt,
    save_users_file_atomic,
)
from studio.data_sources import StudioDataSources  # noqa: E402
from studio.google_accounts_service import (  # noqa: E402
    StudioGoogleAccountsService,
    _merge_identity_receipt,
    _public_account,
    _public_quota_tier_status,
    _public_recommendation,
    _public_source,
)
from studio.server import EVENT_HUB_KEY, GOOGLE_ACCOUNTS_KEY, create_app  # noqa: E402


BOT_TOKEN_TEST = "123456789:" + "EXAMPLE_M2_GA_TOKEN_0001"
ADMIN_UID_A = 111111111
ADMIN_UID_B = ADMIN_UID_A + 1
READONLY_UID = 222222222
PASS_ADMIN_A = "EXAMPLE_ADMIN_A_PASS_M2"
PASS_ADMIN_B = "EXAMPLE_ADMIN_B_PASS_M2"
PASS_RO = "EXAMPLE_RO_PASS_M2"
PASS_FORCE = "EXAMPLE_FORCE_PASS_M2"

SYNTH_ACCESS_A = "ya29." + "SYNTH_TEST_ACC_ALPHA_999"
SYNTH_REFRESH_A = "1//" + "SYNTH_TEST_REF_ALPHA_999"
SYNTH_ACCESS_B = "ya29." + "SYNTH_TEST_ACC_BETA_888"
SYNTH_REFRESH_B = "1//" + "SYNTH_TEST_REF_BETA_888"
SYNTH_OAUTH_STATE = "synth_pkce_state_tok_777"
SYNTH_OAUTH_CODE = "4/0SynthTestAuthCodeValue1234567890"


def _write_env(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _make_token_bytes(access: str, refresh: str, email: str) -> bytes:
    future_iso = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "auth_method": "oauth-personal",
        "id_token_email": email,
        "token": {
            "access_token": access,
            "refresh_token": refresh,
            "expiry": future_iso,
        },
    }
    return json.dumps(doc).encode("utf-8")


class _FakeOAuthStdin:
    def __init__(self, on_write) -> None:
        self._on_write = on_write
        self.written: list[str] = []
        self.closed = False

    def write(self, data: str) -> int:
        self.written.append(data)
        self._on_write(data)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class _FakeOAuthProc:
    """Offline mock of `agy acp --login` subprocess with process-group termination tracking."""

    def __init__(
        self,
        *,
        auth_url: str,
        token_path: Path,
        token_bytes: bytes,
    ) -> None:
        self.pid = -1  # Prevent os.killpg from targeting any real host PID
        self.stdout = io.StringIO(f"Open the following URL to sign in:\n{auth_url}\n")
        self.stderr = io.StringIO("")
        self._token_path = token_path
        self._token_bytes = token_bytes
        self._done_ev = threading.Event()
        self._rc: int | None = None
        self.terminated = False
        self.killed = False
        self.stdin = _FakeOAuthStdin(self._handle_stdin)

    def _handle_stdin(self, data: str) -> None:
        if data.strip():
            self._token_path.parent.mkdir(parents=True, exist_ok=True)
            self._token_path.write_bytes(self._token_bytes)
            os.chmod(self._token_path, 0o600)
            self._rc = 0
            self._done_ev.set()

    def poll(self) -> int | None:
        return self._rc

    def wait(self, timeout: float | None = None) -> int:
        if self._done_ev.wait(timeout=timeout):
            return 0 if self._rc is None else self._rc
        raise TimeoutError("fake proc wait timed out")

    def terminate(self) -> None:
        self.terminated = True
        if self._rc is None:
            self._rc = -15
        self._done_ev.set()

    def kill(self) -> None:
        self.killed = True
        if self._rc is None:
            self._rc = -9
        self._done_ev.set()



def _phase_a_source(**changes) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    stamp = now.isoformat().replace("+00:00", "Z")
    expires = (now + datetime.timedelta(seconds=600)).isoformat().replace("+00:00", "Z")
    return {
        "outcome": "success", "freshness": "fresh", "quality": "partial",
        "attempted_at": stamp, "succeeded_at": stamp,
        "observed_at": stamp, "expires_at": expires, "next_attempt_at": "",
        "safe_error_code": "", "source_kind": "offline_fixture", "source_version": "fixture_v1", **changes,
    }


class TestPhaseAPublicAccountSchema(unittest.TestCase):
    def test_c2_dynamic_groups_presence_unknown_tier_catalog_and_amount(self) -> None:
        public = _public_account({
            "account_id": "synthetic", "alias": "Synthetic", "status": "ready", "plan_tier": "unknown",
            "sources": {name: _phase_a_source() for name in ga.SOURCE_NAMES},
            "tier": {"classification_state": "unrecognized", "normalized_class": "unknown", "raw_id": "future-tier",
                     "raw_name": "未来档位", "paid_tier": {"raw_id": "paid-fixture", "source_kind": "offline_fixture"}},
            "quota_summary": {"has_quota": True, "groups": [{"group_id": "future-group", "display_name": "未来共享池",
                "model_ids": ["future/model-x"], "mapping_evidence": "explicit_model_ids", "buckets": [
                    {"bucket_id": "daily-future", "window_raw": "daily", "fraction": {"state": "explicit", "value": 0},
                     "reset_at": "2099-12-08T06:00:00Z", "model_ids": ["future/model-x"], "amount": {"value": 30, "unit": "credits"}},
                    {"bucket_id": "omitted", "fraction": {"state": "missing"}},
                    {"bucket_id": "invalid", "fraction": {"state": "invalid"}},
                    {"bucket_id": "default", "fraction": {"state": "schema_default", "value": 0}},
                ]}]},
            "catalog": {"entitlement": "unknown", "models": [{"id": "future/model-x", "provenance": "native",
                "selectable": True, "disabled": True, "entitlement": "unknown", "quota_bucket_refs": ["daily-future"],
                "observed_at": "2099-12-07T06:00:00Z"}]},
        })
        self.assertEqual(public["tier"]["classification_state"], "unrecognized")
        self.assertEqual(public["tier"]["raw_id"], "future-tier")
        self.assertEqual(public["tier"]["paid_tier"]["raw_id"], "paid-fixture")
        self.assertEqual(public["plan_tier"], "unknown")
        group = public["quota_summary"]["groups"][0]
        self.assertEqual(group["group_id"], "future-group")
        self.assertEqual(group["model_ids"], ["future/model-x"])
        buckets = group["buckets"]
        self.assertEqual(buckets[0]["fraction"], {"state": "explicit", "value": 0})
        self.assertEqual(buckets[0]["window_raw"], "daily")
        self.assertEqual(buckets[0]["amount"], {"value": 30, "unit": "credits"})
        self.assertIsNone(public["quota_summary"]["gemini_weekly_pct"])
        self.assertEqual([b["fraction"]["state"] for b in buckets], ["explicit", "missing", "invalid", "schema_default"])
        self.assertIsNone(buckets[1]["remaining_pct"])
        model = public["catalog"]["models"][0]
        self.assertEqual(model["id"], "future/model-x")
        self.assertTrue(model["disabled"])
        self.assertTrue(model["selectable"])
        self.assertEqual(model["entitlement"], "unknown")
        self.assertEqual(model["quota_bucket_refs"], ["daily-future"])

    def test_public_allowlist_drops_private_metadata_and_malformed_values(self) -> None:
        private_dir = tempfile.TemporaryDirectory(prefix="studio_schema_private_")
        self.addCleanup(private_dir.cleanup)
        private_path = str(Path(private_dir.name) / "private-fixture")
        private = f"PRIVATE_VALUE user@example.com {private_path} https://example.invalid/private"
        raw = {
            "account_id": "fixture", "alias": "Fixture", "credential_fingerprint": "PRIVATE_FINGERPRINT",
            "access_token": private, "private_debug": private, "status": [], "plan_tier": {},
            "sources": {"quota": {"outcome": [], "freshness": {}, "quality": [], "safe_error_code": "PRIVATE_ERROR",
                                   "source_kind": private, "observed_at": private}},
            "tier": {"classification_state": [], "raw_id": private, "raw_name": private},
            "quota_summary": {"groups": [{"name": private, "private": private, "buckets": [{
                "id": private, "window": private, "fraction": {"state": "explicit", "value": float("nan")}, "private": private}]}]},
            "catalog": {"models": [{"id": "fixture-model", "display_name": private, "private": private, "alias_of": private}]},
        }
        public = _public_account(raw)
        text = json.dumps(public, allow_nan=False)
        for forbidden in ("PRIVATE_VALUE", "PRIVATE_ERROR", "PRIVATE_FINGERPRINT", "user@example.com", "/tmp/fixture-private", "https://", "credential_fingerprint", "access_token", "private_debug"):
            self.assertNotIn(forbidden, text)
        self.assertEqual(public["sources"]["quota"]["outcome"], "unknown")
        self.assertEqual(public["quota_summary"]["groups"][0]["buckets"][0]["fraction"], {"state": "invalid"})
        for value in (-1, 1.1, True, "0", float("inf"), float("nan")):
            item = _public_account({"quota_summary": {"groups": [{"buckets": [{"fraction": {"state": "explicit", "value": value}}]}]}})
            self.assertEqual(item["quota_summary"]["groups"][0]["buckets"][0]["fraction"], {"state": "invalid"})
        self.assertEqual(_public_source(_phase_a_source(expires_at=""))["freshness"], "stale")
        self.assertEqual(_public_source(_phase_a_source(expires_at="2020-01-01T00:00:00Z"))["freshness"], "stale")

    def test_receipts_are_allowlisted_bounded_and_keep_source_retry_times(self) -> None:
        for state in ("started", "joined", "cached", "cooldown", "blocked"):
            public = _public_quota_tier_status({"quota_ok": True, "tier_ok": True,
                "receipt": {"status": state, "private": "PRIVATE", "next_attempt_at": "2099-12-07T07:00:00Z",
                    "sources": {"quota": {"status": state, "next_attempt_at": "2099-12-07T07:00:00Z", "private": "PRIVATE"},
                                "not_a_source": {"status": "started"}}},
                "sources": {"quota": _phase_a_source(), "not_a_source": {"private": "PRIVATE"}}})
            self.assertEqual(public["receipt"]["status"], state)
            self.assertEqual(public["receipt"]["sources"]["quota"]["next_attempt_at"], "2099-12-07T07:00:00Z")
            self.assertEqual(set(public["sources"]), set(ga.SOURCE_NAMES))
            self.assertNotIn("PRIVATE", json.dumps(public))
            self.assertNotIn("not_a_source", json.dumps(public))
        self.assertNotIn("receipt", _public_quota_tier_status({"receipt": {"status": []}}))

    def test_identity_receipt_merge_keeps_real_statuses_and_priority(self) -> None:
        for identity_state, quota_state, aggregate in (
            ("started", "blocked", "started"), ("joined", "cached", "joined"),
            ("cached", "blocked", "blocked"), ("cached", "cooldown", "cooldown"),
            ("cached", "cached", "cached"),
        ):
            quota = _public_quota_tier_status({"quota_ok": True, "tier_ok": True, "receipt": {
                "status": quota_state, "sources": {"quota": {"status": quota_state, "next_attempt_at": "2099-12-07T07:00:00Z"}}}})
            result = _merge_identity_receipt(quota, {"refresh_receipt": {"status": identity_state, "sources": {
                "identity": {"status": identity_state, "private": "PRIVATE"}, "catalog": {"status": "started"}}}})
            self.assertEqual(result["receipt"]["status"], aggregate)
            self.assertEqual(result["receipt"]["sources"]["identity"]["status"], identity_state)
            self.assertEqual(result["receipt"]["sources"]["quota"]["status"], quota_state)
            self.assertEqual(result["receipt"]["next_attempt_at"], "2099-12-07T07:00:00Z")
            self.assertNotIn("catalog", result["receipt"]["sources"])
            self.assertNotIn("PRIVATE", json.dumps(result))
        self.assertEqual(_merge_identity_receipt({}, {"refresh_receipt": {"status": "started", "sources": {}}}), {})

    def test_recommendations_reject_stale_expired_and_any_blocked_account_source(self) -> None:
        account = {"account_id": "fixture", "status": "ready", "last_error": "", "quota_summary": {},
                   "sources": {name: _phase_a_source() for name in ga.SOURCE_NAMES}}
        self.assertIsNotNone(_public_recommendation({"recommended": account, "candidates": [account]}, "gemini")["recommended"])
        for name in ("identity", "token", "tier", "quota", "catalog"):
            for outcome in ("auth_required", "permission_denied", "eligibility_blocked", "verification_required"):
                blocked = {**account, "sources": {**account["sources"], name: _phase_a_source(outcome=outcome)}}
                public = _public_recommendation({"recommended": blocked, "candidates": [blocked]}, "gemini")
                self.assertIsNone(public["recommended"], (name, outcome))
                self.assertEqual(public["candidates"], [])
        for patch in ({"last_error": ga.ELIGIBILITY_LOCATION_ERROR}, {"status": "logged_out"},
                      {"sources": {"quota": _phase_a_source(expires_at="2020-01-01T00:00:00Z")}}):
            blocked = {**account, **patch}
            public = _public_recommendation({"recommended": blocked, "candidates": [blocked]}, "gemini")
            self.assertIsNone(public["recommended"])
            self.assertEqual(public["candidates"], [])


class TestStudioGoogleAccountsM2(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        # Explicitly scrub ambient AGY_* environment variables to guarantee zero host bleed
        self._env_backup = dict(os.environ)
        for k in list(os.environ.keys()):
            if k.startswith(("AGY_TG_BOT_", "AGY_STUDIO_", "AGY_GOOGLE_ACCOUNTS_", "AGY_HOST_OAUTH_")):
                os.environ.pop(k, None)

        self._td = tempfile.TemporaryDirectory(prefix="agy_m2_studio_ga_")
        self.tmp = Path(self._td.name)
        self.config_dir = self.tmp / "studio-config"
        self.bridge_dir = self.tmp / "bridge-env"
        self.bus_dir = self.tmp / "bot_bus"
        self.accounts_dir = self.tmp / "accounts"
        self.host_token_path = self.tmp / "host-gemini" / "antigravity-oauth-token"
        self.cost_ledger_file = self.tmp / "cache" / "cost_ledger_v2.json"
        self.cost_config_file = self.tmp / "cache" / "cost_config.json"
        self.quota_cache_file = self.tmp / "cache" / "quota_usage.json"
        self.audit_log_path = self.config_dir / "google_accounts_audit.jsonl"

        for d in (
            self.config_dir,
            self.bridge_dir,
            self.bus_dir / "ipc",
            self.bus_dir / "jobs",
            self.host_token_path.parent,
            self.cost_ledger_file.parent,
        ):
            d.mkdir(parents=True, exist_ok=True)

        _write_env(
            self.bridge_dir / ".env",
            [
                f"AGY_TG_BOT_TOKEN={BOT_TOKEN_TEST}",
                f"AGY_TG_ALLOWED_CHATS={ADMIN_UID_A},{ADMIN_UID_B},{READONLY_UID}",
                f"AGY_TG_ADMIN_USERS={ADMIN_UID_A},{ADMIN_UID_B}",
                f"AGY_TG_READONLY_USERS={READONLY_UID}",
            ],
        )

        now_i = int(time.time())
        users_map = {
            "admin_a": {
                "username": "admin_a",
                "password_hash": hash_password_scrypt(PASS_ADMIN_A),
                "role": "admin",
                "bot": "main",
                "user_id": ADMIN_UID_A,
                "enabled": True,
                "must_change_password": False,
                "password_version": 1,
                "created_at": now_i,
                "updated_at": now_i,
            },
            "admin_b": {
                "username": "admin_b",
                "password_hash": hash_password_scrypt(PASS_ADMIN_B),
                "role": "admin",
                "bot": "main",
                "user_id": ADMIN_UID_B,
                "enabled": True,
                "must_change_password": False,
                "password_version": 1,
                "created_at": now_i,
                "updated_at": now_i,
            },
            "ro_user": {
                "username": "ro_user",
                "password_hash": hash_password_scrypt(PASS_RO),
                "role": "readonly",
                "bot": "main",
                "user_id": READONLY_UID,
                "enabled": True,
                "must_change_password": False,
                "password_version": 1,
                "created_at": now_i,
                "updated_at": now_i,
            },
            "force_user": {
                "username": "force_user",
                "password_hash": hash_password_scrypt(PASS_FORCE),
                "role": "admin",
                "bot": "main",
                "user_id": ADMIN_UID_A,
                "enabled": True,
                "must_change_password": True,
                "password_version": 1,
                "created_at": now_i,
                "updated_at": now_i,
            },
        }
        save_users_file_atomic(self.config_dir / "users.json", users_map)

        # Seed initial host token for automatic primary adoption
        self.host_token_path.write_bytes(
            _make_token_bytes(SYNTH_ACCESS_A, SYNTH_REFRESH_A, "alice.alpha@example.com")
        )
        os.chmod(self.host_token_path, 0o600)

        self.spawned_procs: list[_FakeOAuthProc] = []
        self.recycle_calls: list[dict] = []
        self.http_calls: list[str] = []

        def _fake_http(method: str, url: str, *, access_token: str, json_body=None, timeout_sec=10.0):
            self.http_calls.append(url)
            ga.assert_allowed_google_url(url)
            is_beta = access_token == SYNTH_ACCESS_B
            if url == ga.GOOGLE_USERINFO_URL:
                return {
                    "id": "uid-beta-002" if is_beta else "uid-alpha-001",
                    "email": "bob.beta@example.com" if is_beta else "alice.alpha@example.com",
                }
            raise AssertionError(f"Unexpected outbound URL: {url}")

        def _fake_popen(cmd, **kwargs):
            # Locate --gemini-dir argument
            gdir = Path(cmd[cmd.index("--gemini-dir") + 1])
            tpath = gdir / "antigravity-acp" / "antigravity-oauth-token"
            auth_url = (
                "https://accounts.google.com/o/oauth2/auth"
                f"?client_id=test&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback"
                f"&response_type=code&state={SYNTH_OAUTH_STATE}"
            )
            proc = _FakeOAuthProc(
                auth_url=auth_url,
                token_path=tpath,
                token_bytes=_make_token_bytes(SYNTH_ACCESS_B, SYNTH_REFRESH_B, "bob.beta@example.com"),
            )
            self.spawned_procs.append(proc)
            return proc

        async def _fake_recycle(*, account_id: str, sess: dict, reason: str):
            self.recycle_calls.append({
                "account_id": account_id,
                "username": sess.get("username"),
                "reason": reason,
            })
            return [{"handle": "mock_bot", "ok": True, "status": 200, "recycled": True}]

        self.auth_mgr = StudioAuthManager(
            config_dir=self.config_dir,
            bridge_dir=self.bridge_dir,
            auth_mode="password",
            public_url="",
        )
        self.data_sources = StudioDataSources(
            bus_dir=self.bus_dir,
            cost_ledger_file=self.cost_ledger_file,
            cost_config_file=self.cost_config_file,
            quota_cache_file=self.quota_cache_file,
            google_accounts_dir=self.accounts_dir,
        )
        self.ga_mgr = ga.GoogleAccountManager(
            root_dir=self.accounts_dir,
            host_token_path=self.host_token_path,
            quota_cache_file=self.quota_cache_file,
            cost_config_file=self.cost_config_file,
            http_request_fn=_fake_http,
            popen_fn=_fake_popen,
            auto_adopt_host=True,
        )
        # This route suite tests identity/auth and quota-result aggregation, not
        # native usage/ACP subprocesses. Keep those collectors explicitly offline.
        self.quota_refresh_calls: list[str] = []

        def _fake_quota_refresh(account_id: str):
            self.quota_refresh_calls.append(account_id)
            return {"account_id": account_id, "quota_ok": True, "tier_ok": True}

        self.ga_mgr.refresh_account_quota_and_tier = mock.Mock(side_effect=_fake_quota_refresh)
        self.login_flows = ga.GoogleLoginFlowManager(
            self.ga_mgr,
            popen_fn=_fake_popen,
            auto_probe_on_login=True,
        )
        self.ga_service = StudioGoogleAccountsService(
            self.auth_mgr,
            self.data_sources,
            event_hub=None,  # wired after app creation below
            audit_log_path=self.audit_log_path,
            recycle_callback=_fake_recycle,
            account_manager=self.ga_mgr,
            login_flow_manager=self.login_flows,
        )
        self.app = create_app(
            auth_mgr=self.auth_mgr,
            data_sources=self.data_sources,
            audit_log_path=self.config_dir / "studio_audit.jsonl",
            event_watcher_interval=0.0,
            google_accounts_service=self.ga_service,
        )
        self.ga_service.event_hub = self.app[EVENT_HUB_KEY]
        self.server = TestServer(self.app)
        self.client = TestClient(self.server)
        await self.client.start_server()
        self.origin = f"http://{self.server.host}:{self.server.port}"

    async def asyncTearDown(self) -> None:
        try:
            await self.client.close()
        finally:
            self._td.cleanup()
            os.environ.clear()
            os.environ.update(self._env_backup)

    async def _login_client(self, username: str, password: str) -> tuple[TestClient, str]:
        cli = TestClient(self.server)
        await cli.start_server()
        resp = await cli.post(
            "/api/auth/login",
            headers={"Origin": self.origin, "Content-Type": "application/json"},
            json={"username": username, "password": password},
        )
        self.assertEqual(resp.status, 200, await resp.text())
        data = await resp.json()
        return cli, str(data["csrf_token"])

    def _write_headers(self, csrf: str, **overrides: str) -> dict[str, str]:
        hdrs = {
            "Origin": self.origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "X-Studio-CSRF": csrf,
        }
        hdrs.update(overrides)
        return hdrs

    # ------------------------------------------------------------------ C1: Write Gate Matrix
    async def test_c1_four_layer_write_gate_and_rbac_enforcement(self) -> None:
        admin_cli, admin_csrf = await self._login_client("admin_a", PASS_ADMIN_A)
        ro_cli, ro_csrf = await self._login_client("ro_user", PASS_RO)
        force_cli, force_csrf = await self._login_client("force_user", PASS_FORCE)
        anon_cli = TestClient(self.server)
        await anon_cli.start_server()
        try:
            # 1. Missing Origin -> 403
            h = self._write_headers(admin_csrf)
            h.pop("Origin")
            r = await admin_cli.post("/api/google-accounts", headers=h, json={"account_id": "acct_x"})
            self.assertEqual(r.status, 403)

            # 2. Cross-origin Origin -> 403
            r = await admin_cli.post(
                "/api/google-accounts",
                headers=self._write_headers(admin_csrf, Origin="https://evil.example.com"),
                json={"account_id": "acct_x"},
            )
            self.assertEqual(r.status, 403)

            # 3. Cross-site Sec-Fetch-Site -> 403
            r = await admin_cli.post(
                "/api/google-accounts",
                headers=self._write_headers(admin_csrf, **{"Sec-Fetch-Site": "cross-site"}),
                json={"account_id": "acct_x"},
            )
            self.assertEqual(r.status, 403)

            # 4. Non-JSON Content-Type -> 415
            r = await admin_cli.post(
                "/api/google-accounts",
                headers=self._write_headers(admin_csrf, **{"Content-Type": "text/plain"}),
                data='{"account_id":"acct_x"}',
            )
            self.assertEqual(r.status, 415)

            # 5. Unauthenticated -> 401
            r = await anon_cli.post(
                "/api/google-accounts",
                headers=self._write_headers("fake-csrf"),
                json={"account_id": "acct_x"},
            )
            self.assertEqual(r.status, 401)

            # 6. must_change_password=True -> 403
            r = await force_cli.post(
                "/api/google-accounts",
                headers=self._write_headers(force_csrf),
                json={"account_id": "acct_x"},
            )
            self.assertEqual(r.status, 403)

            # 7. Missing / wrong X-Studio-CSRF -> 403
            r = await admin_cli.post(
                "/api/google-accounts",
                headers=self._write_headers("wrong-csrf-token"),
                json={"account_id": "acct_x"},
            )
            self.assertEqual(r.status, 403)

            # 8. Oversized payload (> 32 KiB) -> 413
            huge = json.dumps({"account_id": "acct_x", "alias": "a" * (33 * 1024)})
            r = await admin_cli.post(
                "/api/google-accounts",
                headers=self._write_headers(admin_csrf),
                data=huge,
            )
            self.assertEqual(r.status, 413)

            # 9. Readonly role -> GET /api/google-accounts allowed (can_edit=False), writes -> 403
            r_list = await ro_cli.get("/api/google-accounts")
            self.assertEqual(r_list.status, 200)
            list_data = await r_list.json()
            self.assertFalse(list_data["can_edit"])

            for method, path, body in (
                ("POST", "/api/google-accounts", {"account_id": "ro_add"}),
                ("PATCH", "/api/google-accounts/primary", {"alias": "hacked"}),
                ("DELETE", "/api/google-accounts/primary", {}),
                ("POST", "/api/google-accounts/primary/login/start", {}),
                ("POST", "/api/google-accounts/primary/logout", {}),
                ("POST", "/api/google-accounts/primary/activate", {}),
                ("POST", "/api/google-accounts/primary/refresh-quota", {}),
                ("POST", "/api/google-accounts/refresh-all", {}),
            ):
                r_ro = await ro_cli.request(
                    method,
                    path,
                    headers=self._write_headers(ro_csrf),
                    json=body,
                )
                self.assertEqual(r_ro.status, 403, f"readonly must be denied on {method} {path}")

            # 10. Forbidden client keys rejected -> 400
            r_forb = await admin_cli.post(
                "/api/google-accounts",
                headers=self._write_headers(admin_csrf),
                json={"account_id": "acct_x", "profile_dir": "/tmp/evil"},
            )
            self.assertEqual(r_forb.status, 400)
        finally:
            await admin_cli.close()
            await ro_cli.close()
            await force_cli.close()
            await anon_cli.close()

    # ------------------------------------------------------------------ C1 & C2: OAuth Isolation + Lifecycle
    async def test_c1_c2_oauth_session_isolation_replay_and_audit_desensitization(self) -> None:
        admin_a, csrf_a = await self._login_client("admin_a", PASS_ADMIN_A)
        admin_b, csrf_b = await self._login_client("admin_b", PASS_ADMIN_B)
        ro_cli, _ = await self._login_client("ro_user", PASS_RO)
        try:
            # Add slot `pro_slot`
            r_add = await admin_a.post(
                "/api/google-accounts",
                headers=self._write_headers(csrf_a),
                json={"account_id": "pro_slot", "alias": "Pro Work"},
            )
            self.assertEqual(r_add.status, 201, await r_add.text())

            # Start OAuth login as admin_a
            r_start = await admin_a.post(
                "/api/google-accounts/pro_slot/login/start",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r_start.status, 201, await r_start.text())
            start_data = await r_start.json()
            flow = start_data["flow"]
            flow_id = flow["flow_id"]
            self.assertIn("https://accounts.google.com/o/oauth2/auth?", flow["auth_url"])
            self.assertNotIn("oauth_state", flow)
            self.assertNotIn("profile_dir", flow)

            # GET status by owner admin_a succeeds and omits oauth_state & auth_url & profile_dir
            r_st_a = await admin_a.get(f"/api/google-accounts/login/{flow_id}")
            self.assertEqual(r_st_a.status, 200)
            st_a_txt = await r_st_a.text()
            st_a_data = json.loads(st_a_txt)
            self.assertEqual(st_a_data["flow"]["status"], "awaiting_code")
            self.assertNotIn("oauth_state", st_a_data["flow"])
            self.assertNotIn("auth_url", st_a_data["flow"])
            self.assertNotIn("profile_dir", st_a_data["flow"])
            self.assertNotIn(SYNTH_OAUTH_STATE, st_a_txt)

            # Readonly user cannot read login status -> 403
            r_st_ro = await ro_cli.get(f"/api/google-accounts/login/{flow_id}")
            self.assertEqual(r_st_ro.status, 403)

            # Cross-session admin_b denied (403) on GET status, POST submit, POST cancel with ZERO auth_url/state leak
            for method, path, payload in (
                ("GET", f"/api/google-accounts/login/{flow_id}", None),
                ("POST", f"/api/google-accounts/login/{flow_id}/submit", {"code_or_url": SYNTH_OAUTH_CODE}),
                ("POST", f"/api/google-accounts/login/{flow_id}/cancel", {}),
            ):
                if method == "GET":
                    r_x = await admin_b.get(path)
                else:
                    r_x = await admin_b.request(
                        method,
                        path,
                        headers=self._write_headers(csrf_b),
                        json=payload,
                    )
                txt_x = await r_x.text()
                self.assertEqual(r_x.status, 403, f"cross-session {method} {path} must be 403")
                self.assertNotIn("accounts.google.com", txt_x)
                self.assertNotIn(SYNTH_OAUTH_STATE, txt_x)

            # Wrong state in callback URL -> 400 (flow stays active)
            bad_cb = f"https://antigravity.google/oauth-callback?state=wrong_state&code={SYNTH_OAUTH_CODE}"
            r_bad = await admin_a.post(
                f"/api/google-accounts/login/{flow_id}/submit",
                headers=self._write_headers(csrf_a),
                json={"code_or_url": bad_cb},
            )
            self.assertEqual(r_bad.status, 400)

            # Valid callback URL completes login -> 200
            good_cb = f"https://antigravity.google/oauth-callback?state={SYNTH_OAUTH_STATE}&code={SYNTH_OAUTH_CODE}"
            r_ok = await admin_a.post(
                f"/api/google-accounts/login/{flow_id}/submit",
                headers=self._write_headers(csrf_a),
                json={"code_or_url": good_cb},
            )
            self.assertEqual(r_ok.status, 200, await r_ok.text())
            ok_data = await r_ok.json()
            self.assertEqual(ok_data["flow"]["status"], "completed")
            # New account defaults to unknown plan with zero fabricated quota & userinfo-only sync (GA2/GA5)
            self.assertEqual(ok_data["flow"]["account"]["plan_tier"], "unknown")
            self.assertFalse(ok_data["flow"]["account"]["quota_summary"]["has_quota"])
            for pk in ("gemini_5h_pct", "gemini_weekly_pct", "claude_gpt_5h_pct", "claude_gpt_weekly_pct"):
                self.assertIsNone(ok_data["flow"]["account"]["quota_summary"][pk])
            self.assertLessEqual(set(self.http_calls), {ga.GOOGLE_USERINFO_URL})
            self.assertGreaterEqual(len(self.http_calls), 1)

            # Replay submit on completed flow -> 409
            r_replay = await admin_a.post(
                f"/api/google-accounts/login/{flow_id}/submit",
                headers=self._write_headers(csrf_a),
                json={"code_or_url": good_cb},
            )
            self.assertEqual(r_replay.status, 409)

            # Verify GET /api/google-accounts response has zero raw email, tokens, state, or host paths
            r_list = await admin_a.get("/api/google-accounts")
            self.assertEqual(r_list.status, 200)
            list_txt = await r_list.text()
            for forbidden in (
                "alice.alpha@example.com",
                "bob.beta@example.com",
                SYNTH_ACCESS_A,
                SYNTH_REFRESH_A,
                SYNTH_ACCESS_B,
                SYNTH_REFRESH_B,
                SYNTH_OAUTH_STATE,
                SYNTH_OAUTH_CODE,
                "profile_dir",
                str(self.tmp),
            ):
                self.assertNotIn(forbidden, list_txt, f"Leak detected in GET /api/google-accounts: {forbidden}")
            list_json = json.loads(list_txt)
            self.assertIs(list_json.get("quota_probe_disabled"), False)
            self.assertIn("列表只读取已有快照", str(list_json.get("quota_probe_notice") or ""))
            self.assertIn("有效档位不等于账单订阅", str(list_json.get("quota_probe_notice") or ""))
            masked_emails = {a["email_masked"] for a in list_json["accounts"]}
            self.assertIn("b***a@example.com", masked_emails)

            # Verify 0600 JSONL audit log schema and zero secret/path leakage
            self.assertTrue(self.audit_log_path.is_file())
            mode = stat.S_IMODE(os.stat(self.audit_log_path).st_mode)
            self.assertEqual(mode, 0o600)
            audit_raw = self.audit_log_path.read_text(encoding="utf-8")
            for forbidden in (
                SYNTH_ACCESS_A,
                SYNTH_REFRESH_A,
                SYNTH_ACCESS_B,
                SYNTH_REFRESH_B,
                SYNTH_OAUTH_STATE,
                SYNTH_OAUTH_CODE,
                "accounts.google.com",
                "oauth-callback",
                "alice.alpha@example.com",
                "bob.beta@example.com",
                "profile_dir",
                str(self.tmp),
            ):
                self.assertNotIn(forbidden, audit_raw, f"Leak detected in audit log: {forbidden}")
            records = [json.loads(ln) for ln in audit_raw.splitlines() if ln.strip()]
            self.assertGreaterEqual(len(records), 4)
            expected_keys = {"ts", "actor", "role", "action", "account_id", "flow_id", "ok", "error"}
            for rec in records:
                self.assertEqual(set(rec.keys()), expected_keys)
        finally:
            await admin_a.close()
            await admin_b.close()
            await ro_cli.close()

    async def test_c2_logout_and_server_cleanup_terminate_active_oauth_flows(self) -> None:
        admin_a, csrf_a = await self._login_client("admin_a", PASS_ADMIN_A)
        admin_b, csrf_b = await self._login_client("admin_b", PASS_ADMIN_B)
        try:
            # Start flow 1 in session A, then logout session A -> proc 1 terminated immediately
            r1 = await admin_a.post(
                "/api/google-accounts/primary/login/start",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r1.status, 201)
            proc1 = self.spawned_procs[-1]
            self.assertFalse(proc1.terminated)

            r_logout = await admin_a.post(
                "/api/auth/logout",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r_logout.status, 200)
            self.assertTrue(proc1.terminated, "Session logout must terminate active OAuth subprocess")

            # Start flow 2 in session B, then trigger server cleanup -> proc 2 terminated immediately
            r2 = await admin_b.post(
                "/api/google-accounts/primary/login/start",
                headers=self._write_headers(csrf_b),
                json={},
            )
            self.assertEqual(r2.status, 201)
            proc2 = self.spawned_procs[-1]
            self.assertFalse(proc2.terminated)

            cleaned = await self.app[GOOGLE_ACCOUNTS_KEY].close_all()
            self.assertGreaterEqual(cleaned, 1)
            self.assertTrue(proc2.terminated, "Server cleanup must terminate remaining active OAuth subprocesses")
        finally:
            await admin_a.close()
            await admin_b.close()

    # ------------------------------------------------------------------ C5: Activate + IPC + SSE
    async def test_c5_activate_triggers_ipc_recycle_and_sse_broadcast(self) -> None:
        admin_a, csrf_a = await self._login_client("admin_a", PASS_ADMIN_A)
        try:
            # Create & register a second ready account
            self.ga_mgr.add_account("pro_two", "Pro Two")
            tpath2 = self.ga_mgr.token_path_for("pro_two")
            tok2_bytes = _make_token_bytes(SYNTH_ACCESS_B, SYNTH_REFRESH_B, "bob.beta@example.com")
            tpath2.write_bytes(tok2_bytes)
            os.chmod(tpath2, 0o600)
            self.ga_mgr.register_logged_in_account(
                "pro_two",
                alias="Pro Two",
                token_doc=ga.parse_oauth_token_bytes(tok2_bytes),
            )

            hub = self.app[EVENT_HUB_KEY]
            seq_before = hub._next_seq

            # Identity HTTP stays userinfo-only; official quota collectors use offline stubs.
            self.http_calls.clear()
            r_ref_one = await admin_a.post(
                "/api/google-accounts/primary/refresh-quota",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r_ref_one.status, 200, await r_ref_one.text())
            r_ref_all = await admin_a.post(
                "/api/google-accounts/refresh-all",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r_ref_all.status, 200, await r_ref_all.text())
            ref_data = await r_ref_all.json()
            self.assertTrue(ref_data["all_succeeded"])
            self.assertIs(ref_data["snapshot"].get("quota_probe_disabled"), False)
            self.assertCountEqual(self.quota_refresh_calls, ["primary", "primary", "pro_two"])
            self.assertIn("列表只读取已有快照", str(ref_data["snapshot"].get("quota_probe_notice") or ""))
            self.assertIn("目录列出不等于可调用授权", str(ref_data["snapshot"].get("quota_probe_notice") or ""))
            self.assertLessEqual(set(self.http_calls), {ga.GOOGLE_USERINFO_URL})
            self.assertEqual(len(self.http_calls), 2, "Repeated identity refresh reuses the source TTL cache")
            tier_ids = [t["plan_tier"] for t in ref_data["snapshot"]["by_plan"]["tiers"]]
            self.assertEqual(tier_ids, ["unknown"])

            # Activate pro_two
            r_act = await admin_a.post(
                "/api/google-accounts/pro_two/activate",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r_act.status, 200, await r_act.text())
            act_data = await r_act.json()
            self.assertEqual(act_data["active_account_id"], "pro_two")
            self.assertTrue(act_data["switched"])
            self.assertEqual(len(self.recycle_calls), 1)
            self.assertEqual(self.recycle_calls[0]["account_id"], "pro_two")
            self.assertEqual(self.recycle_calls[0]["username"], "admin_a")

            # Verify SSE hub recorded `accounts_updated` event
            ev_types = [ev[1] for ev in list(hub._events) if ev[0] >= seq_before]
            self.assertIn("accounts_updated", ev_types)

            # Also verify real UDS IPC + offline socket graceful degradation (no rollback)
            ipc_dir = self.bus_dir / "ipc"
            recycled_ipc: list[dict] = []

            def _on_ipc_recycle(req_acc: dict):
                recycled_ipc.append(req_acc)
                return 200, {"ok": True, "recycled": True}

            ipc_srv = studio_ipc.StudioIPCServer(
                bus_dir=self.bus_dir,
                bot_handle="online_bot",
                resolve_role_fn=lambda uid: "admin" if uid == ADMIN_UID_A else "denied",
                get_meta_fn=lambda: {"bot": "online_bot"},
                enqueue_turn_fn=lambda _p: (200, {"ok": True}),
                abort_turn_fn=lambda _t, _u: (200, {"ok": True}),
                recycle_accounts_fn=_on_ipc_recycle,
            )
            ipc_srv.start()
            # Also drop an offline dead socket + token to verify graceful degradation
            (ipc_dir / "dead_bot.sock").write_text("", encoding="utf-8")
            (ipc_dir / "dead_bot.token").write_text("dead-tok\n", encoding="utf-8")
            try:
                self.ga_service._recycle_callback = None
                r_sw_back = await admin_a.post(
                    "/api/google-accounts/primary/activate",
                    headers=self._write_headers(csrf_a),
                    json={},
                )
                self.assertEqual(r_sw_back.status, 200, await r_sw_back.text())
                sw_back = await r_sw_back.json()
                self.assertEqual(sw_back["active_account_id"], "primary")
                self.assertEqual(len(recycled_ipc), 1)
                self.assertEqual(recycled_ipc[0]["account_id"], "primary")
                self.assertEqual(recycled_ipc[0]["user_id"], ADMIN_UID_A)
                by_handle = {r["handle"]: r for r in sw_back["recycle_results"]}
                self.assertTrue(by_handle["online_bot"]["ok"])
                self.assertFalse(by_handle["dead_bot"]["ok"])
                self.assertEqual(by_handle["dead_bot"]["status"], "offline")
            finally:
                ipc_srv.stop()
        finally:
            await admin_a.close()

    # ------------------------------------------------------------------ C6: Weekly Reset Patch & Costs Filter
    async def test_c6_patch_weekly_reset_preserves_global_and_costs_backward_compat_and_filters(self) -> None:
        admin_a, csrf_a = await self._login_client("admin_a", PASS_ADMIN_A)
        try:
            # 1. Legacy cost_ledger_v2.json (no account_id / plan_tier) & no cost_config.json
            now_utc = datetime.datetime.now(datetime.timezone.utc)
            hour_key = now_utc.strftime("%Y-%m-%dT%H")
            legacy_ledger = {
                "version": 1,
                "conversations": {
                    "conv_legacy": {
                        "project_id": "demo",
                        "is_observer": False,
                        "is_scheduled": False,
                        "hours": {
                            hour_key: {
                                "gemini-4-neon": [100_000, 400_000, 50_000, 4, 1.25, 3.0],
                            }
                        },
                    }
                },
            }
            self.cost_ledger_file.write_text(json.dumps(legacy_ledger), encoding="utf-8")

            r_legacy = await admin_a.get("/api/costs?scope=all")
            self.assertEqual(r_legacy.status, 200)
            legacy_data = await r_legacy.json()
            for required_key in (
                "ok",
                "readonly",
                "scope",
                "tz_label",
                "week_window",
                "today",
                "week",
                "month",
                "d7",
                "d30",
                "daily_14d",
                "by_model_week",
                "by_model_month",
                "quota_groups",
                "by_account_month",
                "by_plan_month",
                "accounts_quota",
                "filter",
            ):
                self.assertIn(required_key, legacy_data)
            self.assertAlmostEqual(legacy_data["month"]["cost_usd"], 1.25, places=4)
            self.assertEqual(legacy_data["by_account_month"][0]["account_id"], "unassigned")
            self.assertEqual(legacy_data["by_plan_month"][0]["plan_tier"], "unknown")

            # 2. PATCH per-account weekly reset anchor does NOT overwrite global default (4, 23, 0)
            r_patch = await admin_a.patch(
                "/api/google-accounts/primary",
                headers=self._write_headers(csrf_a),
                json={
                    "alias": "Primary Ultra",
                    "weekly_reset_utc_weekday": 1,
                    "weekly_reset_utc_hour": 9,
                },
            )
            self.assertEqual(r_patch.status, 200, await r_patch.text())
            patch_data = await r_patch.json()
            self.assertEqual(patch_data["account"]["alias"], "Primary Ultra")
            self.assertEqual(patch_data["account"]["weekly_reset_utc"], {"weekday": 1, "hour": 9, "minute": 0})
            self.assertEqual(
                cost_usage.load_weekly_reset_utc(str(self.cost_config_file)),
                cost_usage.DEFAULT_WEEKLY_RESET_UTC,
            )
            self.assertEqual(
                cost_usage.load_weekly_reset_utc(str(self.cost_config_file), account_id="primary"),
                (1, 9, 0),
            )

            # 3. Multi-account / multi-plan ledger filtering
            multi_ledger = {
                "version": 1,
                "conversations": {
                    "conv_ultra": {
                        "project_id": "demo",
                        "is_observer": False,
                        "is_scheduled": False,
                        "account_id": "primary",
                        "plan_tier": "ultra",
                        "hours": {
                            hour_key: {"gemini-4-neon": [200_000, 500_000, 80_000, 5, 4.5, 9.0]}
                        },
                    },
                    "conv_pro": {
                        "project_id": "demo",
                        "is_observer": False,
                        "is_scheduled": False,
                        "account_id": "pro_slot",
                        "plan_tier": "pro",
                        "hours": {
                            hour_key: {"claude-opus-5-5": [100_000, 200_000, 40_000, 3, 2.25, 4.5]}
                        },
                    },
                    "conv_legacy": legacy_ledger["conversations"]["conv_legacy"],
                },
            }
            self.cost_ledger_file.write_text(json.dumps(multi_ledger), encoding="utf-8")

            r_all = await admin_a.get("/api/costs?scope=all")
            self.assertEqual(r_all.status, 200)
            all_data = await r_all.json()
            self.assertAlmostEqual(all_data["month"]["cost_usd"], 8.0, places=4)
            self.assertEqual(len(all_data["by_account_month"]), 3)
            self.assertEqual(len(all_data["by_plan_month"]), 3)

            r_acct = await admin_a.get("/api/costs?scope=all&account_id=primary")
            self.assertEqual(r_acct.status, 200)
            acct_data = await r_acct.json()
            self.assertEqual(acct_data["filter"], {"account_id": "primary", "plan_tier": None})
            self.assertAlmostEqual(acct_data["month"]["cost_usd"], 4.5, places=4)
            self.assertEqual([r["account_id"] for r in acct_data["by_account_month"]], ["primary"])

            r_plan = await admin_a.get("/api/costs?scope=all&plan_tier=pro")
            self.assertEqual(r_plan.status, 200)
            plan_data = await r_plan.json()
            self.assertEqual(plan_data["filter"], {"account_id": None, "plan_tier": "pro"})
            self.assertAlmostEqual(plan_data["month"]["cost_usd"], 2.25, places=4)
            self.assertEqual([r["plan_tier"] for r in plan_data["by_plan_month"]], ["pro"])

            # Verify zero host paths / emails / tokens in GET /api/costs output
            all_txt = json.dumps(all_data)
            for forbidden in ("alice.alpha@example.com", SYNTH_ACCESS_A, SYNTH_REFRESH_A, str(self.tmp)):
                self.assertNotIn(forbidden, all_txt)
        finally:
            await admin_a.close()

    async def test_c1_symlink_audit_log_refused_fail_closed(self) -> None:
        victim = self.tmp / "victim.txt"
        victim.write_text("KEEP_INTACT\n", encoding="utf-8")
        symlink_audit = self.config_dir / "symlink_audit.jsonl"
        symlink_audit.symlink_to(victim)

        from studio.google_accounts_service import _AccountsAuditLogger

        logger = _AccountsAuditLogger(symlink_audit)
        logger.record(action="add", ok=True, account_id="primary")
        self.assertEqual(victim.read_text(encoding="utf-8"), "KEEP_INTACT\n")

    async def test_ga5_legacy_registry_compat_for_data_sources_costs_and_refresh(self) -> None:
        admin_a, csrf_a = await self._login_client("admin_a", PASS_ADMIN_A)
        try:
            # Seed official /usage quota cache sentinel
            sentinel = '{"source":"official_usage","groups":[{"name":"Gemini","buckets":[]}]}\n'
            self.quota_cache_file.write_text(sentinel, encoding="utf-8")

            # Seed legacy registry with ultra + historical quota, null quota, and missing quota key
            with self.ga_mgr._exclusive_lock():
                reg = self.ga_mgr._load_registry_locked()
                reg["accounts"]["primary"].update({
                    "plan_tier": "ultra",
                    "plan_label": "Google AI Ultra",
                    "quota": {
                        "fetched_at_iso": "2026-11-20T00:00:00Z",
                        "groups": [
                            {
                                "name": "Gemini Models",
                                "buckets": [
                                    {
                                        "id": "gemini-weekly",
                                        "name": "Weekly",
                                        "window": "weekly",
                                        "remaining_fraction": 0.72,
                                        "reset_time": "2026-11-28T00:00:00Z",
                                    }
                                ],
                            }
                        ],
                    },
                })
                reg["accounts"]["legacy_null"] = {
                    "account_id": "legacy_null",
                    "alias": "Legacy Null",
                    "plan_tier": "pro",
                    "plan_label": "Google AI Pro",
                    "quota": None,
                    "status": "ready",
                }
                reg["accounts"]["legacy_missing"] = {
                    "account_id": "legacy_missing",
                    "alias": "Legacy Missing",
                    "plan_tier": "free",
                    "plan_label": "Free",
                    "status": "ready",
                }
                self.ga_mgr._save_registry_locked(reg)

            # StudioDataSources._read_accounts_quota_ro() and GET /api/costs handle all legacy records cleanly
            summary_ro, aliases_ro = self.data_sources._read_accounts_quota_ro()
            self.assertEqual(summary_ro["total_unique_accounts"], 3)
            self.assertEqual(aliases_ro.get("legacy_missing"), "Legacy Missing")
            tier_map = {t["plan_tier"]: t for t in summary_ro["tiers"]}
            # Legacy numeric observations remain history, not fresh aggregate availability.
            self.assertIsNone(tier_map["ultra"]["pools"]["gemini_weekly"]["avg_remaining_pct"])

            r_costs = await admin_a.get("/api/costs?scope=all")
            self.assertEqual(r_costs.status, 200)
            costs_data = await r_costs.json()
            self.assertEqual(costs_data["accounts_quota"]["total_unique_accounts"], 3)

            # Refreshing legacy primary preserves plan_tier="ultra" and leaves quota_cache_file untouched
            self.http_calls.clear()
            r_ref = await admin_a.post(
                "/api/google-accounts/primary/refresh-quota",
                headers=self._write_headers(csrf_a),
                json={},
            )
            self.assertEqual(r_ref.status, 200, await r_ref.text())
            ref_body = await r_ref.json()
            self.assertEqual(ref_body["account"]["plan_tier"], "ultra")
            self.assertEqual(ref_body["account"]["plan_label"], "Google AI Ultra")
            self.assertEqual(ref_body["account"]["quota_summary"]["gemini_weekly_pct"], 72.0)
            self.assertLessEqual(set(self.http_calls), {ga.GOOGLE_USERINFO_URL})
            self.assertEqual(self.quota_cache_file.read_text(encoding="utf-8"), sentinel)
        finally:
            await admin_a.close()



    # Phase A quota truth contracts: offline registry -> core extraction -> HTTP API.
    async def test_phase_a_c1_partial_observation_and_explicit_zero_api_chain(self) -> None:
        admin, _ = await self._login_client("admin_a", PASS_ADMIN_A)
        observed = _phase_a_source()["observed_at"]
        quota = {
            "fetched_at_iso": observed,
            "groups": [{"id": "gemini-family", "name": "Gemini Models", "model_ids": ["gemini-fixture"],
                        "buckets": [{"id": "gemini-weekly", "name": "Weekly", "window": "weekly",
                                     "remaining_fraction": 0.72, "reset_time": "2099-12-08T06:00:00Z"}]}],
        }
        try:
            with self.ga_mgr._exclusive_lock():
                reg = self.ga_mgr._load_registry_locked()
                reg["accounts"]["primary"].update({
                    "plan_tier": "pro", "plan_label": "Google AI Pro", "status": "ready", "quota": quota,
                    "tier": {"raw_id": "pro-fixture", "normalized_class": "pro"},
                    "sources": {name: _phase_a_source() for name in ga.SOURCE_NAMES},
                })
                self.ga_mgr._save_registry_locked(reg)
            self.http_calls.clear()
            before = self.ga_mgr.registry_path.read_bytes()
            for fraction in (0.72, 0):
                if fraction == 0:
                    with self.ga_mgr._exclusive_lock():
                        reg = self.ga_mgr._load_registry_locked()
                        reg["accounts"]["primary"]["quota"]["groups"][0]["buckets"][0]["remaining_fraction"] = 0
                        self.ga_mgr._save_registry_locked(reg)
                    before = self.ga_mgr.registry_path.read_bytes()
                response = await admin.get("/api/google-accounts")
                self.assertEqual(response.status, 200, await response.text())
                body = await response.json()
                account = next(a for a in body["accounts"] if a["account_id"] == "primary")
                summary = account["quota_summary"]
                self.assertEqual(summary["gemini_weekly_pct"], fraction * 100)
                for field in ("gemini_5h_pct", "claude_gpt_5h_pct", "claude_gpt_weekly_pct"):
                    self.assertIsNone(summary[field], field)
                self.assertEqual(summary["groups"][0]["buckets"][0]["fraction"], {"state": "explicit", "value": fraction})
                self.assertEqual(account["plan_tier"], "pro")
                self.assertEqual(account["tier"]["classification_state"], "recognized")
                pool = next(t for t in body["by_plan"]["tiers"] if t["plan_tier"] == "pro")["pools"]["gemini_weekly"]
                self.assertEqual(pool["accounts_with_data"], 1)
                self.assertEqual(pool["avg_remaining_pct"], fraction * 100)
                self.assertIsNone(body["recommendation"]["claude_gpt"]["recommended"])
                if fraction == 0:
                    self.assertIsNone(body["recommendation"]["gemini"]["recommended"])
                self.assertEqual(self.ga_mgr.registry_path.read_bytes(), before, "GET must not mutate facts")
            self.assertEqual(self.http_calls, [])
            self.assertEqual(self.quota_refresh_calls, [])
        finally:
            await admin.close()

    async def test_phase_a_c3_c4_identity_refresh_retains_stale_quota_and_eligibility(self) -> None:
        admin, csrf = await self._login_client("admin_a", PASS_ADMIN_A)
        old = "2026-12-06T05:00:00Z"
        try:
            with self.ga_mgr._exclusive_lock():
                reg = self.ga_mgr._load_registry_locked()
                reg["accounts"]["primary"].update({
                    "plan_tier": "pro", "status": "ready", "last_error": ga.ELIGIBILITY_LOCATION_ERROR,
                    "quota": {"fetched_at_iso": old, "groups": [{"name": "Gemini Models", "buckets": [
                        {"id": "old-weekly", "window": "weekly", "remaining_fraction": 0.72}]}]},
                    "sources": {"quota": _phase_a_source(outcome="eligibility_blocked", freshness="stale",
                        succeeded_at=old, observed_at=old, expires_at="2026-12-06T05:10:00Z",
                        safe_error_code="eligibility_location_restricted"), "tier": _phase_a_source()},
                })
                self.ga_mgr._save_registry_locked(reg)
            raw = {"quota_ok": False, "tier_ok": True, "eligibility_blocked": True,
                   "quota_error": "PRIVATE_DIAGNOSTIC user@example.com /tmp/fixture-private",
                   "sources": {"quota": _phase_a_source(outcome="eligibility_blocked", freshness="stale",
                        succeeded_at=old, observed_at=old, expires_at="2026-12-06T05:10:00Z"), "tier": _phase_a_source()},
                   "receipt": {"status": "blocked", "sources": {"quota": {"status": "blocked"}, "tier": {"status": "cached"}}}}
            self.ga_mgr.refresh_account_quota_and_tier.return_value = raw
            self.ga_mgr.refresh_account_quota_and_tier.side_effect = None
            response = await admin.post("/api/google-accounts/primary/refresh-quota",
                                        headers=self._write_headers(csrf), json={})
            self.assertEqual(response.status, 200, await response.text())
            refreshed = await response.json()
            self.assertTrue(refreshed["quota_tier"]["tier_ok"])
            self.assertEqual(refreshed["quota_tier"]["receipt"]["sources"]["quota"]["status"], "blocked")
            self.assertEqual(refreshed["quota_tier"]["receipt"]["sources"]["identity"]["status"], "started")
            self.assertNotIn("PRIVATE_DIAGNOSTIC", json.dumps(refreshed))
            account = refreshed["account"]
            self.assertEqual(account, next(a for a in refreshed["snapshot"]["accounts"] if a["account_id"] == "primary"))
            self.assertEqual(account["sources"]["identity"]["outcome"], "success")
            self.assertNotEqual(account["sources"]["identity"]["succeeded_at"], old)
            self.assertEqual(account["sources"]["quota"]["succeeded_at"], old)
            self.assertEqual(account["sources"]["quota"]["freshness"], "stale")
            self.assertEqual(account["sources"]["quota"]["outcome"], "eligibility_blocked")
            self.assertEqual(account["last_error"], ga.ELIGIBILITY_LOCATION_ERROR)
            self.assertEqual(account["quota_summary"]["gemini_weekly_pct"], 72)
            self.http_calls.clear()
            before = self.ga_mgr.registry_path.read_bytes()
            for _ in range(2):
                response = await admin.get("/api/google-accounts")
                reloaded = await response.json()
                latest = next(a for a in reloaded["accounts"] if a["account_id"] == "primary")
                self.assertEqual(latest["sources"]["quota"], account["sources"]["quota"])
                self.assertIsNone(reloaded["recommendation"]["gemini"]["recommended"])
                self.assertEqual(self.ga_mgr.registry_path.read_bytes(), before)
            self.assertEqual(self.http_calls, [])
        finally:
            await admin.close()

    async def test_phase_a_refresh_account_uses_post_collection_snapshot(self) -> None:
        admin, csrf = await self._login_client("admin_a", PASS_ADMIN_A)
        def collect(account_id):
            with self.ga_mgr._exclusive_lock():
                reg = self.ga_mgr._load_registry_locked()
                record = reg["accounts"][account_id]
                record["sources"] = {"quota": _phase_a_source(), "tier": _phase_a_source()}
                record["quota"] = {"fetched_at_iso": "2099-12-07T06:00:00Z", "groups": [
                    {"name": "Gemini", "buckets": [{"id": "new-weekly", "window": "weekly", "remaining_fraction": 0.37}]}]}
                self.ga_mgr._save_registry_locked(reg)
            return {"quota_ok": True, "tier_ok": True, "receipt": {"status": "started", "sources": {"quota": {"status": "started"}}}}
        try:
            self.ga_mgr.refresh_account_quota_and_tier.side_effect = collect
            response = await admin.post("/api/google-accounts/primary/refresh-quota", headers=self._write_headers(csrf), json={})
            self.assertEqual(response.status, 200, await response.text())
            body = await response.json()
            self.assertEqual(body["account"]["quota_summary"]["gemini_weekly_pct"], 37)
            self.assertEqual(body["account"], next(a for a in body["snapshot"]["accounts"] if a["account_id"] == "primary"))
        finally:
            await admin.close()

    async def test_refresh_all_merges_identity_and_quota_errors_without_500(self) -> None:
        admin_a, csrf_a = await self._login_client("admin_a", PASS_ADMIN_A)
        cases = (
            ("success", {}, {"primary": {"quota_ok": True, "tier_ok": True}}, None, {}),
            ("identity", {"primary": "identity failed"}, {}, None,
             {"primary": "identity failed"}),
            ("quota", {}, {"primary": {"quota_ok": False, "tier_ok": True,
                                       "quota_error": "quota unavailable"}}, None,
             {"primary": "Account quota collection failed"}),
            ("preserve_and_merge", {"primary": "identity failed"},
             {"primary": {"quota_ok": False, "quota_error": "must not overwrite"},
              "secondary": {"quota_ok": True, "tier_ok": False, "tier_error": "tier unavailable"}},
             None, {"primary": "identity failed", "secondary": "Account tier collection failed"}),
            ("collector_exception", {}, {}, RuntimeError("collector unavailable"),
             {"quota_tier": "配额/订阅采集失败"}),
            ("sanitized_exception", {}, {}, RuntimeError("collector failed at /home/example-user/private for user@example.com"),
             None),
        )
        try:
            for name, identity_errors, quota_results, exc, expected in cases:
                with self.subTest(name=name):
                    identity = {"refreshed": ["primary"], "errors": dict(identity_errors)}
                    with mock.patch.object(self.ga_mgr, "refresh_all_accounts", return_value=identity), \
                         mock.patch.object(self.ga_mgr, "refresh_all_quotas_and_tiers",
                                           return_value={"results": quota_results}, side_effect=exc):
                        response = await admin_a.post(
                            "/api/google-accounts/refresh-all",
                            headers=self._write_headers(csrf_a), json={},
                        )
                        self.assertEqual(response.status, 200, await response.text())
                        body = await response.json()
                    self.assertTrue(body["ok"])
                    self.assertEqual(body["refreshed"], ["primary"])
                    self.assertIn("accounts", body["snapshot"])
                    if expected is not None:
                        self.assertEqual(body["errors"], expected)
                    else:
                        self.assertTrue(body["errors"]["quota_tier"])
                        self.assertNotIn("/home/example-user", json.dumps(body))
                        self.assertNotIn("user@example.com", json.dumps(body))
                    self.assertEqual(body["all_succeeded"], not body["errors"])
                    audit = json.loads(self.audit_log_path.read_text().splitlines()[-1])
                    self.assertEqual(audit["ok"], not body["errors"])
                    self.assertEqual(identity["errors"], identity_errors)
        finally:
            await admin_a.close()


    async def test_c5_refresh_account_quota_tier_allowlist_partial_and_exception(self) -> None:
        admin, csrf = await self._login_client("admin_a", PASS_ADMIN_A)
        private = "UNTRUSTED_PRIVATE_VALUE user@example.com /home/example-user/private"
        cases = (
            ({"quota_ok": True, "tier_ok": True, "private_debug": private}, None,
             {"quota_ok": True, "tier_ok": True, "eligibility_blocked": False}),
            ({"quota_ok": False, "tier_ok": False, "eligibility_blocked": True,
              "quota_error": private, "tier_error": private, "access_token": private}, None,
             {"quota_ok": False, "tier_ok": False, "eligibility_blocked": True,
              "quota_error": ga.ELIGIBILITY_LOCATION_ERROR, "tier_error": "Account tier collection failed"}),
            ({"quota_ok": True, "tier_ok": False, "tier_error": private}, None,
             {"quota_ok": True, "tier_ok": False, "eligibility_blocked": False,
              "tier_error": "Account tier collection failed"}),
            ({"quota_ok": "true", "tier_ok": 1, "eligibility_blocked": "true", "error": private}, None,
             {"quota_ok": False, "tier_ok": False, "eligibility_blocked": False,
              "quota_error": "Account quota collection failed", "tier_error": "Account tier collection failed"}),
            (None, RuntimeError(private),
             {"quota_ok": False, "tier_ok": False, "eligibility_blocked": False,
              "quota_error": "Account quota collection failed", "tier_error": "Account tier collection failed"}),
            ({"quota_ok": False, "tier_ok": False,
              "quota_error": "Account state changed during collection"}, None,
             {"quota_ok": False, "tier_ok": False, "eligibility_blocked": False,
              "quota_error": "Account state changed during collection", "tier_error": "Account tier collection failed"}),
        )
        try:
            for raw_status, exc, expected in cases:
                with self.subTest(expected=expected):
                    with mock.patch.object(self.ga_mgr, "refresh_account_quota_and_tier", return_value=raw_status, side_effect=exc):
                        response = await admin.post("/api/google-accounts/primary/refresh-quota",
                                                    headers=self._write_headers(csrf), json={})
                    self.assertEqual(response.status, 200, await response.text())
                    body = await response.json()
                    self.assertTrue(body["ok"], "Identity success must survive collection failures")
                    self.assertEqual({key: value for key, value in body["quota_tier"].items() if key != "receipt"}, expected)
                    self.assertIn(body["quota_tier"]["receipt"]["sources"]["identity"]["status"], ("started", "cached"))
                    self.assertEqual(body["account"]["status"], "ready")
                    self.assertNotIn(private, json.dumps(body) + self.audit_log_path.read_text())
                    audit = json.loads(self.audit_log_path.read_text().splitlines()[-1])
                    self.assertEqual(audit["ok"], expected["quota_ok"] and expected["tier_ok"])
        finally:
            await admin.close()

    async def test_c5_refresh_all_uses_identical_safe_quota_tier_contract(self) -> None:
        admin, csrf = await self._login_client("admin_a", PASS_ADMIN_A)
        private = "UNTRUSTED_PRIVATE_VALUE user@example.com /home/example-user/private"
        raw_results = {"primary": {"quota_ok": False, "tier_ok": False, "eligibility_blocked": True,
                                   "quota_error": private, "tier_error": private, "debug": private},
                       "secondary": {"quota_ok": True, "tier_ok": False, "tier_error": private},
                       "bad/id": {"error": private}}
        try:
            with (mock.patch.object(self.ga_mgr, "refresh_all_accounts", return_value={"refreshed": [], "errors": {}}),
                  mock.patch.object(self.ga_mgr, "refresh_all_quotas_and_tiers", return_value={"results": raw_results})):
                response = await admin.post("/api/google-accounts/refresh-all",
                                            headers=self._write_headers(csrf), json={})
            self.assertEqual(response.status, 200, await response.text())
            body = await response.json()
            self.assertFalse(body["all_succeeded"])
            self.assertEqual(body["quota_tier"]["primary"], {
                "quota_ok": False, "tier_ok": False, "eligibility_blocked": True,
                "quota_error": ga.ELIGIBILITY_LOCATION_ERROR, "tier_error": "Account tier collection failed",
            })
            self.assertEqual(body["errors"]["primary"], ga.ELIGIBILITY_LOCATION_ERROR)
            self.assertEqual(body["errors"]["secondary"], "Account tier collection failed")
            self.assertNotIn("bad/id", body["quota_tier"])
            self.assertNotIn(private, json.dumps(body) + self.audit_log_path.read_text())
            self.assertNotIn("bad/id", json.dumps(body))
        finally:
            await admin.close()

    async def test_c5_refresh_routes_keep_rbac_csrf_origin_and_json_gates(self) -> None:
        readonly, ro_csrf = await self._login_client("ro_user", PASS_RO)
        admin, csrf = await self._login_client("admin_a", PASS_ADMIN_A)
        try:
            for route in ("/api/google-accounts/primary/refresh-quota", "/api/google-accounts/refresh-all"):
                for client, headers, kwargs, expected in (
                    (readonly, self._write_headers(ro_csrf), {"json": {}}, 403),
                    (admin, self._write_headers(csrf, Origin="https://untrusted.example"), {"json": {}}, 403),
                    (admin, self._write_headers("wrong-csrf"), {"json": {}}, 403),
                    (admin, self._write_headers(csrf, **{"Content-Type": "text/plain"}), {"data": "{}"}, 415),
                ):
                    with mock.patch.object(self.ga_mgr, "refresh_account") as identity, \
                         mock.patch.object(self.ga_mgr, "refresh_all_accounts") as all_identity, \
                         mock.patch.object(self.ga_mgr, "refresh_all_quotas_and_tiers") as all_quota:
                        response = await client.post(route, headers=headers, **kwargs)
                        self.assertEqual(response.status, expected, await response.text())
                        identity.assert_not_called()
                        all_identity.assert_not_called()
                        all_quota.assert_not_called()
        finally:
            await readonly.close()
            await admin.close()


if __name__ == "__main__":
    unittest.main()

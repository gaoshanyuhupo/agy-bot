#!/usr/bin/env python3
"""Offline unit & integration tests for M1 multi-Google-account engine, cost ledger, Telegram Bridge, and IPC.

Covers C1..C8 activation identity and storage security offline inside `TemporaryDirectory` with zero network I/O, zero real `agy` OAuth calls,
and zero touches to the host `~/.gemini/antigravity-cli/antigravity-oauth-token`.
"""

from __future__ import annotations

import contextlib
import datetime
import gc
import hashlib
import http.client
import importlib
import io
import json
import logging
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
import urllib.error
import warnings

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import cost_usage  # noqa: E402
import google_accounts  # noqa: E402
import studio_ipc  # noqa: E402


def _mock_access_token(tag: str = "A") -> str:
    return "ya" + "29." + f"EXAMPLE_MOCK_ACCESS_{tag}_" + (tag * 10)


def _mock_refresh_token(tag: str = "A") -> str:
    return "1/" + "/" + f"EXAMPLE_MOCK_REFRESH_{tag}_" + (tag * 10)


def _make_token_bytes(email: str = "alice@example.com", tag: str = "A", expiry: str | None = None) -> bytes:
    if expiry is None:
        exp_dt = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)
        expiry = exp_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {
        "auth_method": "oauth-personal",
        "id_token_email": email,
        "token": {
            "access_token": _mock_access_token(tag),
            "refresh_token": _mock_refresh_token(tag),
            "expiry": expiry,
        },
        "writer_id": "test-writer",
    }
    return json.dumps(doc).encode("utf-8")


def _load_isolated_bridge(tmp: str, extra_env: dict[str, str] | None = None):
    """Reload bridge in an isolated temp environment, clearing ambient AGY_TG_BOT_* & AGY_STUDIO_* vars."""
    ambient_clear = {
        k: ""
        for k in list(os.environ.keys())
        if k.startswith(("AGY_TG_BOT_", "AGY_STUDIO_", "AGY_GOOGLE_ACCOUNTS_", "AGY_HOST_OAUTH_"))
    }
    env_patch = {
        **ambient_clear,
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_MEMORY_TAINT_FILE": os.path.join(tmp, "memory_taint.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "-1001234567890,111,222",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_ADMIN_USERS": "111",
        "AGY_TG_READONLY_USERS": "222",
        "AGY_TG_ALLOW_GROUP_READONLY": "0",
        "AGY_TG_BOT_TOKEN": "123456789:EXAMPLE_ACCOUNTS_TEST_TOKEN_01",
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_BOT_CHAIN": "",
        "AGY_BOT_ORIGIN_MSG_ID": "0",
        "AGY_BOT_MENTION_HOP": "0",
        "AGY_GOOGLE_ACCOUNTS_DIR": os.path.join(tmp, "accounts"),
        "AGY_HOST_OAUTH_TOKEN_FILE": os.path.join(tmp, "host_gemini", "antigravity-oauth-token"),
        "AGY_STUDIO_CONFIG_DIR": os.path.join(tmp, "studio_cfg"),
        "AGY_STUDIO_USERS_FILE": os.path.join(tmp, "studio_cfg", "users.json"),
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import access_control  # noqa: E402
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(access_control)
        importlib.reload(bot_bus)
        importlib.reload(bridge)
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        bridge.BRAIN_ROOT = os.path.join(tmp, "brain")
        bridge.COST_LEDGER_FILE = os.path.join(tmp, "cache", "cost_ledger_v2.json")
        bridge.COST_CONFIG_FILE = os.path.join(tmp, "cache", "cost_config.json")
        bridge.QUOTA_CACHE_FILE = os.path.join(tmp, "cache", "quota_usage.json")
        bridge.COST_LEDGER_LOCK = os.path.join(tmp, "cache", "cost_ledger.lock")
        bridge._google_account_mgr = None
        bridge._google_login_flow_mgr = None
        return bridge


def _ipc_post(sock_path: str, path: str, body: dict, headers: dict[str, str], timeout: float = 5.0) -> tuple[int, dict]:
    raw = json.dumps(body).encode("utf-8")
    req_headers = {
        "Host": "localhost",
        "Connection": "close",
        "Content-Type": "application/json",
        "Content-Length": str(len(raw)),
        **headers,
    }
    header_lines = [f"POST {path} HTTP/1.1"]
    header_lines.extend(f"{k}: {v}" for k, v in req_headers.items())
    payload = ("\r\n".join(header_lines) + "\r\n\r\n").encode("iso-8859-1") + raw

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    resp: http.client.HTTPResponse | None = None
    try:
        sock.settimeout(timeout)
        sock.connect(sock_path)
        try:
            sock.sendall(payload)
        except (BrokenPipeError, ConnectionResetError):
            # Server may fail-closed (e.g. proxy headers or wrong SO_PEERCRED UID),
            # write 403, and close the socket before sendall finishes; read the buffered response.
            pass
        resp = http.client.HTTPResponse(sock, method="POST")
        resp.begin()
        data = json.loads(resp.read().decode("utf-8"))
        return resp.status, data
    finally:
        if resp is not None:
            resp.close()
        sock.close()


# ---------------------------------------------------------------------------
# C3: Storage, Permissions, Anti-Symlink, Zero-Token Registry, & Atomic Switch
# ---------------------------------------------------------------------------

class TestGoogleAccountStorageSecurity(unittest.TestCase):
    def test_account_id_whitelist_and_forbidden_names(self) -> None:
        for ok_id in ("primary", "work-1", "a_b_0", "x", "a" + "0" * 47):
            self.assertEqual(ok_id, google_accounts.validate_account_id(ok_id))

        bad_ids = [
            "",
            ".",
            "..",
            "../escape",
            "a/b",
            "a\\b",
            "__proto__",
            "constructor",
            "prototype",
            "UpperCase",
            "-leading-dash",
            "_leading_underscore",
            "bad space",
            "null\x00byte",
            "a" * 49,
            123,
            None,
        ]
        for bad in bad_ids:
            with self.assertRaises(ValueError, msg=f"Expected ValueError for {bad!r}"):
                google_accounts.validate_account_id(bad)

    def test_host_adoption_permissions_zero_token_registry_and_public_view(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_store_") as tmp:
            root = Path(tmp) / "accounts"
            host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            tok_bytes = _make_token_bytes("alice@example.com", tag="HOST1")
            host_tok.write_bytes(tok_bytes)

            mgr = google_accounts.GoogleAccountManager(
                root_dir=root,
                host_token_path=host_tok,
                quota_cache_file=Path(tmp) / "cache" / "quota_usage.json",
                cost_config_file=Path(tmp) / "cache" / "cost_config.json",
            )
            accts = mgr.list_accounts()
            self.assertEqual(len(accts), 1)
            self.assertEqual(accts[0]["account_id"], "primary")
            self.assertTrue(accts[0]["is_active"])
            self.assertTrue(accts[0]["is_host_adopted"])
            self.assertEqual(accts[0]["email_masked"], "a***e@example.com")

            # Verify 0700 dirs and 0600 files
            self.assertEqual(stat.S_IMODE(os.stat(root).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(root / "profiles").st_mode), 0o700)
            pdir = mgr.profile_dir_for("primary")
            self.assertEqual(stat.S_IMODE(os.stat(pdir).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(pdir / "antigravity-acp").st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(mgr.registry_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(mgr.lock_path).st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(os.stat(mgr.token_path_for("primary")).st_mode), 0o600)

            # Verify registry.json has ZERO plaintext token fields or token substrings
            reg_text = mgr.registry_path.read_text(encoding="utf-8")
            self.assertRegex(json.loads(reg_text)["accounts"]["primary"].get("lifecycle_generation", ""),
                             r"^[a-f0-9]{32}$")
            for forbidden in ("access_token", "refresh_token", "id_token", "code_verifier", "oauth_state", "EXAMPLE_MOCK_ACCESS_HOST1"):
                self.assertNotIn(forbidden, reg_text)

            # Verify public dicts expose zero paths or profile_dir
            pub_json = json.dumps(accts)
            self.assertNotIn("lifecycle_generation", pub_json)
            self.assertNotIn("profile_dir", pub_json)
            self.assertNotIn(str(root), pub_json)
            self.assertNotIn("alice@example.com", pub_json)

            # Verify group view omits email_masked and any email-domain suffix
            grp_accts = mgr.list_accounts(for_group=True)
            grp_json = json.dumps(grp_accts)
            self.assertNotIn("email", grp_json)
            self.assertNotIn("@example.com", grp_json)
            self.assertNotIn(str(root), grp_json)

    def test_symlink_fail_closed_on_adoption_read_and_switch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_sym_") as tmp:
            root = Path(tmp) / "accounts"
            real_tok = Path(tmp) / "real.json"
            real_tok.write_bytes(_make_token_bytes("real@example.com", tag="SYM1"))
            sym_host = Path(tmp) / "host_link"
            os.symlink(real_tok, sym_host)

            # Symlinked host token MUST NOT be adopted
            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=sym_host)
            self.assertEqual(mgr.list_accounts(), [])

            # Symlinked target token file inside profile MUST fail-closed on switch
            real_host = Path(tmp) / "real_host_token"
            real_host.write_bytes(_make_token_bytes("host@example.com", tag="H0"))
            mgr2 = google_accounts.GoogleAccountManager(root_dir=Path(tmp) / "acc2", host_token_path=real_host)
            mgr2.add_account("work", alias="Work")
            tpath = mgr2.token_path_for("work")
            os.symlink(real_tok, tpath)
            with self.assertRaises(google_accounts.SymlinkSecurityError):
                mgr2.switch_account("work")
            # Original host token MUST remain untouched
            self.assertIn("EXAMPLE_MOCK_ACCESS_H0", real_host.read_text(encoding="utf-8"))

            # Symlinked registry.json MUST fail-closed
            evil_reg = Path(tmp) / "evil_reg.json"
            evil_reg.write_text('{"version":1,"accounts":{}}', encoding="utf-8")
            mgr2.registry_path.unlink()
            os.symlink(evil_reg, mgr2.registry_path)
            with self.assertRaises(google_accounts.SymlinkSecurityError):
                mgr2.list_accounts()

    def test_switch_writes_back_refreshed_host_token_and_aborts_cleanly_on_corrupt_target(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_sw_") as tmp:
            root = Path(tmp) / "accounts"
            host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            host_tok.write_bytes(_make_token_bytes("primary@example.com", tag="OLD1"))

            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            mgr.add_account("work", alias="Work")
            mgr.add_account("broken", alias="Broken")

            # Simulate CLI auto-refreshing host token while primary is active
            refreshed_primary = _make_token_bytes("primary@example.com", tag="RENEWED1")
            host_tok.write_bytes(refreshed_primary)

            # Corrupt target token -> switch MUST abort without modifying host token or active_account_id
            mgr.token_path_for("broken").write_bytes(b"{not valid json")
            with self.assertRaises(google_accounts.AccountError):
                mgr.switch_account("broken")
            self.assertEqual(host_tok.read_bytes(), refreshed_primary)
            self.assertEqual(mgr.get_active_account()["account_id"], "primary")

            # Valid target token -> writes back RENEWED1 to primary slot, then replaces host token with WORK2
            work_bytes = _make_token_bytes("work@example.com", tag="WORK2")
            mgr.token_path_for("work").write_bytes(work_bytes)
            mgr.register_logged_in_account("work", token_doc=json.loads(work_bytes))
            res = mgr.switch_account("work")
            self.assertTrue(res["ok"])
            self.assertEqual(res["previous_account_id"], "primary")
            self.assertEqual(res["active_account_id"], "work")
            self.assertEqual(host_tok.read_bytes(), work_bytes)
            self.assertEqual(mgr.token_path_for("primary").read_bytes(), refreshed_primary)
            self.assertEqual(stat.S_IMODE(os.stat(host_tok).st_mode), 0o600)

    def test_self_switch_active_account_preserves_renewed_host_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_selfsw_") as tmp:
            root = Path(tmp) / "accounts"
            host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            old_bytes = _make_token_bytes("primary@example.com", tag="OLD")
            host_tok.write_bytes(old_bytes)

            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            self.assertEqual(mgr.get_active_account()["account_id"], "primary")
            self.assertEqual(mgr.token_path_for("primary").read_bytes(), old_bytes)

            # Simulate host CLI auto-refreshing token while primary remains active
            renewed_bytes = _make_token_bytes("primary@example.com", tag="RENEWED")
            host_tok.write_bytes(renewed_bytes)

            # Self-switching to active account MUST preserve RENEWED in both host and slot
            res = mgr.switch_account("primary")
            self.assertTrue(res["ok"])
            self.assertEqual(res["active_account_id"], "primary")
            self.assertFalse(res["switched"])
            self.assertEqual(host_tok.read_bytes(), renewed_bytes)
            self.assertEqual(mgr.token_path_for("primary").read_bytes(), renewed_bytes)
            self.assertNotIn(b"OLD", host_tok.read_bytes())
            self.assertNotIn(b"OLD", mgr.token_path_for("primary").read_bytes())


# ---------------------------------------------------------------------------
# Account activation identity contract (C1-C8): real switches, isolated files only
# ---------------------------------------------------------------------------

class TestGoogleAccountSwitchIdentity(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="ga_switch_identity_")
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.host = self.base / "host" / "antigravity-oauth-token"
        self.host.parent.mkdir(mode=0o700)
        self.original = {
            aid: _make_token_bytes(f"{aid}@example.com", tag=f"SWITCH_{aid.upper()}")
            for aid in ("primary", "blg", "third")
        }
        self.host.write_bytes(self.original["primary"])
        self.host.chmod(0o600)
        self.quota = self.base / "cache" / "quota.json"
        self.cost = self.base / "cache" / "cost.json"
        self.quota.parent.mkdir(mode=0o700)
        for path in (self.quota, self.cost):
            path.write_bytes(b'{"account_id":"primary","fixture":"before"}\n')
            path.chmod(0o600)

        self.output = io.StringIO()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(contextlib.redirect_stderr(self.output))
        stack.enter_context(mock.patch("socket.socket.connect", side_effect=AssertionError("Network forbidden")))
        stack.enter_context(mock.patch("subprocess.Popen", side_effect=AssertionError("OAuth subprocess forbidden")))
        handler = logging.StreamHandler(self.output)
        logging.getLogger().addHandler(handler)
        self.addCleanup(logging.getLogger().removeHandler, handler)
        self.responses: list[str] = []
        self.mgr = self._manager()
        for aid in ("blg", "third"):
            self.mgr.add_account(aid, alias=aid.upper())
            self.mgr.token_path_for(aid).write_bytes(self.original[aid])
            self.mgr.token_path_for(aid).chmod(0o600)
            self.mgr.register_logged_in_account(aid, token_doc=json.loads(self.original[aid]))

        reg = self._registry()
        for idx, aid in enumerate(("primary", "blg", "third")):
            reg["accounts"][aid]["quota"] = {
                "fetched_at_epoch": 1700000000.0,
                "fetched_at_iso": "2023-11-14T22:13:20Z",
                "groups": [{"name": aid, "buckets": []}],
                "weekly_reset_utc": {"weekday": idx, "hour": idx + 1, "minute": 0},
            }
        self._write_registry(reg)

    def _manager(self) -> google_accounts.GoogleAccountManager:
        return google_accounts.GoogleAccountManager(
            root_dir=self.base / "accounts",
            host_token_path=self.host,
            quota_cache_file=self.quota,
            cost_config_file=self.cost,
            http_request_fn=mock.Mock(side_effect=AssertionError("HTTP forbidden")),
            popen_fn=mock.Mock(side_effect=AssertionError("OAuth subprocess forbidden")),
        )

    def _registry(self) -> dict:
        return json.loads(self.mgr.registry_path.read_bytes())

    def _write_registry(self, reg: dict) -> None:
        self.mgr.registry_path.write_text(json.dumps(reg), encoding="utf-8")

    def _set_active(self, aid: str) -> None:
        reg = self._registry()
        reg["active_account_id"] = aid
        self._write_registry(reg)

    def _snapshot(self) -> dict[str, bytes | None]:
        paths = {"host": self.host, "registry": self.mgr.registry_path, "quota": self.quota, "cost": self.cost}
        paths.update({aid: self.mgr.token_path_for(aid) for aid in self.original})
        return {name: path.read_bytes() if path.exists() else None for name, path in paths.items()}

    def _assert_bytes(self, actual: bytes, expected: bytes, label: str) -> None:
        # Never include credential bytes (even synthetic ones) in a failure receipt.
        self.assertTrue(actual == expected, msg=f"{label}: byte snapshot changed")

    def _switch(self, aid: str) -> dict:
        try:
            result = self.mgr.switch_account(aid)
        except Exception as exc:
            self.responses.append(str(exc))
            raise
        self.responses.append(json.dumps(result))
        return result

    def tearDown(self) -> None:
        public_text = self.output.getvalue() + "\n".join(self.responses) + self.mgr.registry_path.read_text(encoding="utf-8")
        for marker in ("EXAMPLE_MOCK_ACCESS_", "EXAMPLE_MOCK_REFRESH_", "EXAMPLE_MOCK_ID_"):
            self.assertNotIn(marker, public_text)

    def _assert_rejected_without_writes(self, aid: str, error: type[Exception] = google_accounts.AccountError) -> str:
        before = self._snapshot()
        with self.assertRaises(error) as caught:
            self._switch(aid)
        self.assertTrue(self._snapshot() == before, msg="Rejected switch mutated host/slots/registry/caches")
        return str(caught.exception)

    def _assert_active(self, aid: str, expected_host: bytes) -> None:
        reg = self._registry()
        self.assertEqual(reg["active_account_id"], aid)
        self._assert_bytes(self.host.read_bytes(), expected_host, "active host")
        self.assertEqual(json.loads(self.quota.read_bytes())["account_id"], aid)
        cached = json.loads(self.quota.read_bytes())
        self.assertEqual(cached["freshness"], "stale")
        self.assertEqual(cached["fetched_at_iso"], reg["accounts"][aid]["quota"]["fetched_at_iso"])
        # Legacy quota may be republished as history, but cannot set a current reset.
        cost = json.loads(self.cost.read_bytes())
        self.assertNotIn(aid, cost.get("account_weekly_resets", {}))

    def test_c1_mismatched_target_rejected_even_when_host_matches_target_account(self) -> None:
        for active in ("primary", "blg"):
            for host_id in ("primary", "blg"):
                with self.subTest(active=active, host_id=host_id):
                    self._set_active(active)
                    self.host.write_bytes(self.original[host_id])
                    self.mgr.token_path_for("blg").write_bytes(self.original["primary"])
                    message = self._assert_rejected_without_writes("blg")
                    self.assertRegex(message.lower(), r"identity.*log.?in|identity.*log in")

    def test_c2_self_switch_repairs_registry_host_drift_without_overwriting_target(self) -> None:
        self._set_active("blg")
        before = self._snapshot()
        result = self._switch("blg")
        self.assertTrue(result["ok"])
        host_restored = self.host.read_bytes() == self.original["blg"]
        target_preserved = self.mgr.token_path_for("blg").read_bytes() == before["blg"]
        self.assertTrue(host_restored and target_preserved,
                        msg=f"host_restored={host_restored}, saved_target_preserved={target_preserved}")
        for aid in self.original:
            self._assert_bytes(self.mgr.token_path_for(aid).read_bytes(), before[aid], f"preserved {aid} slot")
        self._assert_active("blg", self.original["blg"])

    def test_c3_unrelated_host_never_contaminates_previous_or_third_slot(self) -> None:
        self.host.write_bytes(_make_token_bytes("third@example.com", tag="THIRD_UNREGISTERED_REFRESH"))
        before = self._snapshot()
        self.assertTrue(self._switch("blg")["ok"])
        for aid in self.original:
            self._assert_bytes(self.mgr.token_path_for(aid).read_bytes(), before[aid], f"preserved {aid} slot")
        self._assert_active("blg", self.original["blg"])

    def test_c4_normal_cross_switch_updates_host_registry_and_caches(self) -> None:
        result = self._switch("blg")
        self.assertTrue(result["ok"])
        self.assertTrue(result["switched"])
        self.assertEqual(result["previous_account_id"], "primary")
        self.assertEqual(result["active_account_id"], "blg")
        self._assert_active("blg", self.original["blg"])
        for aid, raw in self.original.items():
            self._assert_bytes(self.mgr.token_path_for(aid).read_bytes(), raw, f"preserved {aid} slot")
        self.assertNotIn(str(self.base), json.dumps(result))

    def test_c5_same_identity_refreshed_host_preserved_on_cross_and_self_switch(self) -> None:
        renewed = _make_token_bytes("primary@example.com", tag="SWITCH_RENEWED_PRIMARY")
        for target in ("blg", "primary"):
            with self.subTest(target=target):
                self._set_active("primary")
                self.host.write_bytes(renewed)
                self.mgr.token_path_for("primary").write_bytes(self.original["primary"])
                result = self._switch(target)
                self.assertTrue(result["ok"])
                self.assertEqual(result["switched"], target != "primary")
                self._assert_bytes(self.mgr.token_path_for("primary").read_bytes(), renewed, "refreshed primary slot")
                self._assert_active(target, renewed if target == "primary" else self.original["blg"])

    def test_c6_invalid_or_unidentified_target_rejected_without_writes(self) -> None:
        cases: list[tuple[str, bytes | None]] = [
            ("missing", None), ("corrupt", b"{invalid JSON"),
            ("non_object", b"[]"), ("missing_token", b'{}'),
        ]
        for label, email in (("missing_identity", None), ("empty_identity", ""),
                             ("blank_identity", " \t\n"), ("non_string_identity", 7),
                             ("invalid_email", "blg"), ("masked_email", "b***g@example.com")):
            doc = json.loads(self.original["blg"])
            if email is None:
                doc.pop("id_token_email")
            else:
                doc["id_token_email"] = email
            cases.append((label, json.dumps(doc).encode("utf-8")))
        for label, raw in cases:
            with self.subTest(case=label):
                path = self.mgr.token_path_for("blg")
                if raw is None:
                    path.unlink()
                else:
                    path.write_bytes(raw)
                self._assert_rejected_without_writes("blg")

    def test_c6_untrusted_registry_identity_has_no_alias_or_fingerprint_fallback(self) -> None:
        for identity in (None, "", " \t", 7, "blg", "b***g@example.com", "third@example.com"):
            with self.subTest(identity=identity):
                reg = self._registry()
                rec = reg["accounts"]["blg"]
                rec["alias"] = "blg@example.com"
                rec["google_user_id"] = "synthetic-blg-uid"
                rec["credential_fingerprint"] = google_accounts.compute_credential_fingerprint("synthetic-blg-uid")
                if identity is None:
                    rec.pop("email", None)
                else:
                    rec["email"] = identity
                self._write_registry(reg)
                self._assert_rejected_without_writes("blg")

    def test_c6_email_comparison_normalizes_case_and_outer_whitespace(self) -> None:
        reg = self._registry()
        reg["accounts"]["primary"]["email"] = " PRIMARY@example.COM \t"
        reg["accounts"]["blg"]["email"] = " \tBLG@example.com\n"
        self._write_registry(reg)
        renewed = _make_token_bytes(" primary@EXAMPLE.com ", tag="NORMALIZED_REFRESH")
        target = _make_token_bytes("  BlG@ExAmPlE.CoM \t", tag="NORMALIZED_TARGET")
        self.host.write_bytes(renewed)
        self.mgr.token_path_for("blg").write_bytes(target)
        self.assertTrue(self._switch("blg")["ok"])
        self._assert_bytes(self.mgr.token_path_for("primary").read_bytes(), renewed, "normalized previous identity")
        self._assert_active("blg", target)

    def test_c7_missing_corrupt_or_unidentified_host_restores_trusted_target(self) -> None:
        variants: list[tuple[str, bytes | None]] = [("missing", None), ("corrupt", b"{invalid JSON")]
        for label, identity in (("missing_identity", None), ("blank_identity", " \t"),
                                ("non_string_identity", 7), ("invalid_email", "primary")):
            doc = json.loads(self.original["primary"])
            if identity is None:
                doc.pop("id_token_email")
            else:
                doc["id_token_email"] = identity
            variants.append((label, json.dumps(doc).encode("utf-8")))
        for label, raw in variants:
            with self.subTest(host=label):
                self._set_active("primary")
                if raw is None:
                    self.host.unlink()
                else:
                    self.host.write_bytes(raw)
                before = self._snapshot()
                self.assertTrue(self._switch("blg")["ok"])
                for aid in self.original:
                    self._assert_bytes(self.mgr.token_path_for(aid).read_bytes(), before[aid], f"preserved {aid} slot")
                self._assert_active("blg", self.original["blg"])

    def test_c7_unknown_previous_identity_never_authorizes_host_writeback(self) -> None:
        for identity in (None, "", " \t", 7, "primary", "p***y@example.com"):
            with self.subTest(previous_identity=identity):
                reg = self._registry()
                reg["active_account_id"] = "primary"
                if identity is None:
                    reg["accounts"]["primary"].pop("email", None)
                else:
                    reg["accounts"]["primary"]["email"] = identity
                self._write_registry(reg)
                self.host.write_bytes(_make_token_bytes("primary@example.com", tag="UNTRUSTED_REFRESH"))
                before = self._snapshot()
                self.assertTrue(self._switch("blg")["ok"])
                for aid in self.original:
                    self._assert_bytes(self.mgr.token_path_for(aid).read_bytes(), before[aid], f"preserved {aid} slot")
                self._assert_active("blg", self.original["blg"])

    def test_c8_symlinked_paths_and_parents_rejected_without_touching_referents(self) -> None:
        paths = {"target": self.mgr.token_path_for("blg"), "host": self.host,
                 "registry": self.mgr.registry_path, "lock": self.mgr.lock_path}
        for name, leaf in paths.items():
            for parent in (False, True):
                with self.subTest(path=name, parent=parent):
                    path = leaf.parent if parent else leaf
                    backing = self.base / "symlink_referent"
                    path.rename(backing)
                    path.symlink_to(backing, target_is_directory=parent)
                    try:
                        if parent:
                            referent_before = {str(p.relative_to(backing)): p.read_bytes()
                                               for p in backing.rglob("*") if p.is_file()}
                        else:
                            referent_before = backing.read_bytes()
                        self._assert_rejected_without_writes("blg", google_accounts.SymlinkSecurityError)
                        self.assertTrue(path.is_symlink())
                        if parent:
                            referent_after = {str(p.relative_to(backing)): p.read_bytes()
                                              for p in backing.rglob("*") if p.is_file()}
                        else:
                            referent_after = backing.read_bytes()
                        self.assertTrue(referent_before == referent_after, msg="Symlink referent changed")
                    finally:
                        path.unlink()
                        backing.rename(path)

    def test_c8_independent_managers_serialize_with_real_flock(self) -> None:
        second = self._manager()
        self.assertIsNot(self.mgr._thread_lock, second._thread_lock)
        acquired_first = threading.Event()
        attempted_second = threading.Event()
        acquired_second = threading.Event()
        release_first = threading.Event()
        real_flock = google_accounts.fcntl.flock
        order: list[str] = []
        results: dict[str, dict] = {}
        errors: list[str] = []

        def observe_real_flock(fd, operation):
            name = threading.current_thread().name
            if operation == google_accounts.fcntl.LOCK_EX and name == "switch-second":
                attempted_second.set()
            real_flock(fd, operation)
            if operation == google_accounts.fcntl.LOCK_EX:
                order.append(name)
                if name == "switch-first":
                    acquired_first.set()
                    if not release_first.wait(5):
                        raise AssertionError("First switch was not released")
                elif name == "switch-second":
                    acquired_second.set()

        def switch(mgr, target):
            try:
                result = mgr.switch_account(target)
                results[target] = result
                self.responses.append(json.dumps(result))
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")
                self.responses.append(str(exc))

        first_thread = threading.Thread(target=switch, args=(self.mgr, "blg"), name="switch-first", daemon=True)
        second_thread = threading.Thread(target=switch, args=(second, "third"), name="switch-second", daemon=True)
        with mock.patch.object(google_accounts.fcntl, "flock", side_effect=observe_real_flock):
            first_thread.start()
            try:
                self.assertTrue(acquired_first.wait(5), msg="First switch did not acquire flock")
                second_thread.start()
                self.assertTrue(attempted_second.wait(5), msg="Second manager did not contend")
                # Independently confirm the kernel lock is held, not just a Python RLock.
                fd = os.open(self.mgr.lock_path, os.O_RDWR | os.O_NOFOLLOW)
                try:
                    with self.assertRaises(BlockingIOError):
                        real_flock(fd, google_accounts.fcntl.LOCK_EX | google_accounts.fcntl.LOCK_NB)
                finally:
                    os.close(fd)
                self.assertFalse(acquired_second.is_set())
            finally:
                release_first.set()
                first_thread.join(5)
                if second_thread.ident is not None:
                    second_thread.join(5)
        self.assertFalse(first_thread.is_alive() or second_thread.is_alive(), msg="Switch threads did not finish")
        self.assertEqual(errors, [])
        self.assertEqual(order, ["switch-first", "switch-second"])
        self.assertEqual(results["blg"]["previous_account_id"], "primary")
        self.assertEqual(results["third"]["previous_account_id"], "blg")
        self.assertTrue(all(result["ok"] for result in results.values()))
        self._assert_active("third", self.original["third"])
        for aid, raw in self.original.items():
            self._assert_bytes(self.mgr.token_path_for(aid).read_bytes(), raw, f"preserved {aid} slot")
        for path in (self.host, self.mgr.registry_path, self.mgr.lock_path,
                     *(self.mgr.token_path_for(aid) for aid in self.original)):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        for path in (self.mgr.root_dir, *self.mgr.root_dir.rglob("*")):
            if path.is_dir():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)


# ---------------------------------------------------------------------------
# C1/C2: Headless OAuth Login State Machine (`GoogleLoginFlowManager`)
# ---------------------------------------------------------------------------

class _FakeLoginProc:
    """In-memory subprocess double verifying stdin writes and process-group teardown."""

    def __init__(self, auth_url: str, token_path: Path, *, write_token_on_code: bool = True, exit_code: int = 0) -> None:
        self.pid = 999999  # Never passed to real killpg because we mock os.killpg in unit tests
        self._auth_url = auth_url
        self._token_path = token_path
        self._write_token = write_token_on_code
        self._exit_code = exit_code
        self.stdout = io.StringIO(f"Open this URL to sign in:\n{auth_url}\n")
        self.stdin_writes: list[str] = []
        self.stdin = _RecordingStdin(self.stdin_writes)
        self._returncode: int | None = None
        self.terminated = False
        self.killed = False
        self.waited = False

    def poll(self):
        return self._returncode

    def terminate(self):
        self.terminated = True
        self._returncode = -15

    def kill(self):
        self.killed = True
        self._returncode = -9

    def wait(self, timeout=None):
        self.waited = True
        if self._returncode is None:
            if self._write_token and self.stdin_writes:
                self._token_path.parent.mkdir(parents=True, exist_ok=True)
                self._token_path.write_bytes(_make_token_bytes("oauth_user@example.com", tag="OAUTH1"))
            self._returncode = self._exit_code
        return self._returncode


class _RecordingStdin:
    def __init__(self, sink: list[str]) -> None:
        self._sink = sink
        self.closed = False

    def write(self, data: str) -> int:
        self._sink.append(data)
        return len(data)

    def flush(self) -> None:
        pass

    def close(self) -> None:
        self.closed = True


class TestGoogleLoginFlowManager(unittest.TestCase):
    def test_oauth_env_isolation_session_binding_validation_and_anti_replay(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_flow_") as tmp:
            mgr = google_accounts.GoogleAccountManager(
                root_dir=Path(tmp) / "accounts",
                host_token_path=Path(tmp) / "host" / "token",
            )
            spawned: list[dict] = []
            expected_state = "STATE_EXAMPLE_UNIT_TEST_98765"
            auth_url = (
                "https://accounts.google.com/o/oauth2/auth"
                "?client_id=example&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback"
                f"&state={expected_state}"
            )
            procs: list[_FakeLoginProc] = []

            def fake_popen(cmd, **kwargs):
                spawned.append({"cmd": cmd, "kwargs": kwargs})
                p = _FakeLoginProc(auth_url, mgr.token_path_for("acct1"))
                procs.append(p)
                return p

            fmgr = google_accounts.GoogleLoginFlowManager(mgr, popen_fn=fake_popen)
            with mock.patch.dict(os.environ, {"DISPLAY": ":0", "BROWSER": "firefox", "WAYLAND_DISPLAY": "wayland-0"}):
                started = fmgr.start_login("acct1", alias="Account One", owner_session_id="sess-owner-A", timeout_sec=120)

            # Verify subprocess command and sanitized env
            self.assertEqual(len(spawned), 1)
            cmd = spawned[0]["cmd"]
            kw = spawned[0]["kwargs"]
            self.assertEqual(cmd[1:3], ["acp", "--gemini-dir"])
            self.assertEqual(cmd[4:], ["--app-data-dir", "antigravity-acp", "--login"])
            self.assertTrue(kw["start_new_session"])
            self.assertEqual(kw["env"]["AGY_CLI_DISABLE_AUTO_UPDATE"], "1")
            self.assertEqual(kw["env"]["SSH_CONNECTION"], "127.0.0.1 0 127.0.0.1 0")
            for stripped in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS", "BROWSER"):
                self.assertNotIn(stripped, kw["env"])

            flow_id = started["flow_id"]
            self.assertIn("auth_url", started)
            self.assertNotIn("oauth_state", started)

            # GET response MUST NOT expose oauth_state or auth_url
            get_view = fmgr.get_flow(flow_id, owner_session_id="sess-owner-A")
            self.assertEqual(get_view["status"], "awaiting_code")
            self.assertNotIn("oauth_state", get_view)
            self.assertNotIn("auth_url", get_view)
            self.assertNotIn(expected_state, json.dumps(get_view))

            # Cross-session access MUST raise PermissionError without leaking auth_url/state
            for bad_sess in ("sess-attacker-B", ""):
                with self.assertRaises(PermissionError) as ctx_g:
                    fmgr.get_flow(flow_id, owner_session_id=bad_sess)
                self.assertNotIn(expected_state, str(ctx_g.exception))
                with self.assertRaises(PermissionError):
                    fmgr.submit_code(flow_id, "4/0AEXAMPLE_VALID_CODE_1234", owner_session_id=bad_sess)
                with self.assertRaises(PermissionError):
                    fmgr.cancel_flow(flow_id, owner_session_id=bad_sess)

            # Invalid code_or_url MUST be rejected BEFORE touching stdin
            invalid_inputs = [
                "4/0AEXAMPLE_CODE\r\ninjected",
                "4/0AEXAMPLE_CODE\ninjected",
                "4/0AEXAMPLE_CODE\x00null",
                "https://evil.example.com/oauth-callback?code=4/0AEXAMPLE_1234&state=" + expected_state,
                "http://antigravity.google/oauth-callback?code=4/0AEXAMPLE_1234&state=" + expected_state,
                "https://antigravity.google/wrong-path?code=4/0AEXAMPLE_1234&state=" + expected_state,
                "https://antigravity.google/oauth-callback?code=4/0AEXAMPLE_1234&state=WRONG_STATE",
                "bad code with spaces",
            ]
            for bad_in in invalid_inputs:
                with self.assertRaises(ValueError, msg=f"Should reject {bad_in!r}"):
                    fmgr.submit_code(flow_id, bad_in, owner_session_id="sess-owner-A")
            self.assertEqual(procs[0].stdin_writes, [])

            # Valid official callback URL succeeds
            good_cb = f"https://antigravity.google/oauth-callback?state={expected_state}&code=4/0AEXAMPLE_VALID_CODE_999"
            done = fmgr.submit_code(flow_id, good_cb, owner_session_id="sess-owner-A")
            self.assertEqual(done["status"], "completed")
            self.assertEqual(len(procs[0].stdin_writes), 1)
            self.assertEqual(done["account"]["email_masked"], "o***r@example.com")
            self.assertEqual(stat.S_IMODE(os.stat(mgr.token_path_for("acct1")).st_mode), 0o600)

            # Registry MUST NOT contain oauth_state or tokens
            reg_txt = mgr.registry_path.read_text(encoding="utf-8")
            self.assertNotIn(expected_state, reg_txt)
            self.assertNotIn("EXAMPLE_MOCK_ACCESS_OAUTH1", reg_txt)

            # Replay MUST raise FlowConflictError
            with self.assertRaises(google_accounts.FlowConflictError):
                fmgr.submit_code(flow_id, good_cb, owner_session_id="sess-owner-A")

    def test_timeout_expiry_and_cancel_kill_real_process_group(self) -> None:
        """Spawn a real tiny python child (non-agy) to verify `os.killpg` + reaping on TTL expiry & cancel."""
        with tempfile.TemporaryDirectory(prefix="ga_killpg_") as tmp:
            mgr = google_accounts.GoogleAccountManager(
                root_dir=Path(tmp) / "accounts",
                host_token_path=Path(tmp) / "host" / "token",
            )
            fake_url = "https://accounts.google.com/o/oauth2/auth?state=STATE_KILLPG_TEST_01"
            helper_script = Path(tmp) / "fake_agy.py"
            helper_script.write_text(
                f"import sys, time\nprint({fake_url!r}, flush=True)\ntime.sleep(30)\n",
                encoding="utf-8",
            )

            real_procs: list[subprocess.Popen] = []

            def spawn_helper(_cmd, **kwargs):
                p = subprocess.Popen([sys.executable, str(helper_script)], **kwargs)
                real_procs.append(p)
                return p

            fmgr = google_accounts.GoogleLoginFlowManager(mgr, popen_fn=spawn_helper)
            # 1. Verify TTL timeout kills process group and reaps child
            f1 = fmgr.start_login("ttl1", owner_session_id="s1", timeout_sec=0.35)
            time.sleep(0.75)
            st1 = fmgr.get_flow(f1["flow_id"], owner_session_id="s1")
            self.assertEqual(st1["status"], "expired")
            self.assertIsNotNone(real_procs[0].poll())
            with self.assertRaises(google_accounts.FlowConflictError):
                fmgr.submit_code(f1["flow_id"], "4/0AEXAMPLE_LATE_CODE_123", owner_session_id="s1")

            # 2. Verify cancel_flows_for_session kills process group cleanly
            f2 = fmgr.start_login("cancel1", owner_session_id="s2", timeout_sec=60)
            self.assertIsNone(real_procs[1].poll())
            cancelled = fmgr.cancel_flows_for_session("s2")
            self.assertEqual(cancelled, 1)
            self.assertIsNotNone(real_procs[1].poll())
            self.assertEqual(fmgr.get_flow(f2["flow_id"], owner_session_id="s2")["status"], "cancelled")

    def test_submit_code_success_closes_real_subprocess_pipes_without_resource_warning(self) -> None:
        """Spawn a real tiny python child and verify submit_code success closes pipes with 0 ResourceWarnings."""
        with tempfile.TemporaryDirectory(prefix="ga_subok_") as tmp:
            mgr = google_accounts.GoogleAccountManager(
                root_dir=Path(tmp) / "accounts",
                host_token_path=Path(tmp) / "host" / "token",
            )
            expected_state = "STATE_REAL_SUBPROC_OK_42"
            fake_url = (
                "https://accounts.google.com/o/oauth2/auth"
                "?client_id=example&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback"
                f"&state={expected_state}"
            )
            target_token = mgr.token_path_for("real_ok")
            token_payload = _make_token_bytes("real.ok@example.com", tag="REALOK")
            helper_script = Path(tmp) / "fake_agy_ok.py"
            helper_script.write_text(
                "import pathlib, sys\n"
                f"print({fake_url!r}, flush=True)\n"
                "line = sys.stdin.readline().strip()\n"
                "if not line:\n"
                "    sys.exit(2)\n"
                f"p = pathlib.Path({str(target_token)!r})\n"
                "p.parent.mkdir(parents=True, exist_ok=True)\n"
                f"p.write_bytes({token_payload!r})\n"
                "print('LOGIN_OK', flush=True)\n",
                encoding="utf-8",
            )

            real_procs: list[subprocess.Popen] = []

            def spawn_helper(_cmd, **kwargs):
                p = subprocess.Popen([sys.executable, str(helper_script)], **kwargs)
                real_procs.append(p)
                return p

            fmgr = google_accounts.GoogleLoginFlowManager(mgr, popen_fn=spawn_helper)
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                started = fmgr.start_login("real_ok", alias="Real Subproc", owner_session_id="sess-real", timeout_sec=30)
                cb_url = f"https://antigravity.google/oauth-callback?state={expected_state}&code=4/0AEXAMPLE_REAL_CODE_123"
                done = fmgr.submit_code(started["flow_id"], cb_url, owner_session_id="sess-real")
                self.assertEqual(done["status"], "completed")
                self.assertEqual(len(real_procs), 1)
                proc = real_procs[0]
                self.assertEqual(proc.poll(), 0)
                if proc.stdin is not None:
                    self.assertTrue(proc.stdin.closed)
                if proc.stdout is not None:
                    self.assertTrue(proc.stdout.closed)
                if proc.stderr is not None:
                    self.assertTrue(proc.stderr.closed)
                del proc
                real_procs.clear()
                gc.collect()

            res_warns = [w for w in caught if issubclass(w.category, ResourceWarning)]
            self.assertEqual(res_warns, [], msg=f"Unexpected ResourceWarnings: {[str(w.message) for w in res_warns]}")


# ---------------------------------------------------------------------------
# C4: Direct Google Probing, Redirect Block, 512KiB Cap, Redaction, Isolated Renewal
# ---------------------------------------------------------------------------

class TestGoogleProbeAndIsolatedRenewal(unittest.TestCase):
    def test_ga1_dead_code_removed_and_host_path_fail_closed_and_standard_ua(self) -> None:
        # Removed internal quota probing constants & parsers MUST NOT be exported
        for removed_sym in (
            "CLOUDCODE_DAILY_BASE",
            "CLOUDCODE_PROD_BASE",
            "parse_quota_summary_response",
            "parse_available_models_fallback",
            "_summary_reset_time",
        ):
            self.assertFalse(
                hasattr(google_accounts, removed_sym),
                msg=f"Removed internal symbol still exported: {removed_sym}",
            )
        self.assertEqual(google_accounts.ALLOWED_GOOGLE_PROBE_HOSTS, frozenset({"www.googleapis.com"}))

        # Construct forbidden URLs via concatenation to keep test file free of bare literals/domains
        cc_host = "cloudcode" + "-pa." + "googleapis" + "." + "com"
        cc_daily_upper = "DAILY-" + "CLOUDCODE" + "-PA." + "GOOGLEAPIS" + "." + "COM"
        rpc_lca = "v1" + "internal:" + "loadCode" + "Assist"
        rpc_sum = "v1" + "internal:" + "retrieveUser" + "QuotaSummary"
        rpc_mod = "v1" + "internal:" + "fetchAvailable" + "Models"
        https_pfx = "https://"

        bad_urls = (
            https_pfx + cc_host + "/oauth2/v2/userinfo",
            https_pfx + cc_daily_upper + "/oauth2/v2/userinfo",
            https_pfx + cc_host + "./oauth2/v2/userinfo",
            https_pfx + "www.googleapis.com./oauth2/v2/userinfo",
            https_pfx + "sub." + cc_host + "/oauth2/v2/userinfo",
            https_pfx + "www.googleapis.com/" + rpc_lca,
            https_pfx + "www.googleapis.com/oauth2/v2/userinfo/../../" + rpc_sum,
            https_pfx + "www.googleapis.com/oauth2/v2/userinfo%2f..%2f" + rpc_mod,
            "https://www.googleapis.com/other/path",
            "https://www.googleapis.com/oauth2/v2/userinfo?alt=json",
            "https://www.googleapis.com/oauth2/v2/userinfo#frag",
            "http://www.googleapis.com/oauth2/v2/userinfo",
            "https://evil.example.com/oauth2/v2/userinfo",
            "https://www.googleapis.com:443/oauth2/v2/userinfo",
            "https://www.googleapis.com:8443/oauth2/v2/userinfo",
            https_pfx + "EXAMPLE_U" + ":" + "EXAMPLE_P" + "@" + "www.googleapis.com/oauth2/v2/userinfo",
            "https://www.googleapis.com/oauth2/v2/userinfo\r\nX-Inject: 1",
        )
        for bad_url in bad_urls:
            with self.assertRaises(google_accounts.GoogleProbeError, msg=f"assert_allowed_google_url must reject {bad_url!r}"):
                google_accounts.assert_allowed_google_url(bad_url)
            with self.assertRaises(google_accounts.GoogleProbeError, msg=f"google_https_json_request must reject {bad_url!r}"):
                google_accounts.google_https_json_request(
                    "GET",
                    bad_url,
                    access_token=_mock_access_token("REJECT"),
                )

        # Positive control: exact official userinfo URL passes and sends honest non-IDE User-Agent
        self.assertEqual(
            google_accounts.assert_allowed_google_url(google_accounts.GOOGLE_USERINFO_URL),
            google_accounts.GOOGLE_USERINFO_URL,
        )
        seen_headers: list[dict[str, str]] = []

        class _OkResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self, _n=-1):
                return b'{"id":"uid-ua-1","email":"ua@example.com"}'

        class _CapturingOpener:
            def open(self, req, timeout=None):
                seen_headers.append(dict(req.header_items()))
                return _OkResp()

        res = google_accounts.google_https_json_request(
            "GET",
            google_accounts.GOOGLE_USERINFO_URL,
            access_token=_mock_access_token("UAOK"),
            opener=_CapturingOpener(),
        )
        self.assertEqual(res["id"], "uid-ua-1")
        self.assertEqual(len(seen_headers), 1)
        ua_val = seen_headers[0].get("User-agent") or seen_headers[0].get("User-Agent") or ""
        self.assertTrue(ua_val)
        self.assertNotIn("aidev_client", ua_val.lower())

        # Redirect handler MUST fail-closed on 301/302/307/308
        handler = google_accounts._NoRedirectHandler()
        for code in (301, 302, 307, 308):
            with self.assertRaises(google_accounts.GoogleProbeError) as ctx_redir:
                handler.redirect_request(None, None, code, "Redirect", {}, "https://evil.example.com/steal")
            self.assertEqual(ctx_redir.exception.status_code, code)

        # 512 KiB response bound & timeout clamping <= 10.0s
        seen_timeouts: list[float] = []

        class _OversizedResp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def read(self, n=-1):
                return b"x" * (n if n > 0 else google_accounts.MAX_PROBE_RESPONSE_BYTES + 10)

        class _FakeOpener:
            def open(self, req, timeout=None):
                seen_timeouts.append(float(timeout))
                return _OversizedResp()

        with self.assertRaises(google_accounts.GoogleProbeError) as ctx_sz:
            google_accounts.google_https_json_request(
                "GET",
                google_accounts.GOOGLE_USERINFO_URL,
                access_token=_mock_access_token("BOUND"),
                timeout_sec=99.0,
                opener=_FakeOpener(),
            )
        self.assertEqual(seen_timeouts, [10.0])
        self.assertIn("exceeded", str(ctx_sz.exception).lower())

    def test_redirect_and_http_error_close_response_handles_without_resource_warning(self) -> None:
        class _TrackableStream(io.BytesIO):
            def __init__(self, data: bytes) -> None:
                super().__init__(data)
                self.close_calls = 0

            def close(self) -> None:
                self.close_calls += 1
                super().close()

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)

            # 1. _NoRedirectHandler.redirect_request MUST close fp before raising for 301/302/307/308
            handler = google_accounts._NoRedirectHandler()
            for code in (301, 302, 307, 308):
                redir_fp = _TrackableStream(b"redirect body")
                with self.assertRaises(google_accounts.GoogleProbeError) as ctx_redir:
                    handler.redirect_request(None, redir_fp, code, "Redirect", {}, "https://evil.example.com/steal")
                self.assertEqual(ctx_redir.exception.status_code, code)
                self.assertTrue(redir_fp.closed)
                self.assertGreaterEqual(redir_fp.close_calls, 1)

            # 2. HTTPError (401 and 301/302/307/308) MUST close exc/fp in finally with 0 ResourceWarnings
            for status_code, body in ((401, b'{"error":"expired"}'), (301, b"moved"), (302, b"found"), (307, b"temp"), (308, b"perm")):
                err_fp = _TrackableStream(body)

                class _ErrOpener:
                    def open(self, req, timeout=None, _code=status_code, _fp=err_fp):
                        raise urllib.error.HTTPError(
                            req.full_url,
                            _code,
                            "Error",
                            {},
                            _fp,
                        )

                with self.assertRaises(google_accounts.GoogleProbeError) as ctx_err:
                    google_accounts.google_https_json_request(
                        "GET",
                        google_accounts.GOOGLE_USERINFO_URL,
                        access_token=_mock_access_token("ERRCLOSE"),
                        opener=_ErrOpener(),
                    )
                self.assertEqual(ctx_err.exception.status_code, status_code)
                self.assertTrue(err_fp.closed, msg=f"HTTPError fp not closed for HTTP {status_code}")
                self.assertGreaterEqual(err_fp.close_calls, 1)

            gc.collect()

        res_warns = [w for w in caught if issubclass(w.category, ResourceWarning)]
        self.assertEqual(res_warns, [], msg=f"Unexpected ResourceWarnings: {[str(w.message) for w in res_warns]}")

    def test_secret_redaction_covers_all_token_formats(self) -> None:
        tok_a = _mock_access_token("REDACT")
        tok_r = _mock_refresh_token("REDACT")
        fake_jwt = "eyJ" + "EXAMPLEHEADER01" + "." + "EXAMPLEPAYLOAD02" + "." + "EXAMPLESIG03"
        raw = (
            f"Authorization: Bearer {tok_a} | raw={tok_a} | ref={tok_r} | "
            f'json={{"access_token":"{tok_a}","refresh_token":"{tok_r}","id_token":"{fake_jwt}"}}'
        )
        redacted = google_accounts.redact_secrets(raw)
        self.assertNotIn(tok_a, redacted)
        self.assertNotIn(tok_r, redacted)
        self.assertNotIn(fake_jwt, redacted)
        self.assertIn("[REDACTED", redacted)

    def test_expired_token_renews_isolated_acp_before_userinfo_without_touching_host_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_probe_") as tmp:
            root = Path(tmp) / "accounts"
            host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            host_original = _make_token_bytes("host_only@example.com", tag="HOSTORIG")
            host_tok.write_bytes(host_original)

            quota_cache = Path(tmp) / "cache" / "quota_usage.json"
            quota_cache.parent.mkdir(parents=True, exist_ok=True)
            quota_sentinel = '{"source":"official_usage","groups":[{"name":"Gemini","buckets":[]}]}\n'
            quota_cache.write_text(quota_sentinel, encoding="utf-8")

            calls: list[tuple[str, str, str]] = []
            acp_spawns: list[dict] = []

            def fake_http(method, url, *, access_token, json_body=None, timeout_sec=10.0):
                calls.append((method, url, access_token))
                google_accounts.assert_allowed_google_url(url)
                if access_token == _mock_access_token("STALE"):
                    raise google_accounts.GoogleProbeError("HTTP 401: expired", status_code=401)
                if url == google_accounts.GOOGLE_USERINFO_URL:
                    return {"id": "google-uid-new-1", "email": "new.user@example.com"}
                raise AssertionError(f"Unexpected outbound URL: {url}")

            class _FakeAcpInitProc:
                pid = 888888

                def __init__(self, target_token_path: Path):
                    self._tpath = target_token_path
                    self.stdin_writes: list[str] = []
                    self.stdin = _RecordingStdin(self.stdin_writes)
                    self.stdout = io.StringIO('{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n')
                    self.stderr = io.StringIO("")
                    self._rc = None

                def poll(self):
                    return self._rc

                def terminate(self):
                    self._rc = 0

                def kill(self):
                    self._rc = -9

                def wait(self, timeout=None):
                    self._tpath.write_bytes(_make_token_bytes("new.user@example.com", tag="FRESH"))
                    self._rc = 0
                    return 0

            mgr = google_accounts.GoogleAccountManager(
                root_dir=root,
                host_token_path=host_tok,
                quota_cache_file=quota_cache,
                http_request_fn=fake_http,
                auto_adopt_host=False,
            )
            mgr.add_account("acct_new", alias="New Account")
            mgr.token_path_for("acct_new").write_bytes(_make_token_bytes(
                "new.user@example.com", tag="STALE", expiry="2000-01-01T00:00:00Z"))
            mgr.token_path_for("acct_new").chmod(0o600)

            def fake_popen(cmd, **kwargs):
                acp_spawns.append({"cmd": cmd, "kwargs": kwargs})
                return _FakeAcpInitProc(Path(cmd[3]) / "antigravity-acp" / "antigravity-oauth-token")

            mgr._popen_fn = fake_popen
            with mock.patch("os.killpg"):
                refreshed = mgr.refresh_account("acct_new")

            # Strictly userinfo-only outbound calls (GA2)
            self.assertEqual(len(calls), 1)  # Expired credentials never reach HTTP.
            self.assertEqual(calls[0][2], _mock_access_token("FRESH"))
            self.assertLessEqual({u for _, u, _ in calls}, {google_accounts.GOOGLE_USERINFO_URL})
            self.assertEqual(len(acp_spawns), 1)
            self.assertEqual(acp_spawns[0]["cmd"][1:3], ["acp", "--gemini-dir"])
            self.assertEqual(Path(acp_spawns[0]["cmd"][3]), Path(acp_spawns[0]["kwargs"]["env"]["HOME"]) / ".gemini")
            self.assertNotEqual(acp_spawns[0]["cmd"][3], str(mgr.profile_dir_for("acct_new")))
            self.assertEqual(acp_spawns[0]["kwargs"]["env"]["AGY_CLI_DISABLE_AUTO_UPDATE"], "1")

            # New account defaults to unknown plan with zero fabricated quota (GA5)
            self.assertEqual(refreshed["plan_tier"], "unknown")
            self.assertEqual(refreshed["plan_label"], "Unknown")
            self.assertEqual(refreshed["email_masked"], "n***r@example.com")
            self.assertFalse(refreshed["quota_summary"]["has_quota"])
            for pct_key in ("gemini_5h_pct", "gemini_weekly_pct", "claude_gpt_5h_pct", "claude_gpt_weekly_pct"):
                self.assertIsNone(refreshed["quota_summary"][pct_key])
            # Host token & official /usage quota_cache_file MUST remain completely untouched!
            self.assertEqual(host_tok.read_bytes(), host_original)
            self.assertEqual(quota_cache.read_text(encoding="utf-8"), quota_sentinel)

    def test_valid_token_401_blocks_without_renewal_or_other_source_fallback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_valid_401_") as tmp:
            root = Path(tmp) / "accounts"
            host = Path(tmp) / "host-token"
            host.write_bytes(_make_token_bytes("host@example.com", tag="HOST401"))
            before_host = host.read_bytes()
            mgr = google_accounts.GoogleAccountManager(
                root_dir=root, host_token_path=host, auto_adopt_host=False,
                http_request_fn=mock.Mock(side_effect=google_accounts.GoogleProbeError(
                    "private refused token", status_code=401)),
            )
            mgr.add_account("a")
            raw = _make_token_bytes("a@example.com", tag="VALID401")
            mgr.token_path_for("a").write_bytes(raw)
            mgr.token_path_for("a").chmod(0o600)
            mgr.register_logged_in_account("a", token_doc=json.loads(raw))
            with (
                mock.patch.object(mgr, "refresh_token_isolated") as renew,
                mock.patch.object(mgr, "fetch_account_quota_isolated") as quota,
                mock.patch.object(mgr, "fetch_account_tier_isolated") as tier,
            ):
                with self.assertRaises(google_accounts.GoogleProbeError):
                    mgr.refresh_account("a")
                deferred = mgr.refresh_account("a")
                blocked = mgr.refresh_account_quota_and_tier("a")
            renew.assert_not_called()
            quota.assert_not_called()
            tier.assert_not_called()
            self.assertFalse(blocked["quota_ok"])
            self.assertFalse(blocked["tier_ok"])
            self.assertEqual(deferred["refresh_receipt"]["status"], "blocked")
            self.assertEqual(mgr._http_request_fn.call_count, 1)
            self.assertEqual(host.read_bytes(), before_host)
            self.assertEqual(mgr.token_path_for("a").read_bytes(), raw)
            self.assertNotIn("private refused token", mgr.registry_path.read_text())

    def test_ga2_login_auto_probe_and_refresh_all_emit_userinfo_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_ga2_") as tmp:
            root = Path(tmp) / "accounts"
            called_urls: list[str] = []

            def fake_http(method, url, *, access_token, json_body=None, timeout_sec=10.0):
                called_urls.append(url)
                google_accounts.assert_allowed_google_url(url)
                return {"id": "uid-login-auto-1", "email": "oauth_user@example.com"}

            mgr = google_accounts.GoogleAccountManager(
                root_dir=root,
                host_token_path=Path(tmp) / "host" / "token",
                http_request_fn=fake_http,
                auto_adopt_host=False,
            )
            expected_state = "STATE_GA2_AUTO_PROBE_001"
            auth_url = (
                "https://accounts.google.com/o/oauth2/auth"
                "?client_id=example&redirect_uri=https%3A%2F%2Fantigravity.google%2Foauth-callback"
                f"&state={expected_state}"
            )

            def fake_popen(_cmd, **_kwargs):
                return _FakeLoginProc(auth_url, mgr.token_path_for("auto1"))

            fmgr = google_accounts.GoogleLoginFlowManager(
                mgr,
                popen_fn=fake_popen,
                auto_probe_on_login=True,
            )
            started = fmgr.start_login("auto1", alias="Auto One", owner_session_id="sess-ga2")
            cb = f"https://antigravity.google/oauth-callback?state={expected_state}&code=4/0AEXAMPLE_GA2_CODE_123"
            done = fmgr.submit_code(started["flow_id"], cb, owner_session_id="sess-ga2")
            self.assertEqual(done["status"], "completed")
            self.assertEqual(done["account"]["plan_tier"], "unknown")
            self.assertFalse(done["account"]["quota_summary"]["has_quota"])
            self.assertLessEqual(set(called_urls), {google_accounts.GOOGLE_USERINFO_URL})
            self.assertEqual(len(called_urls), 1)

            # A repeated bulk identity refresh uses the shared success TTL.
            res_all = mgr.refresh_all_accounts()
            self.assertTrue(res_all["ok"])
            self.assertEqual(len(res_all["refreshed"]), 1)
            self.assertLessEqual(set(called_urls), {google_accounts.GOOGLE_USERINFO_URL})
            self.assertEqual(len(called_urls), 1)
            self.assertEqual(res_all["refreshed"][0]["refresh_receipt"]["status"], "cached")


# ---------------------------------------------------------------------------
# C6: Fingerprint Deduplication, Multi-Plan Pools, Recommendation, & Cost Compat
# ---------------------------------------------------------------------------

class TestMultiPlanDedupAndCostLedgerCompat(unittest.TestCase):
    def test_ga5_fingerprint_dedup_legacy_registry_compat_and_refresh_preserves_legacy_plan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_dedup_") as tmp:
            root = Path(tmp) / "accounts"
            quota_cache = Path(tmp) / "cache" / "quota_usage.json"
            quota_cache.parent.mkdir(parents=True, exist_ok=True)
            quota_sentinel = '{"source":"official_usage","groups":[]}\n'
            quota_cache.write_text(quota_sentinel, encoding="utf-8")

            called_urls: list[str] = []
            token_to_profile = {
                _mock_access_token("U1"): ("uid-shared-001", "shared@example.com"),
                _mock_access_token("U1DUP"): ("uid-shared-001", "shared@example.com"),
                _mock_access_token("P2"): ("uid-pro-002", "pro2@example.com"),
                _mock_access_token("F3"): ("uid-free-003", "free3@example.com"),
            }

            def fake_http(_method, url, *, access_token, json_body=None, timeout_sec=10.0):
                called_urls.append(url)
                google_accounts.assert_allowed_google_url(url)
                uid, em = token_to_profile[access_token]
                return {"id": uid, "email": em}

            def _legacy_quota(gem_rem: float, claude_rem: float) -> dict:
                return {
                    "fetched_at_epoch": 1700000000.0,
                    "fetched_at_iso": "2026-11-21T00:00:00Z",
                    "description": "",
                    "groups": [
                        {
                            "name": "Gemini Models",
                            "buckets": [
                                {
                                    "id": "gemini-weekly",
                                    "name": "Weekly",
                                    "window": "weekly",
                                    "remaining_fraction": gem_rem,
                                    "reset_time": "2026-11-27T23:00:00Z",
                                }
                            ],
                        },
                        {
                            "name": "Claude and GPT models",
                            "buckets": [
                                {
                                    "id": "3p-weekly",
                                    "name": "Weekly",
                                    "window": "weekly",
                                    "remaining_fraction": claude_rem,
                                    "reset_time": "2026-11-27T23:00:00Z",
                                }
                            ],
                        },
                    ],
                }

            mgr = google_accounts.GoogleAccountManager(
                root_dir=root,
                host_token_path=Path(tmp) / "host" / "token",
                quota_cache_file=quota_cache,
                http_request_fn=fake_http,
                auto_adopt_host=False,
            )

            # Seed legacy registry.json containing historical plan_tier/quota, quota=None, and missing quota key
            for aid, tag, em in (
                ("ultra_main", "U1", "shared@example.com"),
                ("ultra_dup", "U1DUP", "shared@example.com"),
                ("pro_work", "P2", "pro2@example.com"),
                ("free_alt", "F3", "free3@example.com"),
            ):
                mgr.add_account(aid, alias=aid)
                mgr.token_path_for(aid).write_bytes(_make_token_bytes(em, tag=tag))
                mgr.token_path_for(aid).chmod(0o600)

            with mgr._exclusive_lock():
                reg = mgr._load_registry_locked()
                reg["active_account_id"] = "ultra_main"
                reg["accounts"]["ultra_main"].update({
                    "plan_tier": "ultra",
                    "plan_label": "Google AI Ultra",
                    "quota": _legacy_quota(0.20, 0.03),
                    "status": "ready",
                })
                reg["accounts"]["ultra_dup"].update({
                    "plan_tier": "ultra",
                    "plan_label": "Google AI Ultra",
                    "quota": _legacy_quota(0.20, 0.03),
                    "status": "ready",
                })
                reg["accounts"]["pro_work"].update({
                    "plan_tier": "pro",
                    "plan_label": "Google AI Pro",
                    "quota": _legacy_quota(0.90, 0.80),
                    "status": "ready",
                })
                reg["accounts"]["free_alt"].update({
                    "plan_tier": "free",
                    "plan_label": "Free",
                    "quota": None,
                    "status": "ready",
                })
                # Also add a legacy slot missing the `quota` key altogether
                reg["accounts"]["legacy_nokey"] = {
                    "account_id": "legacy_nokey",
                    "alias": "Legacy NoKey",
                    "plan_tier": "enterprise",
                    "plan_label": "Enterprise",
                    "status": "ready",
                }
                mgr._save_registry_locked(reg)

            # Refresh identity for the 4 tokenized accounts: ONLY userinfo is called, legacy plan/quota preserved!
            for aid in ("ultra_main", "ultra_dup", "pro_work", "free_alt"):
                mgr.refresh_account(aid)

            self.assertLessEqual(set(called_urls), {google_accounts.GOOGLE_USERINFO_URL})
            self.assertEqual(len(called_urls), 4)
            # quota_cache_file MUST NOT be overwritten by refresh_account
            self.assertEqual(quota_cache.read_text(encoding="utf-8"), quota_sentinel)

            accts = {a["account_id"]: a for a in mgr.list_accounts()}
            self.assertEqual(mgr.get_account("ultra_main")["plan_tier"], "ultra")
            self.assertEqual(mgr.get_account("ultra_main")["plan_label"], "Google AI Ultra")
            self.assertEqual(mgr.get_account("legacy_nokey")["plan_tier"], "enterprise")
            self.assertFalse(mgr.get_account("legacy_nokey")["quota_summary"]["has_quota"])
            self.assertFalse(mgr.get_account("free_alt")["quota_summary"]["has_quota"])
            self.assertEqual(mgr.get_active_account_context(), ("ultra_main", "ultra"))

            expected_fp = hashlib.sha256(b"google-account\x00uid-shared-001").hexdigest()
            with mgr._exclusive_lock():
                internal = mgr._load_registry_locked()
            self.assertEqual(internal["accounts"]["ultra_main"]["credential_fingerprint"], expected_fp)
            self.assertEqual(internal["accounts"]["ultra_dup"]["credential_fingerprint"], expected_fp)
            self.assertNotIn("credential_fingerprint", json.dumps(accts))
            self.assertNotIn(expected_fp, json.dumps(accts))
            # Exactly one of the two shared-UID slots is marked duplicate
            dup_flags = [accts["ultra_main"]["is_duplicate"], accts["ultra_dup"]["is_duplicate"]]
            self.assertEqual(sorted(dup_flags), [False, True])

            # Identity refresh cannot bless timeless historical quota as current.
            historical = mgr.summarize_plan_quotas()
            for tier in historical["tiers"]:
                for pool in tier["pools"].values():
                    self.assertEqual(pool["accounts_with_data"], 0)
            self.assertIsNone(mgr.recommend_account("gemini")["recommended"])
            self.assertEqual(accts["ultra_main"]["sources"]["quota"]["freshness"], "stale")

            # Seed explicitly observed source receipts to exercise current dedup pools.
            with mgr._exclusive_lock():
                fresh = mgr._load_registry_locked()
                for aid in ("ultra_main", "ultra_dup", "pro_work"):
                    google_accounts._set_source_outcome(fresh["accounts"][aid], "quota", "success", now=time.time())
                mgr._save_registry_locked(fresh)
            summary = mgr.summarize_plan_quotas()
            self.assertEqual(summary["total_slots"], 5)
            self.assertEqual(summary["total_unique_accounts"], 4)
            self.assertEqual(summary["duplicate_slot_count"], 1)
            tiers = {t["plan_tier"]: t for t in summary["tiers"]}
            self.assertEqual(tiers["ultra"]["unique_accounts"], 1)
            self.assertEqual(tiers["ultra"]["duplicate_slots"], 1)
            # Ultra Gemini pool must NOT be double-counted (0.20, not 0.40)
            self.assertAlmostEqual(tiers["ultra"]["pools"]["gemini_weekly"]["total_remaining_fraction"], 0.2, places=3)

            # Recommend claude_gpt: ultra_main is exhausted (3% <= 5%), so pro_work (80%) wins!
            rec_cg = mgr.recommend_account("claude_gpt")
            self.assertEqual(rec_cg["recommended"]["account_id"], "pro_work")

            # Recommend gemini: pro_work (90%) beats ultra_main (20%)
            rec_gem = mgr.recommend_account("gemini")
            self.assertEqual(rec_gem["recommended"]["account_id"], "pro_work")

            # GA7: format_multi_plan_summary with no quota data uses honest degraded copy, never "待刷新配额"
            rendered_summary = cost_usage.format_multi_plan_summary(summary)
            self.assertIn("仅身份同步（配额请看 /usage）", rendered_summary)
            self.assertNotIn("待刷新配额", rendered_summary)

    def test_cost_ledger_v2_and_cost_config_backward_compatibility(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_cost_") as tmp:
            brain_root = Path(tmp) / "brain"
            ledger_file = Path(tmp) / "cache" / "cost_ledger_v2.json"
            lock_file = Path(tmp) / "cache" / "cost.lock"
            cfg_file = Path(tmp) / "cache" / "cost_config.json"
            ledger_file.parent.mkdir(parents=True, exist_ok=True)

            # 1. Seed legacy cost_ledger_v2.json WITHOUT account_id / plan_tier
            ledger_file.write_text(
                json.dumps({
                    "version": 1,
                    "conversations": {
                        "legacy-conv-001": {
                            "mtime_ns": 1,
                            "size": 100,
                            "project_id": "default-cli-project",
                            "is_observer": False,
                            "is_scheduled": False,
                            "hours": {"2026-11-21T10": {"gemini-3.8-flash": [1000, 500, 200, 1, 0.01, 0.02]}},
                        }
                    },
                }),
                encoding="utf-8",
            )
            # Add a new live transcript under active account "pro_work" / "pro"
            tpath = brain_root / "new-conv-002" / ".system_generated" / "logs" / "transcript.jsonl"
            tpath.parent.mkdir(parents=True, exist_ok=True)
            tpath.write_text(
                json.dumps({
                    "type": "PLANNER_RESPONSE",
                    "model": "claude-opus-5-5",
                    "input_tokens": 2000,
                    "cache_read_tokens": 1000,
                    "output_tokens": 500,
                    "created_at": "2026-11-22T03:00:00Z",
                    "step_index": 1,
                }) + "\n",
                encoding="utf-8",
            )

            records = cost_usage.collect_cost_hourly_buckets(
                brain_root=str(brain_root),
                cost_ledger_file=str(ledger_file),
                cost_ledger_lock=str(lock_file),
                meta_map={},
                mem_cache={},
                cache_lock=threading.Lock(),
                active_account_id="pro_work",
                active_plan_tier="pro",
            )
            by_acct = cost_usage.aggregate_by_account(records)
            self.assertIn("unassigned", by_acct)
            self.assertEqual(by_acct["unassigned"]["plan_tier"], "unknown")
            self.assertIn("pro_work", by_acct)
            self.assertEqual(by_acct["pro_work"]["plan_tier"], "pro")

            by_plan = cost_usage.aggregate_by_plan(records)
            self.assertIn("unknown", by_plan)
            self.assertIn("pro", by_plan)

            # Legacy render_cost_panel must work seamlessly with both 12-tuple and 14-tuple records
            html_14, _kb = cost_usage.render_cost_panel(
                view="overview",
                scope="all",
                cur_proj="default-cli-project",
                proj_name="default",
                records=records,
                cost_tz_name="Asia/Shanghai",
                cost_config_file=str(cfg_file),
            )
            self.assertIn("/cost", html_14)

            # 2. Legacy cost_config.json WITHOUT account_weekly_resets + per-account override
            cfg_file.write_text(
                json.dumps({
                    "weekly_reset_utc_weekday": 4,
                    "weekly_reset_utc_hour": 23,
                    "weekly_reset_utc_minute": 0,
                }),
                encoding="utf-8",
            )
            self.assertEqual(cost_usage.load_weekly_reset_utc(str(cfg_file)), (4, 23, 0))
            self.assertEqual(cost_usage.load_weekly_reset_utc(str(cfg_file), account_id="pro_work"), (4, 23, 0))

            cost_usage.save_weekly_reset_utc(str(cfg_file), 1, 14, 30, account_id="pro_work")
            self.assertEqual(cost_usage.load_weekly_reset_utc(str(cfg_file), account_id="pro_work"), (1, 14, 30))
            # Global top-level default anchor MUST remain preserved
            self.assertEqual(cost_usage.load_weekly_reset_utc(str(cfg_file)), (4, 23, 0))


# ---------------------------------------------------------------------------
# C5: Telegram Group Redaction & Mutation Blocking + IPC `/ipc/accounts/recycle`
# ---------------------------------------------------------------------------

class TestBridgeAccountsAndStudioIPC(unittest.TestCase):
    def test_telegram_group_redaction_and_mutation_rejection_vs_admin_dm_switch(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_bridge_") as tmp:
            bridge = _load_isolated_bridge(tmp)
            bridge.BOT_META.update({"bot_id": 100, "handle": "example_bot", "resolved": True})

            # Seed two accounts
            host_tok = Path(bridge.HOST_OAUTH_TOKEN_FILE)
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            host_tok.write_bytes(_make_token_bytes("secret.owner@example.com", tag="B1"))

            mgr = bridge._get_google_account_manager()
            mgr.add_account("work", alias="work.alias@example.org")
            work_token = _make_token_bytes("work.person@example.org", tag="B2")
            mgr.token_path_for("work").write_bytes(work_token)
            mgr.register_logged_in_account("work", token_doc=json.loads(work_token))

            sent: list[str] = []
            cb_answers: list[dict] = []

            with (
                mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: sent.append(txt) or 1),
                mock.patch.object(bridge, "tg", side_effect=lambda method, **kw: cb_answers.append({"method": method, **kw}) or None),
            ):
                # 1. Group chat /accounts is strictly read-only & redacted (no email, no email-domain suffix, no paths)
                bridge.handle_message({
                    "chat": {"id": -1001234567890, "type": "supergroup"},
                    "from": {"id": 111},
                    "text": "/accounts",
                })
                self.assertEqual(len(sent), 1)
                grp_view = sent[-1]
                self.assertNotIn("secret.owner@example.com", grp_view)
                self.assertNotIn("@example.com", grp_view)
                self.assertNotIn("@example.org", grp_view)
                self.assertNotIn(str(tmp), grp_view)

                # 2. Group chat /usage is also strictly redacted
                with mock.patch.object(
                    bridge,
                    "fetch_plan_quota_data",
                    return_value=({"fetched_at_epoch": time.time(), "groups": []}, False, ""),
                ):
                    usage_txt, _kb = bridge.build_usage_panel(force_live=False, chat_id=-1001234567890)
                self.assertNotIn("@example.com", usage_txt)
                self.assertNotIn("@example.org", usage_txt)
                self.assertNotIn(str(tmp), usage_txt)

                # 3. Group chat mutating subcommands MUST be rejected (even for admin uid 111!)
                for mut_cmd in (
                    "/accounts add acct2",
                    "/accounts login work",
                    "/accounts code gflow_1 4/0AEXAMPLE_1234",
                    "/accounts cancel gflow_1",
                    "/accounts switch work",
                    "/accounts refresh work",
                    "/accounts logout work",
                    "/accounts delete work",
                ):
                    sent.clear()
                    bridge.handle_message({
                        "chat": {"id": -1001234567890, "type": "supergroup"},
                        "from": {"id": 111},
                        "text": mut_cmd,
                    })
                    self.assertEqual(len(sent), 1, msg=f"No reply for {mut_cmd}")
                    self.assertIn("仅限管理员私聊", sent[0], msg=f"Mutation not blocked in group: {mut_cmd}")
                # Active account MUST still be primary
                self.assertEqual(mgr.get_active_account()["account_id"], "primary")

                # 4. Forged inline callback in group chat MUST be rejected
                cb_answers.clear()
                bridge.handle_callback({
                    "id": "cb-group-forged",
                    "from": {"id": 111},
                    "message": {"chat": {"id": -1001234567890}, "message_id": 55},
                    "data": "accounts:switch:work",
                })
                self.assertTrue(any("仅限管理员私聊" in str(a.get("text", "")) for a in cb_answers))
                self.assertEqual(mgr.get_active_account()["account_id"], "primary")

                # 5. Admin DM switch succeeds, recycles idle warm session, and marks running session dirty without force-kill
                idle_sess = mock.MagicMock()
                running_sess = mock.MagicMock()
                with bridge.session_lock:
                    bridge._session_pool.clear()
                    bridge.session_dirty_scopes.clear()
                    bridge._session_pool["idle_scope"] = idle_sess
                    bridge._session_pool["busy_scope"] = running_sess
                    bridge.turn_running = True
                    bridge.turn_running_scope = "busy_scope"

                sent.clear()
                closed_sync: list[tuple] = []
                with mock.patch.object(bridge, "close_session_async", side_effect=lambda s, force=False: closed_sync.append((s, force))):
                    bridge.handle_message({
                        "chat": {"id": 111, "type": "private"},
                        "from": {"id": 111},
                        "text": "/accounts switch work",
                    })
                self.assertEqual(mgr.get_active_account()["account_id"], "work")
                self.assertEqual(closed_sync, [(idle_sess, False)])
                with bridge.session_lock:
                    self.assertNotIn("idle_scope", bridge._session_pool)
                    self.assertIn("busy_scope", bridge._session_pool)
                    self.assertIn("busy_scope", bridge.session_dirty_scopes)
                    bridge.turn_running = False
                    bridge.turn_running_scope = None
                    bridge._session_pool.clear()
                    bridge.session_dirty_scopes.clear()
                running_sess.close.assert_not_called()

    def test_ipc_accounts_recycle_rbac_users_json_forbidden_keys_and_no_kill_inflight(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_ipc_") as tmp:
            bridge = _load_isolated_bridge(tmp)
            users_path = Path(bridge.STUDIO_USERS_FILE)
            users_path.parent.mkdir(parents=True, exist_ok=True)
            users_path.write_text(
                json.dumps({
                    "version": 1,
                    "users": {
                        "admin_u": {"username": "admin_u", "user_id": 111, "role": "admin", "disabled": False},
                        "guest_u": {"username": "guest_u", "user_id": 222, "role": "readonly", "disabled": False},
                    },
                }),
                encoding="utf-8",
            )

            peer_uid_box = [os.getuid()]
            srv = studio_ipc.StudioIPCServer(
                bus_dir=Path(tmp) / "bus",
                bot_handle="example_bot",
                resolve_role_fn=bridge._studio_ipc_resolve_role,
                get_meta_fn=lambda: {"handle": "example_bot"},
                enqueue_turn_fn=lambda _r: (200, {"ok": True}),
                abort_turn_fn=lambda _t, _u: (200, {"ok": True}),
                recycle_accounts_fn=bridge._studio_ipc_recycle_accounts,
                peer_uid_fn=lambda _conn: peer_uid_box[0],
            )
            sock_path = str(srv.start())
            try:
                auth_hdr = {"X-Bridge-IPC-Token": srv.token}

                # 1. Wrong token -> 403
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, {"X-Bridge-IPC-Token": "wrong"})
                self.assertEqual(sc, 403)

                # 2. Proxy forwarding headers -> 403
                for proxy_hdr in ("X-Forwarded-For", "CF-Connecting-IP", "X-Real-IP"):
                    sc, _ = _ipc_post(
                        sock_path,
                        "/ipc/accounts/recycle",
                        {"user_id": 111},
                        {**auth_hdr, proxy_hdr: "127.0.0.1"},
                    )
                    self.assertEqual(sc, 403, msg=f"Header {proxy_hdr} must be rejected")

                # 3. Wrong SO_PEERCRED UID -> 403
                peer_uid_box[0] = os.getuid() + 1
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, auth_hdr)
                self.assertEqual(sc, 403)
                peer_uid_box[0] = os.getuid()

                # 4. Readonly user spoofing `role: "admin"` -> 403
                sc, _ = _ipc_post(
                    sock_path,
                    "/ipc/accounts/recycle",
                    {"user_id": 222, "role": "admin"},
                    auth_hdr,
                )
                self.assertEqual(sc, 403)

                # 5. Forbidden & unknown keys -> 400
                for bad_payload in (
                    {"user_id": 111, "cmd": "id"},
                    {"user_id": 111, "shell": "/bin/sh"},
                    {"user_id": 111, "workdir": "/tmp"},
                    {"user_id": 111, "token_path": "/tmp/tok"},
                    {"user_id": 111, "reload_file": "/tmp/r"},
                    {"user_id": 111, "role": "admin"},
                    {"user_id": 111, "unknown_extra": 1},
                    {"user_id": 111, "account_id": "../evil"},
                ):
                    sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", bad_payload, auth_hdr)
                    self.assertEqual(sc, 400, msg=f"Payload {bad_payload!r} must return 400")

                # 6. Valid admin call recycles idle session & marks running session dirty (never kills active turn)
                idle_sess = mock.MagicMock()
                active_sess = mock.MagicMock()
                closed_sync: list[tuple] = []
                with bridge.session_lock:
                    bridge._session_pool.clear()
                    bridge.session_dirty_scopes.clear()
                    bridge._session_pool["s_idle"] = idle_sess
                    bridge._session_pool["s_busy"] = active_sess
                    bridge.turn_running = True
                    bridge.turn_running_scope = "s_busy"

                with mock.patch.object(bridge, "close_session_async", side_effect=lambda s, force=False: closed_sync.append((s, force))):
                    sc, body = _ipc_post(
                        sock_path,
                        "/ipc/accounts/recycle",
                        {"user_id": 111, "account_id": "work", "reason": "studio_switch"},
                        auth_hdr,
                    )
                self.assertEqual(sc, 200)
                self.assertTrue(body["ok"])
                self.assertEqual(body["recycled_idle"], 1)
                self.assertEqual(body["deferred_running"], 1)
                self.assertEqual(closed_sync, [(idle_sess, False)])
                active_sess.close.assert_not_called()
                with bridge.session_lock:
                    self.assertIn("s_busy", bridge.session_dirty_scopes)
                    bridge.turn_running = False
                    bridge.turn_running_scope = None
                    bridge._session_pool.clear()
                    bridge.session_dirty_scopes.clear()

                # 7. Live RBAC revocation in users.json immediately rejects previously-admin uid 111 with 403!
                users_path.write_text(
                    json.dumps({
                        "version": 1,
                        "users": {
                            "admin_u": {"username": "admin_u", "user_id": 111, "role": "readonly", "enabled": True},
                        },
                    }),
                    encoding="utf-8",
                )
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111, "account_id": "work"}, auth_hdr)
                self.assertEqual(sc, 403)
            finally:
                srv.stop()

    def test_studio_users_json_enabled_schema_disabled_and_corrupt_fail_closed(self) -> None:
        try:
            from studio import auth as studio_auth  # noqa: E402
        except ModuleNotFoundError as exc:
            if exc.name != "aiohttp":
                raise
            import types

            fake_aiohttp = types.ModuleType("aiohttp")
            fake_web = types.ModuleType("aiohttp.web")
            fake_web.middleware = lambda fn: fn
            fake_aiohttp.web = fake_web
            with mock.patch.dict(sys.modules, {"aiohttp": fake_aiohttp, "aiohttp.web": fake_web}):
                sys.modules.pop("studio.auth", None)
                from studio import auth as studio_auth  # noqa: E402
                sys.modules.pop("studio.auth", None)

        with tempfile.TemporaryDirectory(prefix="ga_users_rbac_") as tmp:
            bridge = _load_isolated_bridge(tmp)
            users_path = Path(bridge.STUDIO_USERS_FILE)
            users_path.parent.mkdir(parents=True, exist_ok=True)

            srv = studio_ipc.StudioIPCServer(
                bus_dir=Path(tmp) / "bus",
                bot_handle="example_bot",
                resolve_role_fn=bridge._studio_ipc_resolve_role,
                get_meta_fn=lambda: {"handle": "example_bot"},
                enqueue_turn_fn=lambda _r: (200, {"ok": True}),
                abort_turn_fn=lambda _t, _u: (200, {"ok": True}),
                recycle_accounts_fn=bridge._studio_ipc_recycle_accounts,
                peer_uid_fn=lambda _conn: os.getuid(),
            )
            sock_path = str(srv.start())
            try:
                auth_hdr = {"X-Bridge-IPC-Token": srv.token}

                # 1. Real schema enabled=True -> admin allowed (200)
                users_path.write_text(
                    json.dumps({
                        "version": 1,
                        "users": {
                            "admin_u": {"username": "admin_u", "user_id": 111, "role": "admin", "enabled": True},
                        },
                    }),
                    encoding="utf-8",
                )
                self.assertEqual(bridge._resolve_studio_users_json_role(111), "admin")
                sc, body = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, auth_hdr)
                self.assertEqual(sc, 200)
                self.assertTrue(body["ok"])

                # 2. enabled=False -> immediately denied (403)
                users_path.write_text(
                    json.dumps({
                        "version": 1,
                        "users": {
                            "admin_u": {"username": "admin_u", "user_id": 111, "role": "admin", "enabled": False},
                        },
                    }),
                    encoding="utf-8",
                )
                self.assertEqual(bridge._resolve_studio_users_json_role(111), "denied")
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, auth_hdr)
                self.assertEqual(sc, 403)

                # 3. Corrupt non-boolean enabled="false" -> whole-store fail-closed denied (403)
                users_path.write_text(
                    json.dumps({
                        "version": 1,
                        "users": {
                            "admin_u": {"username": "admin_u", "user_id": 111, "role": "admin", "enabled": "false"},
                        },
                    }),
                    encoding="utf-8",
                )
                self.assertEqual(bridge._resolve_studio_users_json_role(111), "denied")
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, auth_hdr)
                self.assertEqual(sc, 403)

                # 4. Corrupt non-boolean enabled on sibling record also fail-closes entire store
                users_path.write_text(
                    json.dumps({
                        "version": 1,
                        "users": {
                            "admin_u": {"username": "admin_u", "user_id": 111, "role": "admin", "enabled": True},
                            "corrupt_u": {"username": "corrupt_u", "user_id": 222, "role": "readonly", "enabled": "true"},
                        },
                    }),
                    encoding="utf-8",
                )
                self.assertEqual(bridge._resolve_studio_users_json_role(111), "denied")
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, auth_hdr)
                self.assertEqual(sc, 403)

                # 5. Real studio.auth.save_users_file_atomic() disabled admin record -> denied & 403
                pw_hash = studio_auth.hash_password_scrypt("ExampleStrong#2026")
                now_ts = int(time.time())
                real_disabled_rec = {
                    "username": "admin_real",
                    "password_hash": pw_hash,
                    "role": "admin",
                    "bot": "main",
                    "user_id": 111,
                    "enabled": False,
                    "must_change_password": False,
                    "password_version": 1,
                    "created_at": now_ts,
                    "updated_at": now_ts,
                }
                studio_auth.save_users_file_atomic(users_path, {"admin_real": real_disabled_rec})
                valid_store, loaded = studio_auth.load_users_file(users_path)
                self.assertTrue(valid_store)
                self.assertFalse(loaded["admin_real"]["enabled"])
                self.assertEqual(bridge._resolve_studio_users_json_role(111), "denied")
                sc, _ = _ipc_post(sock_path, "/ipc/accounts/recycle", {"user_id": 111}, auth_hdr)
                self.assertEqual(sc, 403)
            finally:
                srv.stop()

    def test_group_usage_and_accounts_error_echoes_fully_redacted(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_grp_err_") as tmp:
            bridge = _load_isolated_bridge(tmp)
            dom = "gmail" + "." + "com"
            secret_email = "secret.user@" + dom
            secret_domain = "@" + dom
            host_path = "/home/" + "alice/.gemini/antigravity-cli/antigravity-oauth-token"
            tok_access = _mock_access_token("GRPERR")
            tok_refresh = _mock_refresh_token("GRPERR")
            qa_err = (
                f"probe failed for {secret_email} at {host_path} "
                f"with Authorization: Bearer {tok_access} raw={tok_access} ref={tok_refresh}"
            )

            def _assert_zero_leak(rendered: str, label: str) -> None:
                self.assertNotIn(secret_email, rendered, msg=f"{label}: leaked email")
                self.assertNotIn(secret_domain, rendered, msg=f"{label}: leaked email-domain suffix")
                self.assertNotIn("/home/", rendered, msg=f"{label}: leaked host path")
                self.assertNotIn(".gemini", rendered, msg=f"{label}: leaked .gemini path")
                self.assertNotIn(tok_access, rendered, msg=f"{label}: leaked access token")
                self.assertNotIn(tok_refresh, rendered, msg=f"{label}: leaked refresh token")
                self.assertNotIn("ya" + "29.", rendered, msg=f"{label}: leaked ya29 prefix")
                self.assertNotIn("1/" + "/", rendered, msg=f"{label}: leaked refresh prefix")

            # 1. render_usage_panel(..., redact_for_group=True)
            panel_html, _kb = cost_usage.render_usage_panel(
                None,
                False,
                qa_err,
                redact_for_group=True,
            )
            _assert_zero_leak(panel_html, "render_usage_panel(group)")

            # 2. Group cmd_usage exception echo
            sent: list[str] = []
            done_ev = threading.Event()

            def _fake_send(cid, txt, **kw):
                sent.append(txt)
                if "查询总套餐配额失败" in txt:
                    done_ev.set()
                return len(sent)

            with (
                mock.patch.object(bridge, "send", side_effect=_fake_send),
                mock.patch.object(bridge, "build_usage_panel", side_effect=RuntimeError(qa_err)),
            ):
                bridge.cmd_usage(-1001234567890)
                self.assertTrue(done_ev.wait(timeout=3.0), msg="cmd_usage background thread did not send error")
            usage_err_msgs = [m for m in sent if "查询总套餐配额失败" in m]
            self.assertEqual(len(usage_err_msgs), 1)
            _assert_zero_leak(usage_err_msgs[0], "cmd_usage(group)")

            # 3. Group cmd_accounts exception inside build_accounts_panel is caught and fully redacted
            sent.clear()
            with (
                mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: sent.append(txt) or 1),
                mock.patch.object(bridge, "build_accounts_panel", side_effect=RuntimeError(qa_err)),
            ):
                bridge.cmd_accounts(-1001234567890, "", from_user={"id": 111})
            self.assertEqual(len(sent), 1)
            self.assertIn("账号操作失败", sent[0])
            _assert_zero_leak(sent[0], "cmd_accounts(group)")

    def test_ga2_ga3_ga7_telegram_dm_honest_copy_and_shared_usage_scheduler(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_tg_honest_") as tmp:
            bridge = _load_isolated_bridge(tmp)
            bridge.BOT_META.update({"bot_id": 100, "handle": "example_bot", "resolved": True})

            host_tok = Path(bridge.HOST_OAUTH_TOKEN_FILE)
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            host_tok.write_bytes(_make_token_bytes("dm.owner@example.com", tag="DM1"))

            called_urls: list[str] = []

            def fake_http(_method, url, *, access_token, json_body=None, timeout_sec=10.0):
                called_urls.append(url)
                google_accounts.assert_allowed_google_url(url)
                return {"id": "uid-dm-001", "email": "dm.owner@example.com"}

            mgr = bridge._get_google_account_manager()
            mgr._http_request_fn = fake_http

            sent: list[str] = []
            tg_calls: list[dict] = []

            with (
                mock.patch.object(bridge, "send", side_effect=lambda cid, txt, **kw: sent.append(txt) or 1),
                mock.patch.object(bridge, "tg", side_effect=lambda method, **kw: tg_calls.append({"method": method, **kw}) or None),
            ):
                # 1. Admin DM /accounts panel shows honest degraded copy and never "待刷新配额"
                bridge.handle_message({
                    "chat": {"id": 111, "type": "private"},
                    "from": {"id": 111},
                    "text": "/accounts",
                })
                self.assertEqual(len(sent), 1)
                self.assertIn("已停用非官方内部配额探测", sent[0])
                self.assertIn("/usage", sent[0])
                self.assertNotIn("待刷新配额", sent[0])

                # 2. Admin DM /accounts refresh hits userinfo ONLY and displays honest copy
                sent.clear()
                bridge.handle_message({
                    "chat": {"id": 111, "type": "private"},
                    "from": {"id": 111},
                    "text": "/accounts refresh",
                })
                self.assertGreaterEqual(len(sent), 2)
                combined_refresh = "\n".join(sent)
                self.assertIn("已停用非官方内部配额探测", combined_refresh)
                self.assertIn("/usage", combined_refresh)
                self.assertNotIn("待刷新配额", combined_refresh)
                self.assertLessEqual(set(called_urls), {google_accounts.GOOGLE_USERINFO_URL})
                self.assertEqual(len(called_urls), 1)

                # 3. Admin DM callback `accounts:refresh:all` hits userinfo ONLY and displays honest copy
                tg_calls.clear()
                bridge.handle_callback({
                    "id": "cb-dm-refresh-all",
                    "from": {"id": 111},
                    "message": {"chat": {"id": 111}, "message_id": 77},
                    "data": "accounts:refresh:all",
                })
                self.assertLessEqual(set(called_urls), {google_accounts.GOOGLE_USERINFO_URL})
                self.assertEqual(len(called_urls), 1)  # Shared identity TTL, not a second HTTP probe.
                self.assertTrue(
                    any("同步账号身份" in str(c.get("text", "")) for c in tg_calls if c.get("method") == "answerCallbackQuery")
                )
                edited = [c.get("text", "") for c in tg_calls if c.get("method") == "editMessageText"]
                self.assertEqual(len(edited), 1)
                self.assertIn("已停用非官方内部配额探测", edited[0])
                self.assertNotIn("待刷新配额", edited[0])

            # 4. GA3: /usage uses the account scheduler and owner-bound cache;
            # it cannot bypass policy with an ambient host subprocess.
            quota_doc = {"groups": [{"name": "Gemini Models", "buckets": [
                {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 0.9}]}],
                "fetched_at_iso": google_accounts._iso_at(time.time())}
            with (
                mock.patch.object(bridge, "_run_subprocess_group", side_effect=AssertionError("Ambient collector forbidden")) as ambient,
                mock.patch.object(mgr, "fetch_account_quota_isolated", return_value=quota_doc) as quota,
                mock.patch.object(mgr, "fetch_account_tier_isolated", side_effect=RuntimeError("offline tier")),
                mock.patch.object(mgr, "refresh_account_quota_and_tier", wraps=mgr.refresh_account_quota_and_tier) as refresh,
            ):
                snap, is_fallback, err_str = bridge.fetch_plan_quota_data(force_live=True)
                cached, cached_fallback, cached_error = bridge.fetch_plan_quota_data(force_live=True)
            self.assertEqual(refresh.call_args_list, [mock.call("primary"), mock.call("primary")])
            quota.assert_called_once_with("primary")
            ambient.assert_not_called()
            self.assertIsNotNone(snap)
            self.assertEqual(snap["account_id"], "primary")
            self.assertEqual(snap["freshness"], "fresh")
            for key, value in mgr.active_cache_owner().items():
                self.assertEqual(snap[key], value)
                self.assertEqual(cached[key], value)
            self.assertFalse(is_fallback)
            self.assertFalse(cached_fallback)
            self.assertEqual((err_str, cached_error), ("", ""))


class TestTokenKeepaliveContract(unittest.TestCase):
    """C1-C6 contract tests for host->slot keepalive and periodic slot renewal."""

    def _make_mgr(self, tmp: str) -> tuple:
        root = Path(tmp) / "accounts"
        host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
        host_tok.parent.mkdir(parents=True, exist_ok=True)
        return root, host_tok

    def _setup_accounts(self, mgr, host_tok: Path, active: str = "blg") -> None:
        for aid in ("blg", "third"):
            mgr.add_account(aid, alias=aid.upper())
            tok = _make_token_bytes(f"{aid}@example.com", tag=f"SLOT_{aid.upper()}")
            mgr.token_path_for(aid).write_bytes(tok)
            mgr.token_path_for(aid).chmod(0o600)
            mgr.register_logged_in_account(aid, token_doc=json.loads(tok))
        reg = json.loads(mgr.registry_path.read_bytes())
        reg["active_account_id"] = active
        mgr.registry_path.write_text(json.dumps(reg), encoding="utf-8")

    def test_c1_host_identity_mismatch_never_pollutes_slot(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_keepalive_c1_") as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            self._setup_accounts(mgr, host_tok, active="blg")
            slot_before = mgr.token_path_for("blg").read_bytes()
            # Host token carries a DIFFERENT identity than active account blg
            host_tok.write_bytes(_make_token_bytes("stranger@example.com", tag="HOST_STRANGER"))
            res = mgr.sync_host_to_active_slot()
            self.assertEqual(res["status"], "skipped_identity_mismatch")
            self.assertEqual(mgr.token_path_for("blg").read_bytes(), slot_before)

    def test_c2_unreadable_host_token_aborts_sync(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_keepalive_c2_") as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            self._setup_accounts(mgr, host_tok, active="blg")
            slot_before = mgr.token_path_for("blg").read_bytes()
            host_tok.write_bytes(b"{not-valid-json")
            res = mgr.sync_host_to_active_slot()
            self.assertEqual(res["status"], "skipped_host_unreadable")
            self.assertEqual(mgr.token_path_for("blg").read_bytes(), slot_before)

    def test_c3_matching_host_identity_syncs_idempotently(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_keepalive_c3_") as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            self._setup_accounts(mgr, host_tok, active="blg")
            # Host carries a RENEWED token for the SAME identity as active blg
            renewed = _make_token_bytes("blg@example.com", tag="HOST_RENEWED")
            host_tok.write_bytes(renewed)
            res1 = mgr.sync_host_to_active_slot()
            self.assertEqual(res1["status"], "synced")
            self.assertEqual(mgr.token_path_for("blg").read_bytes(), renewed)
            res2 = mgr.sync_host_to_active_slot()
            self.assertEqual(res2["status"], "synced")
            self.assertEqual(mgr.token_path_for("blg").read_bytes(), renewed)
            self.assertEqual(stat.S_IMODE(os.stat(mgr.token_path_for("blg")).st_mode), 0o600)

    def test_c4_c5_periodic_skips_valid_and_missing_then_renews_expired(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_keepalive_c45_") as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            self._setup_accounts(mgr, host_tok, active="blg")
            # third has no slot token file -> must be skipped, not crash
            mgr.token_path_for("third").unlink()
            renewed_tokens: list[str] = []

            def _fake_renew(aid, **kwargs):
                renewed_tokens.append(aid)
                return json.loads(_make_token_bytes(f"{aid}@example.com", tag=f"RENEWED_{aid}"))

            with mock.patch.object(mgr, "refresh_token_isolated", side_effect=_fake_renew):
                res = mgr.refresh_all_slots_periodic()
            self.assertEqual(res["ok"], True)
            self.assertEqual(renewed_tokens, [])  # Valid blg skipped; third has no token file.
            self.assertEqual(res["skipped"], {"blg": "valid"})
            reg = json.loads(mgr.registry_path.read_bytes())
            self.assertEqual(reg["accounts"]["blg"]["last_error"], "")
            # Renewal is necessary only after a genuine expiry, still isolated per slot.
            mgr.token_path_for("blg").write_bytes(_make_token_bytes(
                "blg@example.com", tag="EXPIRED_BLG", expiry="2000-01-01T00:00:00Z"))
            with mock.patch.object(mgr, "refresh_token_isolated", side_effect=_fake_renew):
                expired = mgr.refresh_all_slots_periodic()
            self.assertTrue(expired["ok"])
            self.assertEqual(renewed_tokens, ["blg"])
            self.assertEqual(expired["renewed"], ["blg"])
            self.assertFalse(host_tok.exists())

    def test_c4_failure_isolated_per_account(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_keepalive_c4b_") as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(root_dir=root, host_token_path=host_tok)
            self._setup_accounts(mgr, host_tok, active="blg")
            for aid in ("blg", "third"):
                mgr.token_path_for(aid).write_bytes(_make_token_bytes(
                    f"{aid}@example.com", tag=f"EXPIRED_{aid}", expiry="2000-01-01T00:00:00Z"))

            def _flaky_renew(aid, **kwargs):
                if aid == "blg":
                    raise RuntimeError("simulated refresh failure")
                return json.loads(_make_token_bytes(f"{aid}@example.com", tag=f"RENEWED_{aid}"))

            with mock.patch.object(mgr, "refresh_token_isolated", side_effect=_flaky_renew):
                res = mgr.refresh_all_slots_periodic()
            self.assertFalse(res["ok"])
            self.assertIn("blg", res["errors"])
            self.assertIn("third", res["renewed"])  # other account unaffected
            reg = json.loads(mgr.registry_path.read_bytes())
            self.assertEqual(reg["accounts"]["blg"]["sources"]["token"]["safe_error_code"], "token_collection_failed")
            self.assertNotIn("simulated refresh failure", json.dumps(reg) + json.dumps(res))
            self.assertEqual(reg["accounts"]["third"]["sources"]["token"]["outcome"], "success")

    def test_c6_keepalive_loop_survives_exceptions(self) -> None:
        # Loop must catch every exception and keep iterating. Load bridge.py by path
        # (bridge/ is not a package) under a throwaway module name.
        calls = {"n": 0}

        class _FakeMgr:
            def sync_host_to_active_slot(self):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise RuntimeError("boom")
                return {"ok": True, "status": "synced"}

            def refresh_all_slots_periodic(self):
                return {"ok": True, "renewed": ["blg"], "errors": {}}

        fake = _FakeMgr()
        mod_name = "_bridge_keepalive_c6"
        spec = importlib.util.spec_from_file_location(mod_name, str(BRIDGE_DIR / "bridge.py"))
        bb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bb)
        with mock.patch.dict(os.environ, {"AGY_TG_TOKEN_KEEPALIVE_INTERVAL_SEC": "1"}):
            with mock.patch.object(bb.time, "sleep", side_effect=lambda s: None):
                with mock.patch.object(bb, "_get_google_account_manager", return_value=fake):
                    orig_shutting = bb.shutting_down
                    bb.shutting_down = False
                    try:
                        t = threading.Thread(target=bb._token_keepalive_loop, daemon=True)
                        t.start()
                        # Busy-wait WITHOUT time.sleep (it is patched to no-op above);
                        # loop thread runs synchronously fast, so spin until 3 iterations.
                        deadline = time.monotonic() + 5.0
                        while calls["n"] < 3 and time.monotonic() < deadline:
                            pass
                        bb.shutting_down = True
                        t.join(timeout=3)
                    finally:
                        bb.shutting_down = orig_shutting
                    self.assertGreaterEqual(calls["n"], 3)  # survived first-iteration exception

    def test_c7_drift_self_heal_on_identity_mismatch(self) -> None:
        # When host identity != active account, the loop must self-heal via switch_account.
        calls = {"heal": 0, "renew": 0}

        class _FakeMgr:
            def sync_host_to_active_slot(self):
                return {"ok": True, "status": "skipped_identity_mismatch", "account_id": "blg"}

            def switch_account(self, aid):
                calls["heal"] += 1
                if aid != "blg":
                    raise AssertionError("heal must target active account")
                return {"ok": True, "switched": True, "active_account_id": aid}

            def refresh_all_slots_periodic(self):
                calls["renew"] += 1
                return {"ok": True, "renewed": ["blg"], "errors": {}}

        fake = _FakeMgr()
        mod_name = "_bridge_keepalive_c7"
        spec = importlib.util.spec_from_file_location(mod_name, str(BRIDGE_DIR / "bridge.py"))
        bb = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(bb)
        with mock.patch.dict(os.environ, {"AGY_TG_TOKEN_KEEPALIVE_INTERVAL_SEC": "1"}):
            with mock.patch.object(bb.time, "sleep", side_effect=lambda s: None):
                with mock.patch.object(bb, "_get_google_account_manager", return_value=fake):
                    orig_shutting = bb.shutting_down
                    bb.shutting_down = False
                    try:
                        t = threading.Thread(target=bb._token_keepalive_loop, daemon=True)
                        t.start()
                        deadline = time.monotonic() + 5.0
                        while calls["heal"] < 2 and time.monotonic() < deadline:
                            pass
                        bb.shutting_down = True
                        t.join(timeout=3)
                    finally:
                        bb.shutting_down = orig_shutting
                    self.assertGreaterEqual(calls["heal"], 2)  # drift healed every cycle
                    self.assertGreaterEqual(calls["renew"], 1)


class TestQuotaTierCollectionContract(unittest.TestCase):
    """C8 contract tests for official quota & tier collection (zero LLM tokens)."""

    def _make_mgr(self, tmp: str) -> tuple:
        root = Path(tmp) / "accounts"
        host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
        host_tok.parent.mkdir(parents=True, exist_ok=True)
        return root, host_tok

    def _setup_one(self, mgr, aid: str = "blg") -> None:
        mgr.add_account(aid, alias=aid.upper())
        tok = _make_token_bytes(f"{aid}@example.com", tag=f"SLOT_{aid.upper()}")
        mgr.token_path_for(aid).write_bytes(tok)
        mgr.token_path_for(aid).chmod(0o600)
        mgr.register_logged_in_account(aid, token_doc=json.loads(tok))
        reg = json.loads(mgr.registry_path.read_bytes())
        reg["active_account_id"] = aid
        mgr.registry_path.write_text(json.dumps(reg), encoding="utf-8")

    def test_c8_quota_groups_persist_and_summarize(self):
        """fetch_account_quota_isolated output persists into `quota` and feeds
        `_extract_quota_summary` with correct 5h/weekly percentages."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(
                root_dir=root, host_token_path=host_tok, auto_adopt_host=False
            )
            self._setup_one(mgr)

            usage_payload = {
                "command": {
                    "data": {
                        "groups": [
                            {
                                "name": "Gemini Models",
                                "buckets": [
                                    {"id": "gemini-weekly", "name": "Weekly Limit Remaining",
                                     "window": "weekly", "remaining_fraction": 0.99,
                                     "reset_time": "2026-12-10T15:16:15Z"},
                                    {"id": "gemini-5h", "name": "Five Hour Limit Remaining",
                                     "window": "5h", "remaining_fraction": 0.5,
                                     "reset_time": "2026-12-05T21:01:28Z"},
                                ],
                            },
                            {
                                "name": "Claude and GPT models",
                                "buckets": [
                                    {"id": "3p-weekly", "name": "Weekly Limit Remaining",
                                     "window": "weekly", "remaining_fraction": 1,
                                     "reset_time": "1970-01-01T00:00:00Z"},
                                    {"id": "3p-5h", "name": "Five Hour Limit Remaining",
                                     "window": "5h", "remaining_fraction": 1,
                                     "reset_time": "1970-01-01T00:00:00Z"},
                                ],
                            },
                        ]
                    }
                }
            }

            class _FakeProc:
                returncode = 0
                def communicate(self, timeout=None):
                    return json.dumps(usage_payload), ""
                def kill(self):
                    pass

            mgr._popen_fn = lambda *a, **k: _FakeProc()
            res = mgr.refresh_account_quota_and_tier("blg")
            self.assertTrue(res.get("quota_ok"), msg=str(res))

            rec = mgr.get_account("blg")
            qs = rec["quota_summary"]
            self.assertTrue(qs["has_quota"])
            self.assertEqual(qs["gemini_5h_pct"], 50.0)
            self.assertEqual(qs["gemini_5h_reset_at"], "2026-12-05T21:01:28Z")
            self.assertEqual(qs["gemini_weekly_pct"], 99.0)
            self.assertEqual(qs["claude_gpt_5h_pct"], 100.0)
            self.assertEqual(qs["claude_gpt_weekly_pct"], 100.0)

    def test_c8_tier_metadata_classifies_plan(self):
        """ACP `_meta.antigravity.tier` maps to plan_tier/plan_label via
        classify_plan_tier and persists `current_tier_id`."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, host_tok = self._make_mgr(tmp)
            mgr = google_accounts.GoogleAccountManager(
                root_dir=root, host_token_path=host_tok, auto_adopt_host=False
            )
            self._setup_one(mgr)

            tier_doc = {"tier_id": "g1-pro-tier", "tier_name": "Google AI Pro"}
            plan_tier, plan_label = google_accounts.classify_plan_tier(
                tier_doc.get("tier_name"), tier_doc.get("tier_id")
            )
            self.assertEqual(plan_tier, "pro")
            self.assertEqual(plan_label, "Google AI Pro")

            with mgr._exclusive_lock():
                reg = mgr._load_registry_locked()
                rec = reg["accounts"]["blg"]
                rec["plan_tier"] = plan_tier
                rec["plan_label"] = plan_label
                rec["current_tier_id"] = tier_doc["tier_id"]
                mgr._save_registry_locked(reg)

            pub = mgr.get_account("blg")
            self.assertEqual(pub["plan_tier"], "pro")
            self.assertEqual(pub["plan_label"], "Google AI Pro")
            self.assertEqual(pub["current_tier_id"], "g1-pro-tier")

    def test_c8_quota_cache_only_mirrors_active_account(self):
        """_sync_quota_and_cost_caches must never let a NON-active account's
        quota overwrite the shared quota cache file."""
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            root, host_tok = self._make_mgr(tmp)
            qcache = Path(tmp) / "quota_usage.json"
            mgr = google_accounts.GoogleAccountManager(
                root_dir=root,
                host_token_path=host_tok,
                quota_cache_file=qcache,
                auto_adopt_host=False,
            )
            self._setup_one(mgr, "blg")
            # second account, NOT active
            mgr.add_account("third", alias="THIRD")
            tok = _make_token_bytes("third@example.com", tag="SLOT_THIRD")
            mgr.token_path_for("third").write_bytes(tok)
            mgr.token_path_for("third").chmod(0o600)
            mgr.register_logged_in_account("third", token_doc=json.loads(tok))

            quota_doc = {
                "fetched_at_epoch": 1.0,
                "fetched_at_iso": "2026-12-05T00:00:00Z",
                "groups": [{"name": "Gemini Models", "buckets": [
                    {"id": "gemini-5h", "window": "5h", "remaining_fraction": 0.1,
                     "reset_time": "2026-12-05T21:01:28Z"}]}],
            }
            # active account: cache written
            mgr._sync_quota_and_cost_caches("blg", {"quota": quota_doc, "plan_tier": "pro"})
            self.assertTrue(qcache.exists())
            # non-active account: cache must NOT be overwritten
            before = qcache.read_bytes()
            mgr._sync_quota_and_cost_caches("third", {"quota": quota_doc, "plan_tier": "free"})
            self.assertEqual(qcache.read_bytes(), before)


class TestAccountLifecycleCollectionContract(unittest.TestCase):
    """C4 persistence races: deterministic registry-only schedules, no real accounts."""

    @staticmethod
    def _record():
        return {
            "account_id": "test",
            "created_at": "2026-12-06T00:00:00Z",
            "email": "test@example.com",
            "credential_fingerprint": "EXAMPLE_IDENTITY_ORIGINAL",
            "status": "ready",
            "quota": {"groups": [{"name": "Existing", "buckets": []}]},
            "plan_tier": "free",
            "plan_label": "Free",
            "current_tier_id": "free",
        }

    def _memory_manager(self, reg):
        tmp = tempfile.TemporaryDirectory(prefix="ga_memory_scheduler_")
        self.addCleanup(tmp.cleanup)
        mgr = google_accounts.GoogleAccountManager(
            root_dir=Path(tmp.name) / "accounts", host_token_path=Path(tmp.name) / "host",
            auto_adopt_host=False,
        )
        locked = False

        @contextlib.contextmanager
        def exclusive_lock():
            nonlocal locked
            self.assertFalse(locked, "collection must not hold the registry lock")
            locked = True
            try:
                yield
            finally:
                locked = False

        def load_registry():
            self.assertTrue(locked)
            return reg

        mgr._exclusive_lock = exclusive_lock
        mgr._load_registry_locked = load_registry
        mgr._save_registry_locked = mock.Mock()
        mgr._sync_quota_and_cost_caches_locked = mock.Mock()
        return mgr, lambda: locked

    def _assert_collection_races_rejected(self, branch):
        for change in ("logout", "recreate", "email", "fingerprint", "delete"):
            with self.subTest(branch=branch, change=change):
                reg = {"active_account_id": "test", "accounts": {"test": self._record()}}
                mgr, is_locked = self._memory_manager(reg)
                after_change = {}

                def collect(_aid):
                    self.assertFalse(is_locked())
                    rec = reg["accounts"]["test"]
                    if change == "delete":
                        del reg["accounts"]["test"]
                    elif change == "recreate":
                        del reg["accounts"]["test"]
                        reg["accounts"]["test"] = self._record()
                        reg["accounts"]["test"]["created_at"] = "2026-12-06T00:00:01Z"
                    elif change == "logout":
                        rec["status"] = "logged_out"
                        rec["quota"] = None
                    elif change == "email":
                        rec["email"] = "replacement@example.com"
                    else:
                        rec["credential_fingerprint"] = "EXAMPLE_IDENTITY_REPLACEMENT"
                    after_change.update(json.loads(json.dumps(reg)))
                    mgr._save_registry_locked.reset_mock()
                    mgr._sync_quota_and_cost_caches_locked.reset_mock()
                    return ({"groups": [{"name": "Stale", "buckets": []}]} if branch == "quota"
                            else {"tier_id": "g1-pro-tier", "tier_name": "Google AI Pro"})

                with (
                    mock.patch.object(mgr, f"fetch_account_{branch}_isolated", side_effect=collect) as fetch,
                    mock.patch.object(mgr, "fetch_account_tier_isolated" if branch == "quota"
                                      else "fetch_account_quota_isolated",
                                      side_effect=google_accounts.AccountError("synthetic-private-error")),
                ):
                    result = mgr.refresh_account_quota_and_tier("test")
                fetch.assert_called_once_with("test")
                self.assertIs(result[f"{branch}_ok"], False)
                self.assertEqual(result[f"{branch}_error"], "Account state changed during collection")
                self.assertNotIn("plan_tier", result)
                self.assertEqual(reg, after_change)
                mgr._save_registry_locked.assert_not_called()
                mgr._sync_quota_and_cost_caches_locked.assert_not_called()
                self.assertNotIn("@", json.dumps(result))
                self.assertNotIn("EXAMPLE_IDENTITY", json.dumps(result))
                self.assertNotIn("private", json.dumps(result))

    def test_c4_quota_rejects_all_lifecycle_races(self):
        self._assert_collection_races_rejected("quota")

    def test_c4_tier_rejects_all_lifecycle_races(self):
        self._assert_collection_races_rejected("tier")

    def test_c4_unavailable_account_never_starts_collection(self):
        for status in ("missing", "logged_out"):
            with self.subTest(status=status):
                rec = self._record()
                rec["status"] = status
                reg = {"accounts": {} if status == "missing" else {"test": rec}}
                mgr, _ = self._memory_manager(reg)
                with (
                    mock.patch.object(mgr, "fetch_account_quota_isolated") as quota,
                    mock.patch.object(mgr, "fetch_account_tier_isolated") as tier,
                ):
                    result = mgr.refresh_account_quota_and_tier("test")
                self.assertIs(result["quota_ok"], False)
                self.assertIs(result["tier_ok"], False)
                quota.assert_not_called()
                tier.assert_not_called()
                mgr._save_registry_locked.assert_not_called()
                mgr._sync_quota_and_cost_caches_locked.assert_not_called()

    def test_c4_activity_updates_and_normalized_identity_are_allowed(self):
        reg = {"active_account_id": "test", "accounts": {"test": self._record()}}
        mgr, is_locked = self._memory_manager(reg)
        quota_doc = {"groups": [{"name": "Fresh", "buckets": []}]}

        def quota(_aid):
            self.assertFalse(is_locked())
            reg["accounts"]["test"]["updated_at"] = "normal activity update"
            reg["accounts"]["test"]["last_used_at"] = "normal activity update"
            return quota_doc

        def sync(_aid, _rec):
            self.assertTrue(is_locked())
            # Activity updates do not change the captured lifecycle/credential identity.
            reg["accounts"]["test"]["last_used_at"] = "normal activity update"

        def tier(_aid):
            self.assertFalse(is_locked())
            rec = reg["accounts"]["test"]
            self.assertEqual(rec["credential_fingerprint"], "EXAMPLE_IDENTITY_ORIGINAL")
            rec["email"] = " TEST@EXAMPLE.COM "
            rec["status"] = "error"  # Still available; not a logout.
            rec["updated_at"] = "another normal activity update"
            return {"tier_id": "g1-pro-tier", "tier_name": "Google AI Pro"}

        mgr._sync_quota_and_cost_caches_locked.side_effect = sync
        with (
            mock.patch.object(mgr, "fetch_account_quota_isolated", side_effect=quota),
            mock.patch.object(mgr, "fetch_account_tier_isolated", side_effect=tier),
        ):
            result = mgr.refresh_account_quota_and_tier("test")
        self.assertIs(result["quota_ok"], True)
        self.assertIs(result["tier_ok"], True)
        saved = reg["accounts"]["test"]["quota"]
        self.assertEqual(saved["groups"][0]["name"], "Fresh")
        self.assertEqual(saved["groups"][0]["buckets"], [])
        self.assertEqual(reg["accounts"]["test"]["sources"]["quota"]["outcome"], "success")
        self.assertEqual(reg["accounts"]["test"]["plan_tier"], "pro")
        self.assertEqual(mgr._save_registry_locked.call_count, 2)
        mgr._sync_quota_and_cost_caches_locked.assert_called_once()


    def test_c4_identity_drift_between_sources_blocks_later_work(self):
        reg = {"active_account_id": "test", "accounts": {"test": self._record()}}
        mgr, is_locked = self._memory_manager(reg)
        after_change = []

        def sync(_aid, _rec):
            self.assertTrue(is_locked())
            reg["accounts"]["test"]["credential_fingerprint"] = "EXAMPLE_IDENTITY_LATEST"
            after_change.append(json.loads(json.dumps(reg)))
            mgr._save_registry_locked.reset_mock()
            mgr._sync_quota_and_cost_caches_locked.reset_mock()

        mgr._sync_quota_and_cost_caches_locked.side_effect = sync
        with (
            mock.patch.object(mgr, "fetch_account_quota_isolated", return_value={"groups": []}),
            mock.patch.object(mgr, "fetch_account_tier_isolated") as tier,
        ):
            result = mgr.refresh_account_quota_and_tier("test")
        self.assertTrue(result["quota_ok"])
        self.assertFalse(result["tier_ok"])
        self.assertEqual(result["tier_error"], "Account state changed during collection")
        tier.assert_not_called()
        self.assertEqual(reg, after_change[0])
        mgr._save_registry_locked.assert_not_called()
        mgr._sync_quota_and_cost_caches_locked.assert_not_called()


class TestQuotaHomeIsolationContract(unittest.TestCase):
    """Quota C1-C7: synthetic credentials only; never invoke the real CLI."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="ga_home_contract_")
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.host = self.base / "host" / "antigravity-oauth-token"
        self.host.parent.mkdir(mode=0o700)
        self.host.write_bytes(_make_token_bytes("host@example.com", "HOST"))
        self.host.chmod(0o600)
        self.host_before = self.host.read_bytes()
        self.mgr = google_accounts.GoogleAccountManager(
            root_dir=self.base / "accounts", host_token_path=self.host,
            quota_cache_file=self.base / "quota.json", auto_adopt_host=False,
        )
        for aid in ("a", "b"):
            self.mgr.add_account(aid)
            raw = _make_token_bytes(f"{aid}@example.com", aid.upper())
            self.mgr.token_path_for(aid).write_bytes(raw)
            self.mgr.token_path_for(aid).chmod(0o600)
            self.mgr.register_logged_in_account(aid, token_doc=json.loads(raw))
        self.homes = []

    def fake_usage(self, cmd, **kwargs):
        env = kwargs["env"]
        home = Path(env["HOME"])
        self.homes.append(home)
        self.assertNotEqual(home, Path.home())
        self.assertEqual(stat.S_IMODE(home.stat().st_mode), 0o700)
        token = home / ".gemini" / "antigravity-cli" / "antigravity-oauth-token"
        self.assertFalse(token.is_symlink())
        self.assertEqual(stat.S_IMODE(token.stat().st_mode), 0o600)
        doc = json.loads(token.read_bytes())
        pct = 0.11 if doc["id_token_email"] == "a@example.com" else 0.77
        for key in ("XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR"):
            self.assertTrue(Path(env[key]).is_relative_to(home))
        return self.proc(json.dumps({"command": {"data": {"groups": [
            {"name": "Gemini Models", "buckets": [{"id": "gemini-weekly", "remaining_fraction": pct}]}]}}}))

    @staticmethod
    def proc(out="", err="", rc=0):
        p = mock.Mock()
        p.pid = None
        p.returncode = rc
        p.poll.return_value = rc
        p.wait.return_value = rc
        p.communicate.return_value = (out, err)
        return p

    def test_c1_alternating_and_parallel_account_home_isolation(self):
        from concurrent.futures import ThreadPoolExecutor
        self.mgr._popen_fn = self.fake_usage
        def fetch(aid):
            return self.mgr.fetch_account_quota_isolated(aid)["groups"][0]["buckets"][0]["remaining_fraction"]
        self.assertEqual([fetch(aid) for aid in ("a", "b", "a", "b")], [0.11, 0.77] * 2)
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(fetch, ("b", "a", "a", "b"))), [0.77, 0.11, 0.11, 0.77])
        self.assertEqual(len(set(self.homes)), 8)
        self.assertTrue(all(not home.exists() for home in self.homes))
        self.assertEqual(self.host.read_bytes(), self.host_before)
        self.assertEqual(self.mgr.get_active_account_context()[0], "unassigned")


    def assert_clean_host(self):
        self.assertEqual(self.host.read_bytes(), self.host_before)
        self.assertTrue(all(not h.exists() for h in self.homes))

    def write_source(self, aid, raw):
        path = self.mgr.token_path_for(aid)
        path.write_bytes(raw)
        path.chmod(0o600)

    def quota_spawn(self, callback=None):
        def spawn(cmd, **kwargs):
            proc = self.fake_usage(cmd, **kwargs)
            if callback:
                callback(Path(kwargs["env"]["HOME"]) / ".gemini" / "antigravity-cli" / "antigravity-oauth-token")
            return proc
        return spawn

    def test_c2_missing_corrupt_and_expired_never_fallback_or_replace_quota(self):
        source = self.mgr.token_path_for("a")
        good = source.read_bytes()
        sentinel = {"groups": [{"name": "Existing", "buckets": []}]}
        with self.mgr._exclusive_lock():
            reg = self.mgr._load_registry_locked()
            reg["accounts"]["a"]["quota"] = sentinel
            self.mgr._save_registry_locked(reg)
        for kind in ("missing", "corrupt", "expired", "expired_refresh_failed"):
            with self.subTest(kind=kind):
                self.write_source("a", good)
                # Each input must reach its collector, rather than reuse a prior cooldown.
                with self.mgr._exclusive_lock():
                    reg = self.mgr._load_registry_locked()
                    reg["accounts"]["a"]["sources"] = {}
                    self.mgr._save_registry_locked(reg)
                if kind == "missing":
                    source.unlink()
                elif kind == "corrupt":
                    source.write_bytes(b"not json")
                else:
                    source.write_bytes(_make_token_bytes("a@example.com", "OLD", "2000-01-01T00:00:00Z"))
                self.mgr._popen_fn = self.quota_spawn()
                if kind == "expired_refresh_failed":
                    self.mgr._popen_fn = lambda *a, **k: self.proc("", "synthetic-private-output", rc=1)
                with (
                    mock.patch.object(self.mgr, "fetch_account_quota_isolated", wraps=self.mgr.fetch_account_quota_isolated) as fetch,
                    mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=RuntimeError("private error")),
                ):
                    result = self.mgr.refresh_account_quota_and_tier("a")
                fetch.assert_called_once_with("a")
                self.assertEqual(result["receipt"]["sources"]["quota"]["status"], "started")
                self.assertFalse(result["quota_ok"])
                with self.mgr._exclusive_lock():
                    self.assertEqual(self.mgr._load_registry_locked()["accounts"]["a"]["quota"], sentinel)
                self.assertNotIn("private", json.dumps(result))
        self.assert_clean_host()

    def test_c3_poisoned_env_isolated_for_usage_tier_refresh_and_login(self):
        poisoned = {k: str(self.base / "poison") for k in (
            "HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_RUNTIME_DIR",
            "GEMINI_HOME", "ANTIGRAVITY_GEMINI_DIR", "ANTIGRAVITY_APP_DATA_DIR", "AGY_DAEMON_SOCKET",
            "ANTIGRAVITY_DAEMON_SOCKET", "OPENAI_API_KEY", "AGY_TG_BOT_TOKEN", "AGY_SOURCE_METADATA")}
        seen = []
        def check_env(kwargs):
            env = kwargs["env"]
            home = Path(env["HOME"])
            self.assertNotEqual(home, Path(poisoned["HOME"]))
            self.assertEqual(kwargs["cwd"], str(home))
            self.assertTrue(kwargs["start_new_session"])
            self.assertEqual(kwargs["umask"], 0o077)
            for key in poisoned:
                if key.startswith("XDG_"):
                    self.assertTrue(Path(env[key]).is_relative_to(home))
                elif key != "HOME":
                    self.assertNotIn(key, env)
            return home
        def usage(cmd, **kwargs):
            check_env(kwargs)
            return self.fake_usage(cmd, **kwargs)
        def acp(cmd, **kwargs):
            home = check_env(kwargs)
            self.homes.append(home)
            self.assertEqual(Path(cmd[3]), home / ".gemini")
            p = self.proc()
            p.stdin = io.StringIO()
            p.stdout = io.StringIO(json.dumps({"id": 1, "result": {}}) + "\n" + json.dumps({
                "id": 2, "result": {"_meta": {"antigravity": {"tier": {"id": "free", "name": "Free"}}}}}) + "\n")
            p.stderr = None
            p.wait.side_effect = lambda **k: seen.append(p.stdin.getvalue()) if not p.stdin.closed else None
            return p
        with mock.patch.dict(os.environ, poisoned):
            self.mgr._popen_fn = usage
            self.mgr.fetch_account_quota_isolated("a")
            self.mgr._popen_fn = acp
            self.assertEqual(self.mgr.fetch_account_tier_isolated("a")["tier_id"], "free")
            self.mgr.refresh_token_isolated("a")
            def login(cmd, **kwargs):
                home = check_env(kwargs)
                self.assertEqual(home, self.mgr.profile_dir_for("b"))
                self.assertEqual(Path(cmd[3]), home)
                return _FakeLoginProc("https://accounts.google.com/o/oauth2/auth?state=STATE_ENV_1234", self.mgr.token_path_for("b"))
            flows = google_accounts.GoogleLoginFlowManager(self.mgr, popen_fn=login)
            flow = flows.start_login("b", owner_session_id="owner")
            flows.cancel_flow(flow["flow_id"], owner_session_id="owner")
        messages = [json.loads(line)["method"] for value in seen for line in value.splitlines()]
        self.assertIn("initialize", messages)
        self.assertIn("session/new", messages)
        self.assertNotIn("session/prompt", messages)
        self.assert_clean_host()

    def test_c4_valid_refresh_atomic_0600_and_atime_does_not_change_version(self):
        source = self.mgr.token_path_for("a")
        info = source.stat()
        os.utime(source, ns=(1, info.st_mtime_ns))
        google_accounts._read_probe_token(source, self.mgr.root_dir)
        updated = _make_token_bytes("a@example.com", "NEW")
        self.mgr._popen_fn = self.quota_spawn(lambda t: t.write_bytes(updated))
        self.mgr.fetch_account_quota_isolated("a")
        self.assertEqual(source.read_bytes(), updated)
        self.assertEqual(stat.S_IMODE(source.stat().st_mode), 0o600)
        self.assertFalse(list(source.parent.glob(".probe-*")))
        self.assert_clean_host()

    def test_c4_concurrent_rotation_logout_delete_and_recreate_not_overwritten(self):
        for kind in ("replace", "identical_replace", "logout", "delete", "recreate"):
            with self.subTest(kind=kind):
                raw = _make_token_bytes("a@example.com", "BASE")
                with self.mgr._exclusive_lock():
                    reg = self.mgr._load_registry_locked()
                    exists = "a" in reg["accounts"]
                if not exists:
                    self.mgr.add_account("a")
                self.write_source("a", raw)
                self.mgr.register_logged_in_account("a", token_doc=json.loads(raw))
                concurrent = _make_token_bytes("a@example.com", "CONCURRENT")
                source = self.mgr.token_path_for("a")
                def mutate(t):
                    t.write_bytes(_make_token_bytes("a@example.com", "PROBE"))
                    if kind in ("replace", "identical_replace"):
                        with self.mgr._exclusive_lock():
                            google_accounts._write_bytes_atomic_0600(source, raw if kind == "identical_replace" else concurrent,
                                                                     boundary=self.mgr.root_dir)
                    else:
                        with self.mgr._exclusive_lock():
                            reg = self.mgr._load_registry_locked()
                            if kind == "logout":
                                reg["accounts"]["a"]["status"] = "logged_out"
                            elif kind == "delete":
                                del reg["accounts"]["a"]
                            else:
                                reg["accounts"]["a"]["created_at"] = "new-generation"
                            self.mgr._save_registry_locked(reg)
                self.mgr._popen_fn = self.quota_spawn(mutate)
                self.mgr.fetch_account_quota_isolated("a")
                self.assertEqual(source.read_bytes(), concurrent if kind == "replace" else raw)
        self.assert_clean_host()

    def test_c4_generation_rotates_on_add_registration_relogin_replacement_and_logout(self):
        generations = set()

        def remember(aid):
            with self.mgr._exclusive_lock():
                generation = self.mgr._load_registry_locked()["accounts"][aid].get("lifecycle_generation", "")
            self.assertRegex(generation, r"^[a-f0-9]{32}$")
            self.assertNotIn(generation, generations)
            generations.add(generation)

        self.mgr.add_account("new")
        remember("new")
        for email, tag in (("new@example.com", "FIRST"), ("new@example.com", "RELOGIN"),
                           ("replacement@example.com", "REPLACED")):
            raw = _make_token_bytes(email, tag)
            self.write_source("new", raw)
            self.mgr.register_logged_in_account("new", token_doc=json.loads(raw))
            remember("new")
        self.mgr.logout_account("new")
        remember("new")
        self.write_source("new", raw)
        self.mgr.register_logged_in_account("new", token_doc=json.loads(raw))
        remember("new")
        self.mgr.delete_account("new")
        # Direct registration/import can also create a record without add_account.
        google_accounts._write_bytes_atomic_0600(self.mgr.token_path_for("new"), raw, boundary=self.mgr.root_dir)
        self.mgr.register_logged_in_account("new", token_doc=json.loads(raw))
        remember("new")
        self.assert_clean_host()

    def test_c4_real_logout_and_same_id_recreation_discard_collection(self):
        self._assert_real_lifecycle_races_rejected(("logout", "delete", "recreate"))

    def test_c4_same_second_same_identity_recreation_discards_collection(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                self._assert_real_lifecycle_races_rejected(("same_second_recreate",), legacy=legacy)

    def test_c4_later_same_identity_logout_relogin_discards_collection(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                self._assert_real_lifecycle_races_rejected(("logout_relogin", "relogin"), legacy=legacy)

    def _assert_real_lifecycle_races_rejected(self, changes, *, legacy=False):
        for branch in ("quota", "tier"):
            for change in changes:
                with self.subTest(branch=branch, change=change):
                    if self.mgr.get_account("a"):
                        self.mgr.delete_account("a")
                    with mock.patch.object(google_accounts, "_iso_utc_now", return_value="2026-12-06T00:00:00Z"):
                        self.mgr.add_account("a")
                        raw = _make_token_bytes("a@example.com", "BASE")
                        self.write_source("a", raw)
                        self.mgr.register_logged_in_account("a", token_doc=json.loads(raw))
                    with self.mgr._exclusive_lock():
                        reg = self.mgr._load_registry_locked()
                        rec = reg["accounts"]["a"]
                        rec["credential_fingerprint"] = "EXAMPLE_IDENTITY_ORIGINAL"
                        if legacy:
                            rec.pop("lifecycle_generation", None)
                        self.mgr._save_registry_locked(reg)
                        identity = (rec["created_at"], rec["email"], rec["credential_fingerprint"])
                    after_change = []

                    def collect(_aid):
                        if change in ("logout", "logout_relogin"):
                            self.mgr.logout_account("a")
                        elif change != "relogin":
                            self.mgr.delete_account("a")
                        if change in ("recreate", "same_second_recreate", "logout_relogin", "relogin"):
                            timestamp = ("2026-12-06T00:00:00Z" if change == "same_second_recreate"
                                         else "2026-12-06T00:10:00Z")
                            with mock.patch.object(google_accounts, "_iso_utc_now", return_value=timestamp):
                                if change in ("recreate", "same_second_recreate"):
                                    self.mgr.add_account("a")
                                self.write_source("a", raw)
                                self.mgr.register_logged_in_account("a", token_doc=json.loads(raw))
                                with self.mgr._exclusive_lock():
                                    reg = self.mgr._load_registry_locked()
                                    rec = reg["accounts"]["a"]
                                    rec["credential_fingerprint"] = identity[2]
                                    self.mgr._save_registry_locked(reg)
                                    if change != "recreate":
                                        self.assertEqual((rec["created_at"], rec["email"],
                                                          rec["credential_fingerprint"]), identity)
                        after_change.append(self.mgr.registry_path.read_bytes())
                        # Earlier source receipts may persist; no stale later cache write is allowed.
                        sync.reset_mock()
                        return ({"groups": [{"name": "Stale", "buckets": []}]} if branch == "quota"
                                else {"tier_id": "g1-pro-tier", "tier_name": "Google AI Pro"})

                    with (
                        mock.patch.object(self.mgr, f"fetch_account_{branch}_isolated", side_effect=collect),
                        mock.patch.object(self.mgr, "fetch_account_tier_isolated" if branch == "quota"
                                          else "fetch_account_quota_isolated",
                                          side_effect=google_accounts.AccountError("synthetic error")),
                        mock.patch.object(self.mgr, "_sync_quota_and_cost_caches_locked") as sync,
                    ):
                        result = self.mgr.refresh_account_quota_and_tier("a")
                    self.assertIs(result["quota_ok"], False)
                    self.assertIs(result["tier_ok"], False)
                    self.assertEqual(result[f"{branch}_error"], "Account state changed during collection")
                    self.assertEqual(self.mgr.registry_path.read_bytes(), after_change[0])
                    sync.assert_not_called()
                    if change in ("logout", "delete"):
                        self.assertFalse(self.mgr.token_path_for("a").exists())
                    else:
                        self.assertEqual(self.mgr.token_path_for("a").read_bytes(), raw)
        self.assert_clean_host()

    def test_c4_registry_identity_drift_blocks_probe_commit_before_source_cas(self):
        source = self.mgr.token_path_for("a")
        raw = source.read_bytes()
        for usage in (True, False):
            for field, replacement in (("email", "replacement@example.com"),
                                       ("credential_fingerprint", "EXAMPLE_IDENTITY_REPLACEMENT"),
                                       ("lifecycle_generation", "f" * 32),
                                       ("status", "logged_out")):
                with self.subTest(usage=usage, field=field):
                    self.write_source("a", raw)
                    with self.mgr._exclusive_lock():
                        reg = self.mgr._load_registry_locked()
                        reg["accounts"]["a"].update(email="a@example.com", credential_fingerprint="", status="ready",
                                                     lifecycle_generation="e" * 32)
                        self.mgr._save_registry_locked(reg)
                    version = google_accounts._read_probe_token(source, self.mgr.root_dir)[1]
                    with mock.patch.object(google_accounts, "_commit_probe_token",
                                           wraps=google_accounts._commit_probe_token) as commit:
                        with self.mgr._isolated_probe_profile("a", usage=usage) as (home, _, token, _):
                            token.write_bytes(_make_token_bytes("a@example.com", "PROBE"))
                            with self.mgr._exclusive_lock():
                                reg = self.mgr._load_registry_locked()
                                reg["accounts"]["a"][field] = replacement
                                self.mgr._save_registry_locked(reg)
                            after_change = self.mgr.registry_path.read_bytes()
                            self.assertEqual(google_accounts._read_probe_token(source, self.mgr.root_dir)[1], version)
                        commit.assert_not_called()
                    self.assertEqual(source.read_bytes(), raw)
                    self.assertEqual(self.mgr.registry_path.read_bytes(), after_change)
                    self.assertFalse(home.exists())
        self.assert_clean_host()

    def test_c4_same_identity_registration_blocks_probe_commit_with_unchanged_source(self):
        source = self.mgr.token_path_for("a")
        raw = source.read_bytes()
        for usage in (True, False):
            for legacy in (False, True):
                with self.subTest(usage=usage, legacy=legacy):
                    self.write_source("a", raw)
                    with self.mgr._exclusive_lock():
                        reg = self.mgr._load_registry_locked()
                        if legacy:
                            reg["accounts"]["a"].pop("lifecycle_generation", None)
                        self.mgr._save_registry_locked(reg)
                    version = google_accounts._read_probe_token(source, self.mgr.root_dir)[1]
                    with mock.patch.object(google_accounts, "_commit_probe_token",
                                           wraps=google_accounts._commit_probe_token) as commit:
                        with self.mgr._isolated_probe_profile("a", usage=usage) as (home, _, token, _):
                            token.write_bytes(_make_token_bytes("a@example.com", "PROBE"))
                            # Verified same-identity login/import changes only the registry,
                            # so a source-file CAS alone cannot detect this lifecycle change.
                            self.mgr.register_logged_in_account("a", token_doc=json.loads(raw))
                            after_change = self.mgr.registry_path.read_bytes()
                            self.assertEqual(google_accounts._read_probe_token(source, self.mgr.root_dir)[1], version)
                        commit.assert_not_called()
                    self.assertEqual(source.read_bytes(), raw)
                    self.assertEqual(self.mgr.registry_path.read_bytes(), after_change)
                    self.assertFalse(home.exists())
        self.assert_clean_host()

    def test_c4_same_identity_token_renewal_keeps_quota_and_tier_successful(self):
        for legacy in (False, True):
            with self.subTest(legacy=legacy):
                with self.mgr._exclusive_lock():
                    reg = self.mgr._load_registry_locked()
                    if legacy:
                        reg["accounts"]["a"].pop("lifecycle_generation", None)
                    generation = reg["accounts"]["a"].get("lifecycle_generation")
                    self.mgr._save_registry_locked(reg)
                updated = _make_token_bytes("a@example.com", "RENEWED_LEGACY" if legacy else "RENEWED")
                acp_updated = _make_token_bytes("a@example.com", "ACP_LEGACY" if legacy else "ACP")

                def renew(token, raw=updated):
                    token.write_bytes(raw)
                    with self.mgr._exclusive_lock():
                        reg = self.mgr._load_registry_locked()
                        reg["accounts"]["a"].update(updated_at="normal activity", last_used_at="normal activity")
                        self.mgr._save_registry_locked(reg)

                self.mgr._popen_fn = self.quota_spawn(renew)

                def tier(_aid):
                    self.assertEqual(self.mgr.token_path_for("a").read_bytes(), updated)
                    with self.mgr._isolated_probe_profile("a") as (home, _, token, _):
                        renew(token, acp_updated)
                    self.assertFalse(home.exists())
                    self.assertEqual(self.mgr.token_path_for("a").read_bytes(), acp_updated)
                    return {"tier_id": "g1-pro-tier", "tier_name": "Google AI Pro"}

                with mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=tier):
                    result = self.mgr.refresh_account_quota_and_tier("a")
                self.assertIs(result["quota_ok"], True)
                self.assertIs(result["tier_ok"], True)
                self.assertEqual(self.mgr.get_account("a")["plan_tier"], "pro")
                with self.mgr._exclusive_lock():
                    # Legacy registries without a generation get one backfilled by
                    # the load-time migration, so compare against the normalized
                    # value (None means "absent before migration").
                    current_generation = self.mgr._load_registry_locked()["accounts"]["a"].get(
                        "lifecycle_generation")
                    if generation is None:
                        self.assertIsInstance(current_generation, str)
                        self.assertTrue(current_generation)
                    else:
                        self.assertEqual(current_generation, generation)
                self.assertEqual(stat.S_IMODE(self.mgr.token_path_for("a").stat().st_mode), 0o600)
        self.assert_clean_host()

    def test_c4_failed_probe_and_invalid_refreshed_identity_never_writeback(self):
        source = self.mgr.token_path_for("a")
        before = source.read_bytes()
        for kind in ("failed", "identity", "expired", "malformed"):
            def mutate(t):
                if kind == "malformed":
                    t.write_bytes(b"broken")
                else:
                    t.write_bytes(_make_token_bytes("b@example.com" if kind == "identity" else "a@example.com", "NEW",
                                                   "2000-01-01T00:00:00Z" if kind == "expired" else None))
            spawn = self.quota_spawn(mutate)
            def failed(*a, **k):
                proc = spawn(*a, **k)
                proc.returncode = 1
                return proc
            self.mgr._popen_fn = failed if kind == "failed" else spawn
            with self.subTest(kind=kind), self.assertRaises(google_accounts.AccountError):
                self.mgr.fetch_account_quota_isolated("a")
            self.assertEqual(source.read_bytes(), before)
        self.assert_clean_host()

    def test_c5_source_symlinks_loose_permissions_and_nonregular_fail_closed(self):
        source = self.mgr.token_path_for("a")
        raw = source.read_bytes()
        for kind in ("token_link", "parent_link", "root_link", "token_mode", "parent_mode", "root_mode", "hardlink", "fifo"):
            with self.subTest(kind=kind):
                with contextlib.ExitStack() as cleanup:
                    if kind == "token_link":
                        source.unlink()
                        source.symlink_to(self.host)
                        cleanup.callback(lambda: (source.unlink(), self.write_source("a", raw)))
                    elif kind in ("parent_link", "root_link"):
                        target = source.parent if kind == "parent_link" else self.mgr.root_dir
                        moved = target.with_name(target.name + "_moved")
                        target.rename(moved)
                        target.symlink_to(moved, target_is_directory=True)
                        cleanup.callback(lambda: (target.unlink(), moved.rename(target)))
                    elif kind.endswith("mode"):
                        target = source if kind == "token_mode" else source.parent if kind == "parent_mode" else self.mgr.root_dir
                        mode = 0o600 if kind == "token_mode" else 0o700
                        target.chmod(0o644 if kind == "token_mode" else 0o755)
                        cleanup.callback(lambda: target.chmod(mode))
                    elif kind == "hardlink":
                        link = self.base / "extra-link"
                        os.link(source, link)
                        cleanup.callback(link.unlink)
                    else:
                        source.unlink()
                        os.mkfifo(source, 0o600)
                        cleanup.callback(lambda: (source.unlink(), self.write_source("a", raw)))
                    with mock.patch.object(self.mgr, "_popen_fn") as popen:
                        with self.assertRaises(google_accounts.AccountError):
                            self.mgr.fetch_account_quota_isolated("a")
                        popen.assert_not_called()
        self.assert_clean_host()

    def test_c5_temporary_token_or_home_replacement_fails_without_outside_write(self):
        for kind in ("token_link", "token_mode", "home_mode"):
            def mutate(t):
                if kind == "token_link":
                    t.unlink()
                    t.symlink_to(self.host)
                elif kind == "token_mode":
                    t.chmod(0o644)
                else:
                    t.parents[2].chmod(0o755)
            self.mgr._popen_fn = self.quota_spawn(mutate)
            with self.subTest(kind=kind), self.assertRaises(google_accounts.AccountError):
                self.mgr.fetch_account_quota_isolated("a")
        self.assert_clean_host()


class TestEligibilityLocationContract(unittest.TestCase):
    """Release C1-C4: synthetic profiles, fixed diagnostics and barrier races."""

    setUp = TestQuotaHomeIsolationContract.setUp
    proc = staticmethod(TestQuotaHomeIsolationContract.proc)
    write_source = TestQuotaHomeIsolationContract.write_source
    assert_clean_host = TestQuotaHomeIsolationContract.assert_clean_host

    OFFICIAL_ERROR = ("Error: Eligibility check failed: Your current account is not eligible for Antigravity, "
                      "because it is not currently available in your location.")
    LOCATION_NEGATIVE_ERRORS = (
        "Eligibility check failed: network connection timed out in your location.",
        "Eligibility check failed: age restriction applies; support is available in your location.",
        "not available in your location",
        "not currently available in your location",
        "Not eligible for Antigravity in your location",
    )
    QUOTA = {"command": {"data": {"groups": [{"name": "Gemini Models", "buckets": [
        {"id": "gemini-weekly", "remaining_fraction": 0.72}]}]}}}

    def _seed(self, last_error=""):
        with self.mgr._exclusive_lock():
            reg = self.mgr._load_registry_locked()
            reg["accounts"]["a"].update(
                last_error=last_error, sources={}, quota={"groups": [{"name": "Existing", "buckets": []}]},
                plan_tier="free", plan_label="Free", current_tier_id="free",
            )
            self.mgr._save_registry_locked(reg)
        return self.mgr.registry_path.read_bytes()

    def _assert_retained_history(self, before, *, last_error=None):
        before = json.loads(before) if isinstance(before, bytes) else json.loads(json.dumps(before))
        after = json.loads(self.mgr.registry_path.read_bytes())
        rec = after["accounts"]["a"]
        if last_error is not None:
            self.assertEqual(rec["last_error"], last_error)
        # Only durable source receipts and their write timestamps may change.
        normalized = json.loads(json.dumps(after))
        normalized["updated_at"] = before.get("updated_at")
        for key in ("sources", "updated_at", "last_error"):
            if key in before["accounts"]["a"]:
                normalized["accounts"]["a"][key] = before["accounts"]["a"][key]
            else:
                normalized["accounts"]["a"].pop(key, None)
        self.assertEqual(normalized, before)
        return rec

    def test_c1_official_nonzero_stderr_is_classified_and_never_echoed(self):
        before = self._seed()
        raw = self.mgr.token_path_for("a").read_bytes()
        for stderr in (self.OFFICIAL_ERROR, self.OFFICIAL_ERROR.upper(),
                       "Not eligible for Antigravity: not supported in your region",
                       "Eligibility check failed: not available in your country",
                       self.OFFICIAL_ERROR.replace(" ", "\n")):
            with self.subTest(stderr=stderr):
                self.assertTrue(google_accounts._is_location_eligibility_error(stderr))
                self.mgr._popen_fn = lambda *a, **k: self.proc("", stderr, rc=1)
                with self.assertRaises(google_accounts.AccountEligibilityError) as raised:
                    self.mgr.fetch_account_quota_isolated("a")
                self.assertEqual(str(raised.exception), google_accounts.ELIGIBILITY_LOCATION_ERROR)
                self.assertEqual(self.mgr.registry_path.read_bytes(), before)
                self.assertEqual(self.mgr.token_path_for("a").read_bytes(), raw)
        self.assert_clean_host()

    def test_c1_location_negatives_never_raise_eligibility_error(self):
        before = self._seed()
        for stderr in self.LOCATION_NEGATIVE_ERRORS:
            with self.subTest(stderr=stderr):
                self.assertFalse(google_accounts._is_location_eligibility_error(stderr))
                self.mgr._popen_fn = lambda *a, **k: self.proc("", stderr, rc=1)
                with self.assertRaises(google_accounts.AccountError) as raised:
                    self.mgr.fetch_account_quota_isolated("a")
                self.assertNotIsInstance(raised.exception, google_accounts.AccountEligibilityError)
                self.assertEqual(str(raised.exception), "usage probe failed")
                self.assertEqual(self.mgr.registry_path.read_bytes(), before)
        self.assert_clean_host()

    def test_c1_location_negatives_persist_safe_failure_receipts_only(self):
        for last_error in ("", "Unrelated retained error", google_accounts.ELIGIBILITY_LOCATION_ERROR):
            for stderr in self.LOCATION_NEGATIVE_ERRORS:
                with self.subTest(stderr=stderr, last_error=last_error):
                    before = self._seed(last_error)
                    self.mgr._popen_fn = lambda *a, **k: self.proc("", stderr, rc=1)
                    with (mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=RuntimeError("offline")),
                          mock.patch.object(self.mgr, "_save_registry_locked", wraps=self.mgr._save_registry_locked) as save,
                          mock.patch.object(self.mgr, "_sync_quota_and_cost_caches_locked") as cache):
                        result = self.mgr.refresh_account_quota_and_tier("a")
                    self.assertIs(result["quota_ok"], False)
                    self.assertIs(result["tier_ok"], False)
                    self.assertIsNot(result.get("eligibility_blocked"), True)
                    self.assertEqual(result["quota_error"], "Account quota collection failed")
                    rec = self._assert_retained_history(before, last_error=last_error)
                    for source in ("quota", "tier"):
                        self.assertEqual(rec["sources"][source]["outcome"], "transient_error")
                        self.assertEqual(rec["sources"][source]["safe_error_code"], source + "_collection_failed")
                        self.assertTrue(rec["sources"][source]["next_attempt_at"])
                    self.assertEqual(result["sources"]["quota"]["freshness"], "stale")
                    self.assertNotIn(stderr, json.dumps(result) + json.dumps(rec))
                    self.assertEqual(save.call_count, 2)
                    cache.assert_called_once()
        self.assert_clean_host()

    def test_c1_generic_network_location_json_and_zero_exit_never_misclassified(self):
        cases = [
            ("", "network failed in your location", 1, None, "usage probe failed"),
            ("", "location unavailable", 1, None, "usage probe failed"),
            ("", "Eligibility check failed: age restriction", 1, None, "usage probe failed"),
            ("", "not currently available in your location", 1, None, "usage probe failed"),
            (self.OFFICIAL_ERROR, "", 1, None, "usage probe failed"),
            ("bad-json", self.OFFICIAL_ERROR, 0, None, "invalid JSON"),
            ("", self.OFFICIAL_ERROR, 1, subprocess.TimeoutExpired("usage", 1), "timed out"),
            ("", "x" * (google_accounts.MAX_PROBE_RESPONSE_BYTES + 1) + self.OFFICIAL_ERROR,
             1, None, "usage probe failed"),
        ]
        for out, err, rc, failure, expected in cases:
            with self.subTest(expected=expected, rc=rc, stderr=err[:80]):
                proc = self.proc(out, err, rc)
                if failure:
                    proc.communicate.side_effect = failure
                self.mgr._popen_fn = lambda *a, **k: proc
                with self.assertRaises(google_accounts.AccountError) as raised:
                    self.mgr.fetch_account_quota_isolated("a")
                self.assertNotIsInstance(raised.exception, google_accounts.AccountEligibilityError)
                self.assertIn(expected, str(raised.exception))
        self.mgr._popen_fn = lambda *a, **k: self.proc(json.dumps(self.QUOTA), self.OFFICIAL_ERROR, 0)
        self.assertTrue(self.mgr.fetch_account_quota_isolated("a")["groups"])
        self.assert_clean_host()

    def test_c2_eligibility_persists_safe_receipt_and_blocks_tier_fallback(self):
        self._seed()
        before = json.loads(self.mgr.registry_path.read_bytes())
        injected = "UNTRUSTED_PRIVATE_VALUE /home/example-user/private user@example.com"
        err = google_accounts.AccountEligibilityError(injected)
        self.assertEqual(str(err), google_accounts.ELIGIBILITY_LOCATION_ERROR)
        # Defense in depth even if a foreign implementation mutates .args later.
        err.args = (injected,)
        with (mock.patch.object(self.mgr, "fetch_account_quota_isolated", side_effect=err),
              mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=RuntimeError(injected)) as tier,
              mock.patch.object(self.mgr, "_sync_quota_and_cost_caches_locked") as cache):
            result = self.mgr.refresh_account_quota_and_tier("a")
        after = json.loads(self.mgr.registry_path.read_bytes())
        self.assertIs(result["eligibility_blocked"], True)
        self.assertEqual(result["quota_error"], google_accounts.ELIGIBILITY_LOCATION_ERROR)
        changed = after["accounts"]["a"]
        self.assertEqual(changed["last_error"], google_accounts.ELIGIBILITY_LOCATION_ERROR)
        for key in ("quota", "plan_tier", "plan_label", "current_tier_id", "lifecycle_generation"):
            self.assertEqual(changed[key], before["accounts"]["a"][key])
        self._assert_retained_history(before, last_error=google_accounts.ELIGIBILITY_LOCATION_ERROR)
        self.assertEqual(changed["sources"]["quota"]["outcome"], "eligibility_blocked")
        self.assertEqual(changed["sources"]["quota"]["safe_error_code"], "eligibility_location_restricted")
        self.assertEqual(result["sources"]["quota"]["freshness"], "stale")
        self.assertNotIn("tier", changed["sources"])
        self.assertNotIn(injected, json.dumps(result) + self.mgr.registry_path.read_text())
        tier.assert_not_called()
        cache.assert_called_once()
        self.assert_clean_host()

    def test_c3_barrier_eligibility_races_are_byte_identical_and_never_cache(self):
        import threading
        from concurrent.futures import ThreadPoolExecutor

        self._seed()
        baseline = json.loads(self.mgr.registry_path.read_bytes())
        for change in ("logout", "delete", "recreate", "email", "fingerprint", "generation", "created_at"):
            with self.subTest(change=change):
                with self.mgr._exclusive_lock():
                    self.mgr._save_registry_locked(json.loads(json.dumps(baseline)))
                barrier = threading.Barrier(2)

                def collect(_aid):
                    barrier.wait(timeout=10)
                    barrier.wait(timeout=10)
                    err = google_accounts.AccountEligibilityError()
                    err.args = ("UNTRUSTED_RACE_MESSAGE",)
                    raise err

                with (mock.patch.object(self.mgr, "fetch_account_quota_isolated", side_effect=collect),
                      mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=RuntimeError("offline")),
                      mock.patch.object(self.mgr, "_sync_quota_and_cost_caches_locked") as cache,
                      ThreadPoolExecutor(max_workers=1) as pool):
                    future = pool.submit(self.mgr.refresh_account_quota_and_tier, "a")
                    barrier.wait(timeout=10)
                    with self.mgr._exclusive_lock():
                        reg = self.mgr._load_registry_locked()
                        rec = reg["accounts"]["a"]
                        if change == "delete":
                            del reg["accounts"]["a"]
                        elif change == "recreate":
                            reg["accounts"]["a"] = dict(rec, lifecycle_generation="f" * 32)
                        elif change == "logout":
                            rec["status"] = "logged_out"
                        else:
                            field = {"email": "email", "fingerprint": "credential_fingerprint",
                                     "generation": "lifecycle_generation", "created_at": "created_at"}[change]
                            rec[field] = "replacement@example.com" if change == "email" else "different-lifecycle"
                        self.mgr._save_registry_locked(reg)
                    after_mutation = self.mgr.registry_path.read_bytes()
                    barrier.wait(timeout=10)
                    result = future.result(timeout=10)
                self.assertEqual(result["quota_error"], "Account state changed during collection")
                self.assertNotIn("eligibility_blocked", result)
                self.assertEqual(self.mgr.registry_path.read_bytes(), after_mutation)
                cache.assert_not_called()
        self.assert_clean_host()

    def test_c4_generic_failures_persist_safe_receipts_without_replacing_history(self):
        for quota_error in (google_accounts.AccountError("private quota"), RuntimeError("private quota")):
            before = self._seed(google_accounts.ELIGIBILITY_LOCATION_ERROR)
            with (mock.patch.object(self.mgr, "fetch_account_quota_isolated", side_effect=quota_error),
                  mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=RuntimeError("private tier")),
                  mock.patch.object(self.mgr, "_sync_quota_and_cost_caches_locked") as cache):
                result = self.mgr.refresh_account_quota_and_tier("a")
            rec = self._assert_retained_history(before, last_error=google_accounts.ELIGIBILITY_LOCATION_ERROR)
            for source in ("quota", "tier"):
                self.assertEqual(rec["sources"][source]["outcome"], "transient_error")
                self.assertEqual(rec["sources"][source]["safe_error_code"], source + "_collection_failed")
            self.assertNotIn("private", json.dumps(result) + json.dumps(rec))
            self.assertNotIn("eligibility_blocked", result)
            cache.assert_called_once()

    def test_c4_quota_success_clears_only_eligibility_and_only_same_lifecycle(self):
        quota = self.QUOTA["command"]["data"]
        for last_error in (google_accounts.ELIGIBILITY_LOCATION_ERROR, "Unrelated retained error"):
            for stale in (False, True):
                self._seed(last_error)
                after_mutation = []

                def collect(_aid):
                    if stale:
                        with self.mgr._exclusive_lock():
                            reg = self.mgr._load_registry_locked()
                            reg["accounts"]["a"]["lifecycle_generation"] = os.urandom(16).hex()
                            self.mgr._save_registry_locked(reg)
                        after_mutation.append(self.mgr.registry_path.read_bytes())
                    return quota

                with (mock.patch.object(self.mgr, "fetch_account_quota_isolated", side_effect=collect),
                      mock.patch.object(self.mgr, "fetch_account_tier_isolated", side_effect=RuntimeError("offline"))):
                    result = self.mgr.refresh_account_quota_and_tier("a")
                self.assertIs(result["quota_ok"], not stale)
                rec = json.loads(self.mgr.registry_path.read_bytes())["accounts"]["a"]
                expected = "" if not stale and last_error == google_accounts.ELIGIBILITY_LOCATION_ERROR else last_error
                self.assertEqual(rec["last_error"], expected)
                if stale:
                    self.assertEqual(self.mgr.registry_path.read_bytes(), after_mutation[0])

    def test_c4_identity_and_tier_success_do_not_clear_eligibility(self):
        self._seed(google_accounts.ELIGIBILITY_LOCATION_ERROR)
        self.mgr._http_request_fn = lambda *a, **k: {"id": "example-user", "email": "a@example.com"}
        self.mgr.refresh_account("a")
        rec = json.loads(self.mgr.registry_path.read_bytes())["accounts"]["a"]
        self.assertEqual(rec["last_error"], google_accounts.ELIGIBILITY_LOCATION_ERROR)
        with (mock.patch.object(self.mgr, "fetch_account_quota_isolated", side_effect=RuntimeError("offline")),
              mock.patch.object(self.mgr, "fetch_account_tier_isolated", return_value={"tier_id": "free", "tier_name": "Free"})):
            result = self.mgr.refresh_account_quota_and_tier("a")
        self.assertIs(result["tier_ok"], True)
        rec = json.loads(self.mgr.registry_path.read_bytes())["accounts"]["a"]
        self.assertEqual(rec["last_error"], google_accounts.ELIGIBILITY_LOCATION_ERROR)


class TestIsolatedAcpTokenFallbackAndSelfHeal(unittest.TestCase):
    def test_c1_isolated_acp_refresh_initialize_session_new_fallback_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_acp_fallback_") as tmp:
            root = Path(tmp) / "accounts"
            host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            host_orig = _make_token_bytes("host@example.com", tag="HOST_ORIG")
            host_tok.write_bytes(host_orig)

            mgr = google_accounts.GoogleAccountManager(
                root_dir=root,
                host_token_path=host_tok,
                auto_adopt_host=False,
            )
            mgr.add_account("acct1", alias="Acct 1")

            class _SeqAcpProc:
                def __init__(self, target_token_path: Path, mode: str) -> None:
                    self._tpath = target_token_path
                    self._mode = mode
                    self.stdin_writes: list[str] = []
                    self.stdin = self._Stdin(self)
                    self.stdout = io.StringIO(
                        '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":1}}\n'
                        '{"jsonrpc":"2.0","id":2,"result":{"sessionId":"s1"}}\n'
                    )
                    self.stderr = None
                    self._rc = None

                class _Stdin:
                    def __init__(self, outer: "_SeqAcpProc") -> None:
                        self._outer = outer
                        self.closed = False

                    def write(self, data: str) -> int:
                        self._outer.stdin_writes.append(data)
                        doc = json.loads(data)
                        if self._outer._mode == "init" and doc["method"] == "initialize":
                            self._outer._tpath.write_bytes(_make_token_bytes("u@example.com", tag="INIT_OK"))
                        elif self._outer._mode == "session_new" and doc["method"] == "session/new":
                            self._outer._tpath.write_bytes(_make_token_bytes("u@example.com", tag="SNEW_OK"))
                        return len(data)

                    def flush(self) -> None:
                        pass

                    def close(self) -> None:
                        self.closed = True

                def poll(self):
                    return self._rc

                def terminate(self):
                    self._rc = 0

                def kill(self):
                    self._rc = -9

                def wait(self, timeout=None):
                    self._rc = 0
                    return 0

            # 1) Renewed on initialize -> never sends session/new or session/prompt
            expired_bytes = _make_token_bytes("u@example.com", tag="EXP1", expiry="2000-01-01T00:00:00Z")
            mgr.token_path_for("acct1").write_bytes(expired_bytes)
            mgr.token_path_for("acct1").chmod(0o600)
            mgr.register_logged_in_account("acct1", token_doc=json.loads(expired_bytes))
            seen_methods: list[list[str]] = []

            def make_popen(mode: str):
                def _spawn(cmd, **kwargs):
                    p = _SeqAcpProc(Path(cmd[3]) / "antigravity-acp" / "antigravity-oauth-token", mode)
                    seen_methods.append([])
                    orig_write = p.stdin.write

                    def _wrap_write(data: str) -> int:
                        seen_methods[-1].append(json.loads(data)["method"])
                        return orig_write(data)

                    p.stdin.write = _wrap_write  # type: ignore[method-assign]
                    return p
                return _spawn

            with mock.patch("os.killpg"):
                mgr._popen_fn = make_popen("init")
                res_init = mgr.refresh_token_isolated("acct1")
            self.assertEqual(res_init["token"]["access_token"], _mock_access_token("INIT_OK"))
            self.assertEqual(seen_methods[-1], ["initialize"])
            self.assertEqual(stat.S_IMODE(mgr.token_path_for("acct1").stat().st_mode), 0o600)

            # 2) Initialize leaves token expired -> falls back to session/new (0 LLM tokens)
            mgr.token_path_for("acct1").write_bytes(expired_bytes)
            mgr.token_path_for("acct1").chmod(0o600)
            with mock.patch("os.killpg"):
                mgr._popen_fn = make_popen("session_new")
                res_snew = mgr.refresh_token_isolated("acct1")
            self.assertEqual(res_snew["token"]["access_token"], _mock_access_token("SNEW_OK"))
            self.assertEqual(seen_methods[-1], ["initialize", "session/new"])
            self.assertNotIn("session/prompt", seen_methods[-1])
            self.assertEqual(json.loads(mgr.token_path_for("acct1").read_text())["token"]["access_token"],
                             _mock_access_token("SNEW_OK"))

            # 3) Both initialize and session/new leave token expired -> fail closed without committing
            mgr.token_path_for("acct1").write_bytes(expired_bytes)
            mgr.token_path_for("acct1").chmod(0o600)
            with mock.patch("os.killpg"):
                mgr._popen_fn = make_popen("fail")
                with self.assertRaises(google_accounts.AccountError):
                    mgr.refresh_token_isolated("acct1")
            self.assertEqual(seen_methods[-1], ["initialize", "session/new"])
            self.assertEqual(mgr.token_path_for("acct1").read_bytes(), expired_bytes)
            self.assertEqual(host_tok.read_bytes(), host_orig)

    def test_c2_sync_host_and_scheduled_renewal_token_source_self_healing(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ga_token_heal_") as tmp:
            root = Path(tmp) / "accounts"
            host_tok = Path(tmp) / "host" / "antigravity-oauth-token"
            host_tok.parent.mkdir(parents=True, exist_ok=True)
            mgr = google_accounts.GoogleAccountManager(
                root_dir=root, host_token_path=host_tok, auto_adopt_host=False,
            )
            mgr.add_account("a")
            valid_bytes = _make_token_bytes("a@example.com", tag="VALID")
            mgr.token_path_for("a").write_bytes(valid_bytes)
            mgr.token_path_for("a").chmod(0o600)
            mgr.register_logged_in_account("a", token_doc=json.loads(valid_bytes))
            with mgr._exclusive_lock():
                reg = mgr._load_registry_locked()
                reg["active_account_id"] = "a"
                google_accounts._set_source_outcome(reg["accounts"]["a"], "token", "transient_error", now=time.time())
                mgr._save_registry_locked(reg)

            # Expired host token copies bytes on identity match but MUST NOT mark token source success
            expired_host = _make_token_bytes("a@example.com", tag="HOST_EXP", expiry="2000-01-01T00:00:00Z")
            host_tok.write_bytes(expired_host)
            res_exp = mgr.sync_host_to_active_slot()
            self.assertEqual(res_exp["status"], "synced")
            self.assertEqual(mgr.get_account("a")["sources"]["token"]["outcome"], "transient_error")

            # Non-expiring host token heals transient_error -> success/fresh
            fresh_host = _make_token_bytes("a@example.com", tag="HOST_FRESH")
            host_tok.write_bytes(fresh_host)
            res_fresh = mgr.sync_host_to_active_slot()
            self.assertEqual(res_fresh["status"], "synced")
            tok_view = mgr.get_account("a")["sources"]["token"]
            self.assertEqual(tok_view["outcome"], "success")
            self.assertEqual(tok_view["freshness"], "fresh")

            # Scheduled renewal heals transient_error/rate_limited/unknown when slot token is valid
            for outcome in ("transient_error", "rate_limited", "unknown"):
                with mgr._exclusive_lock():
                    reg = mgr._load_registry_locked()
                    google_accounts._set_source_outcome(reg["accounts"]["a"], "token", outcome, now=time.time())
                    snapshot = google_accounts._account_lifecycle_snapshot(reg["accounts"]["a"])
                    mgr._save_registry_locked(reg)
                with mock.patch.object(mgr, "refresh_token_isolated", side_effect=AssertionError("unexpected ACP")):
                    r = mgr._renew_token_scheduled("a", snapshot)
                self.assertEqual(r["status"], "valid")
                view = mgr.get_account("a")["sources"]["token"]
                self.assertEqual(view["outcome"], "success", outcome)
                self.assertEqual(view["freshness"], "fresh", outcome)


if __name__ == "__main__":
    unittest.main()

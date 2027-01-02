"""Offline security regression tests for host-file uploads (stdlib only)."""
from __future__ import annotations

import asyncio
from dataclasses import FrozenInstanceError
import errno
import ipaddress
import os
import stat
import secrets
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode, urlunsplit

from browser_hub.upload_policy import (
    UploadError,
    UploadPolicy,
    UploadStagingManager,
    require_local_hub,
    scrub_upload_result,
    validate_upload_payload,
    validate_upload_request,
)


class UploadValidationTests(unittest.TestCase):
    def test_exact_targets_and_generation(self):
        for target in ("selector", "chooser_id", "trigger_selector"):
            request = {target: "target", "files": ["/allowed/file.txt"], "session_gen": 2}
            self.assertEqual(validate_upload_request(request), request)
        valid = {"selector": "input[type=file]", "files": ["/allowed/file.txt"], "session_gen": 1}
        invalid = [None, {}, {**valid, "extra": True}, {**valid, "chooser_id": "id"}]
        invalid += [{**valid, "session_gen": value} for value in (True, False, 0, -1, 1.0, "1", None)]
        invalid += [{**valid, "files": value} for value in ([], "file", [None], [1], [""], ["a\x00b"])]
        for request in invalid:
            with self.subTest(request=request), self.assertRaises(UploadError):
                validate_upload_request(request)

    def test_outer_metadata_is_validated_and_preserved(self):
        core = {"selector": "#upload", "files": ["/allowed/file"], "session_gen": 1}
        metadata = {"engine": "external_chromium", "profile": "demo", "owner_id": "team.bot",
                    "bot": "example_agent", "user_id": 123, "source": "external_harness", "timeout_ms": 30000}
        self.assertEqual(validate_upload_payload({**core, **metadata}), {**core, **metadata})
        for key, value in (("owner_id", "../root"), ("bot", "bot secret"), ("user_id", True),
                           ("source", "browser"), ("timeout_ms", 30001), ("timeout_ms", True),
                           ("profile", "../profile"), ("engine", "unknown"), ("unexpected", "x")):
            with self.subTest(key=key, value=value), self.assertRaises(UploadError):
                validate_upload_payload({**core, key: value})
        self.assertEqual(validate_upload_payload({**core, "engine": "chromium"})["engine"], "external_chromium")
        with self.assertRaises(UploadError):
            validate_upload_request({**core, **metadata})

    def test_only_css_selectors(self):
        for selector in ("--token", "xpath=//input", "text=Upload", "internal:role=button", "css:light=input",
                         "_react=Upload", "javascript:alert(1)",
                         "input; cat", "input\n", "input >> text=Upload", "$(cat file)", "input | sh"):
            with self.subTest(selector=selector), self.assertRaises(UploadError):
                validate_upload_request({"selector": selector, "files": ["/file"], "session_gen": 1})
        for selector in ("input[type=file]", "#upload", ".form > input[name='upload']", "input:not([disabled])"):
            self.assertEqual(validate_upload_request({"selector": selector, "files": ["/file"], "session_gen": 1})
                             ["selector"], selector)

    def test_loopback_only_without_dns(self):
        for url in ("http://127.0.0.1:18795", "https://[::1]:18795/"):
            require_local_hub(url)
        loopback = str(ipaddress.IPv4Address(bytes((127, 0, 0, 1))))
        documentation_ip = str(ipaddress.IPv4Address(bytes((192, 0, 2, 1))))
        username, password = secrets.token_hex(8), secrets.token_hex(8)
        credential_url = urlunsplit(("http", f"{username}:{password}@{loopback}:18795", "", "", ""))
        query_url = urlunsplit(("http", f"{loopback}:18795", "", urlencode({"token": secrets.token_hex(8)}), ""))
        spoof_url = urlunsplit(("http", f"{loopback}.example.invalid:18795", "", "", ""))
        remote_url = urlunsplit(("http", f"{documentation_ip}:18795", "", "", ""))
        for url in ("http://hub.example.invalid:18795", spoof_url, remote_url, credential_url,
                    query_url, "file:///etc/passwd", "http://localhost:18795/x",
                    "http://localhost:99999", "http://localhost", "http://localhost:18795", "http://127.2.3.4:18795"):
            with self.subTest(url=url), self.assertRaises(UploadError):
                require_local_hub(url)

    def test_scrub_recursive_and_safe_errors(self):
        data = {"nested": [{"token": "marker", "path": "/custom/real.secret", "basename": "private.odd"}],
                "message": "failed /custom/private.odd and report.pdf", "stderr": "private.odd",
                "password": "hidden", "count": 2}
        cleaned = repr(scrub_upload_result(data))
        for needle in ("marker", "/custom/real.secret", "private.odd", "report.pdf", "hidden"):
            self.assertNotIn(needle, cleaned)
        self.assertEqual(scrub_upload_result(data)["count"], 2)
        error = UploadError("UPLOAD_FAILED", "/custom/secret secret=hidden")
        self.assertEqual(str(error), "Upload failed")


class UploadEnvironmentTests(unittest.TestCase):
    def test_disabled_default_and_legacy_roots(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(UploadPolicy.from_env().roots, ())
        with mock.patch.dict(os.environ, {"AGY_LIVE_BROWSER_UPLOAD_ROOTS": "/one:/two"}, clear=True):
            self.assertEqual(UploadPolicy.from_env().roots, ("/one", "/two"))
        with mock.patch.dict(os.environ, {"AGY_LIVE_BROWSER_UPLOAD_ROOTS": "/one", "BROWSER_HUB_UPLOAD_ROOTS": ""},
                             clear=True):
            self.assertEqual(UploadPolicy.from_env().roots, ())

    def test_invalid_limits_finite_defaults_no_value_logging(self):
        for name, attr, default in (
            ("BROWSER_HUB_MAX_UPLOAD_FILES", "max_files", 10),
            ("AGY_LIVE_BROWSER_MAX_UPLOAD_MB", "max_file_bytes", 100 * 1024 * 1024),
            ("BROWSER_HUB_MAX_UPLOAD_TOTAL_MB", "max_total_bytes", 200 * 1024 * 1024),
        ):
            for raw in ("", "0", "010", "-1", "1.5", "true", "1e3", "9" * 50, "SECRET-MARKER"):
                with self.subTest(name=name, raw=raw), mock.patch.dict(os.environ, {name: raw}, clear=True):
                    with self.assertLogs("browser_hub.upload_policy", level="WARNING") as logs:
                        self.assertEqual(getattr(UploadPolicy.from_env(), attr), default)
                    self.assertNotIn("SECRET-MARKER", repr(logs.output))
        with mock.patch.dict(os.environ, {"BROWSER_HUB_MAX_UPLOAD_FILES": "50", "BROWSER_HUB_MAX_UPLOAD_MB": "1024",
                                         "BROWSER_HUB_MAX_UPLOAD_TOTAL_MB": "1024"}, clear=True):
            policy = UploadPolicy.from_env()
            self.assertEqual((policy.max_files, policy.max_file_bytes, policy.max_total_bytes),
                             (50, 1024 * 1024 * 1024, 1024 * 1024 * 1024))
        for name, attr, default in (
            ("BROWSER_HUB_MAX_UPLOAD_MB", "max_file_bytes", 100 * 1024 * 1024),
            ("BROWSER_HUB_MAX_UPLOAD_TOTAL_MB", "max_total_bytes", 200 * 1024 * 1024),
        ):
            with self.subTest(over_cap=name), mock.patch.dict(os.environ, {name: "1025"}, clear=True):
                with self.assertLogs("browser_hub.upload_policy", level="WARNING"):
                    self.assertEqual(getattr(UploadPolicy.from_env(), attr), default)

    def test_config_fallback_and_env_override_and_deny_merge(self):
        from browser_hub.config import BrowserHubConfig

        cfg = BrowserHubConfig(
            upload_roots=("/srv/uploads", "/srv/media"),
            max_upload_files=12,
            max_upload_mb=1024,
            max_upload_total_mb=1024,
            upload_deny_names=("cfg-deny",),
            upload_deny_paths=("/srv/uploads/private",),
        )
        with mock.patch.dict(os.environ, {"BROWSER_HUB_UPLOAD_DENY_NAMES": "env-deny"}, clear=True):
            policy = UploadPolicy.from_env(config=cfg)
        self.assertEqual(policy.roots, ("/srv/uploads", "/srv/media"))
        self.assertEqual(policy.max_files, 12)
        self.assertEqual(policy.max_file_bytes, 1024 * 1024 * 1024)
        self.assertEqual(policy.max_total_bytes, 1024 * 1024 * 1024)
        self.assertEqual(policy.deny_names, ("env-deny", "cfg-deny"))
        self.assertEqual(policy.deny_paths, ("/srv/uploads/private",))

        # Explicit empty env var (both primary and legacy) disables uploads even when config provides roots.
        for empty_key in ("BROWSER_HUB_UPLOAD_ROOTS", "AGY_LIVE_BROWSER_UPLOAD_ROOTS"):
            with self.subTest(empty_key=empty_key), mock.patch.dict(os.environ, {empty_key: ""}, clear=True):
                self.assertEqual(UploadPolicy.from_env(config=cfg).roots, ())

        # Invalid/empty env quotas fall back to safe finite defaults, NEVER to high config quotas (1024 MiB).
        for env_key, attr, safe_default in (
            ("BROWSER_HUB_MAX_UPLOAD_MB", "max_file_bytes", 100 * 1024 * 1024),
            ("AGY_LIVE_BROWSER_MAX_UPLOAD_MB", "max_file_bytes", 100 * 1024 * 1024),
            ("BROWSER_HUB_MAX_UPLOAD_TOTAL_MB", "max_total_bytes", 200 * 1024 * 1024),
            ("AGY_LIVE_BROWSER_MAX_UPLOAD_TOTAL_MB", "max_total_bytes", 200 * 1024 * 1024),
            ("BROWSER_HUB_MAX_UPLOAD_FILES", "max_files", 10),
        ):
            for bad_raw in ("", "010", "1025"):
                with self.subTest(env_key=env_key, bad_raw=bad_raw), mock.patch.dict(
                    os.environ, {env_key: bad_raw}, clear=True
                ):
                    with self.assertLogs("browser_hub.upload_policy", level="WARNING"):
                        pol = UploadPolicy.from_env(config=cfg)
                    self.assertEqual(getattr(pol, attr), safe_default)

        # Deny-lists are strictly monotonically additive: env roots or empty/non-empty env deny
        # can NEVER clear config.upload_deny_names / config.upload_deny_paths.
        for deny_env in (
            {"BROWSER_HUB_UPLOAD_ROOTS": "/srv/uploads"},
            {"BROWSER_HUB_UPLOAD_ROOTS": "/srv/uploads", "BROWSER_HUB_UPLOAD_DENY_NAMES": "", "BROWSER_HUB_UPLOAD_DENY_PATHS": ""},
            {"BROWSER_HUB_UPLOAD_ROOTS": "/srv/uploads", "BROWSER_HUB_UPLOAD_DENY_NAMES": "env-extra", "BROWSER_HUB_UPLOAD_DENY_PATHS": "/srv/uploads/env-blocked"},
        ):
            with self.subTest(deny_env=deny_env), mock.patch.dict(os.environ, deny_env, clear=True):
                pol = UploadPolicy.from_env(config=cfg)
                self.assertEqual(pol.roots, ("/srv/uploads",))
                self.assertIn("cfg-deny", pol.deny_names)
                self.assertIn("/srv/uploads/private", pol.deny_paths)
                for denied_target in ("/srv/uploads/cfg-deny/item.bin", "/srv/uploads/private/item.bin"):
                    with self.assertRaises(UploadError) as caught:
                        pol.validate_paths([denied_target])
                    self.assertEqual(caught.exception.code, "UPLOAD_PATH_DENIED")

        # Out-of-range config limits fall back to finite safe defaults.
        bad_lim_cfg = BrowserHubConfig(
            upload_roots=("/srv/uploads",),
            max_upload_mb=1025,
            max_upload_total_mb=2048,
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertLogs("browser_hub.upload_policy", level="WARNING"):
                policy = UploadPolicy.from_env(config=bad_lim_cfg)
        self.assertEqual(policy.max_file_bytes, 100 * 1024 * 1024)
        self.assertEqual(policy.max_total_bytes, 200 * 1024 * 1024)

        # Malformed config deny or root disables uploads without leaking values.
        bad_deny_cfg = BrowserHubConfig(
            upload_roots=("/srv/uploads",),
            upload_deny_names=("SECRET-DENY/../BAD",),
        )
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertLogs("browser_hub.upload_policy", level="WARNING") as logs:
                policy = UploadPolicy.from_env(config=bad_deny_cfg)
        self.assertEqual(policy.roots, ())
        self.assertNotIn("SECRET-DENY", repr(logs.output))

        bad_root_cfg = BrowserHubConfig(upload_roots=("relative/SECRET-ROOT",))
        with mock.patch.dict(os.environ, {}, clear=True):
            with self.assertLogs("browser_hub.upload_policy", level="WARNING") as logs:
                policy = UploadPolicy.from_env(config=bad_root_cfg)
        self.assertEqual(policy.roots, ())
        self.assertNotIn("SECRET-ROOT", repr(logs.output))

    def test_resident_limit_env_accepts_up_to_2048_mb(self):
        for mb in ("1280", "2048"):
            with self.subTest(mb=mb), mock.patch.dict(os.environ, {"BROWSER_HUB_MAX_UPLOAD_RESIDENT_MB": mb}, clear=True):
                mgr = UploadStagingManager.from_env(manager_name="res_test", auto_sweep=False, auto_reap=False)
                try:
                    self.assertEqual(mgr.max_resident_bytes, int(mb) * 1024 * 1024)
                finally:
                    mgr.close()
        with mock.patch.dict(os.environ, {"BROWSER_HUB_MAX_UPLOAD_RESIDENT_MB": "2049"}, clear=True):
            with self.assertLogs("browser_hub.upload_policy", level="WARNING"):
                mgr = UploadStagingManager.from_env(manager_name="res_test", auto_sweep=False, auto_reap=False)
                try:
                    self.assertIsNone(mgr.max_resident_bytes)
                finally:
                    mgr.close()


    def test_deny_env_sources_merge_and_empty_is_optional(self):
        env = {
            "BROWSER_HUB_UPLOAD_ROOTS": "/srv/uploads",
            "BROWSER_HUB_UPLOAD_DENY_NAMES": f"private,ACCOUNT{os.pathsep}opaque",
            "AGY_LIVE_BROWSER_UPLOAD_DENY_NAMES": "legacy-name",
            "BROWSER_HUB_UPLOAD_DENY_PATHS": f"/srv/opaque{os.pathsep}/opt/host-data",
            "AGY_LIVE_BROWSER_UPLOAD_DENY_PATHS": "/opt/legacy-data",
            "AGY_LIVE_BROWSER_PINNED_PROFILE": "pinned-acct-demo",
            "BROWSER_HUB_PINNED_PROFILE": "other-pinned-demo",
            "AGY_LIVE_BROWSER_PINNED_PROFILE_DIR": "/opt/pinned-data",
            "GOOGLE_PROFILE_DIR": "/opt/other-pinned-data",
        }
        with mock.patch.dict(os.environ, env, clear=True):
            policy = UploadPolicy.from_env()
        self.assertEqual(policy.roots, ("/srv/uploads",))
        self.assertEqual(policy.deny_names, ("private", "ACCOUNT", "opaque", "legacy-name",
                                             "pinned-acct-demo", "other-pinned-demo"))
        self.assertEqual(policy.deny_paths, ("/srv/opaque", "/opt/host-data", "/opt/legacy-data",
                                             "/opt/pinned-data", "/opt/other-pinned-data"))
        for key in env:
            if key == "BROWSER_HUB_UPLOAD_ROOTS":
                continue
            with self.subTest(key=key), mock.patch.dict(os.environ, {
                "BROWSER_HUB_UPLOAD_ROOTS": "/srv/uploads", key: "",
            }, clear=True):
                self.assertEqual(UploadPolicy.from_env().roots, ("/srv/uploads",))

    def test_any_malformed_deny_or_pinned_source_disables_without_value_logging(self):
        name_keys = ("BROWSER_HUB_UPLOAD_DENY_NAMES", "AGY_LIVE_BROWSER_UPLOAD_DENY_NAMES",
                     "AGY_LIVE_BROWSER_PINNED_PROFILE", "BROWSER_HUB_PINNED_PROFILE")
        path_keys = ("BROWSER_HUB_UPLOAD_DENY_PATHS", "AGY_LIVE_BROWSER_UPLOAD_DENY_PATHS",
                     "AGY_LIVE_BROWSER_PINNED_PROFILE_DIR", "GOOGLE_PROFILE_DIR")
        valid = {key: "valid-demo" for key in name_keys}
        valid.update({key: "/srv/valid-demo" for key in path_keys})
        valid["BROWSER_HUB_UPLOAD_ROOTS"] = "/"
        for key in (*name_keys, *path_keys):
            bad_values = (".", "..", "private-marker/../other", "bad\x00marker", "bad\nmarker")
            bad_values += (("/private-marker",) if key in name_keys else ("relative-marker", "/a//marker", "/a/./marker"))
            if "UPLOAD_DENY" in key:
                bad_values += (("private-marker,,other", "private-marker:" ) if key in name_keys
                               else ("/private-marker:", "/one::/private-marker"))
            for raw in bad_values:
                # A synthetic mapping exercises NUL rejection; the OS cannot store NUL env values.
                with self.subTest(key=key, raw=raw), mock.patch(
                    "browser_hub.upload_policy.os.environ", {**valid, key: raw},
                ):
                    with self.assertLogs("browser_hub.upload_policy", level="WARNING") as logs:
                        policy = UploadPolicy.from_env()
                    self.assertEqual(policy.roots, ())
                    self.assertEqual(logs.output, [
                        "WARNING:browser_hub.upload_policy:Invalid upload deny configuration; uploads disabled",
                    ])
                    with mock.patch("browser_hub.upload_policy.os.open") as opened:
                        with self.assertRaises(UploadError) as caught:
                            policy.preflight(["/srv/allowed.txt"])
                        self.assertEqual(caught.exception.code, "UPLOAD_DISABLED")
                        opened.assert_not_called()


class UploadFilesystemTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="upload-policy-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "original.txt"
        self.source.write_bytes(b"abc")
        self.policy = UploadPolicy((str(self.root),), max_files=2, max_file_bytes=4, max_total_bytes=6)

    def test_constructor_never_weakens_limits_or_roots(self):
        for kwargs in ({"roots": "bad"}, {"roots": ("relative",)}, {"max_files": True},
                       {"max_files": 51}, {"max_file_bytes": float("nan")}, {"max_file_bytes": 0},
                       {"max_file_bytes": 1025 * 1024 * 1024},
                       {"max_total_bytes": -1}, {"max_total_bytes": 1025 * 1024 * 1024}):
            with self.subTest(kwargs=kwargs), self.assertRaises(UploadError):
                UploadPolicy(**kwargs)
        ok_1024 = UploadPolicy(roots=(str(self.root),), max_file_bytes=1024 * 1024 * 1024,
                               max_total_bytes=1024 * 1024 * 1024)
        self.assertEqual(ok_1024.max_file_bytes, 1024 * 1024 * 1024)

    def test_deny_constructor_validation_and_immutable_copies(self):
        for field in ("deny_names", "deny_paths"):
            invalid = ["not-a-sequence", None, (None,), (42,), ("",), (".",), ("..",),
                       ("bad\x00marker",), ("bad\nmarker",)]
            invalid += [("bad/name",)] if field == "deny_names" else [("relative",), ("/a/../b",), ("/a//b",)]
            for value in invalid:
                with self.subTest(field=field, value=value), self.assertRaises(UploadError):
                    UploadPolicy(**{field: value})
        roots, names, paths = [str(self.root)], ["pinned-acct-demo"], [str(self.root / "opaque")]
        policy = UploadPolicy(roots=roots, deny_names=names, deny_paths=paths)
        roots.clear()
        names.clear()
        paths.clear()
        self.assertEqual(policy.roots, (str(self.root),))
        self.assertEqual(policy.deny_names, ("pinned-acct-demo",))
        self.assertEqual(policy.deny_paths, (str(self.root / "opaque"),))
        for field in ("roots", "deny_names", "deny_paths"):
            with self.assertRaises(FrozenInstanceError):
                setattr(policy, field, ())

    def test_dynamic_denials_precede_roots_and_all_filesystem_operations(self):
        directory = self.root / "pinned-acct-demo"
        directory.mkdir()
        source = directory / "secret.txt"
        source.write_bytes(b"synthetic private payload")
        for kwargs in ({"deny_names": (directory.name,)}, {"deny_paths": (str(directory),)}):
            policy = UploadPolicy(roots=("/", str(directory)), **kwargs)
            for method in ("validate_paths", "preflight", "snapshot"):
                with self.subTest(kwargs=kwargs, method=method), mock.patch(
                    "browser_hub.upload_policy.os.open",
                ) as opened, mock.patch("browser_hub.upload_policy.os.stat") as metadata, mock.patch(
                    "browser_hub.upload_policy.os.read",
                ) as read:
                    with self.assertRaises(UploadError) as caught:
                        if method == "snapshot":
                            with policy.snapshot([str(self.source), str(source)]):
                                self.fail("denied batch reached browser")
                        else:
                            getattr(policy, method)([str(self.source), str(source)])
                    self.assertEqual(caught.exception.code, "UPLOAD_PATH_DENIED")
                    opened.assert_not_called()
                    metadata.assert_not_called()
                    read.assert_not_called()

    def test_dynamic_matching_exact_components_and_descendants(self):
        directory = self.root / "pinned-acct-demo"
        names = UploadPolicy((str(self.root),), deny_names=(directory.name,))
        paths = UploadPolicy((str(self.root),), deny_paths=(str(directory),))
        for policy, denied in ((names, (directory, self.root / "PINNED-ACCT-DEMO", self.root / "nest" / directory.name)),
                               (paths, (directory, directory / "nested"))):
            for path in denied:
                for target in (path, path / "secret.txt"):
                    with self.subTest(target=target), self.assertRaises(UploadError) as caught:
                        policy.validate_paths([str(target)])
                    self.assertEqual(caught.exception.code, "UPLOAD_PATH_DENIED")
            for name in ("pinned-acct-demo-public", "prefix-pinned-acct-demo"):
                sibling = self.root / name
                sibling.mkdir(exist_ok=True)
                allowed = sibling / "ok.mp4"
                allowed.write_bytes(b"abc")
                self.assertEqual(policy.preflight([str(allowed)])["count"], 1)
        # Absolute path matching is case-sensitive and anchored, not substring-based.
        paths.validate_paths([str(self.root / "PINNED-ACCT-DEMO" / "ok.mp4")])
        UploadPolicy(("/",), deny_paths=(str(directory),)).validate_paths([
            "/other" + str(directory) + "/ok.mp4",
        ])

    def test_ancestor_swapped_after_preflight_rejected_before_read(self):
        nested = self.root / "nested"
        nested.mkdir()
        child = nested / "child.txt"
        child.write_bytes(b"abc")
        policy = UploadPolicy((str(self.root),))
        original = policy._recheck_paths

        def swap(opened):
            nested.rename(self.root / "moved")
            nested.symlink_to(self.root / "moved", target_is_directory=True)
            original(opened)

        with mock.patch.object(UploadPolicy, "_recheck_paths", side_effect=swap):
            with mock.patch("browser_hub.upload_policy.os.read") as read:
                with self.assertRaises(UploadError):
                    with policy.snapshot([str(child)]):
                        self.fail("ancestor swap reached browser")
                read.assert_not_called()

    def test_disabled_and_lexical_reject_before_any_open(self):
        with self.assertRaises(UploadError):
            UploadPolicy().preflight([str(self.source)])
        invalid = ["relative.txt", str(self.root) + "/../other", str(self.root) + "-sibling/file",
                   str(self.root / ".ssh" / "key"), str(self.root / ".config" / "file"),
                   str(self.root / ".env.production"), str(self.root / "bots.json"),
                   str(self.root / "camoufox-profiles" / "file"), str(self.root / "chromium-profiles" / "file"),
                   str(self.root / "profiles" / "example-profile" / "file"), str(self.root / ".vault-token"),
                   "/proc/self/status", "/sys/kernel/file", "/etc/hosts"]
        broad = UploadPolicy(("/",))
        for path in invalid:
            policy = self.policy if "sibling" in path or "../" in path else broad
            with self.subTest(path=path), mock.patch("browser_hub.upload_policy.os.open") as opened:
                with self.assertRaises(UploadError):
                    policy.preflight([str(self.source), path])
                opened.assert_not_called()

    def test_validate_paths_has_no_filesystem_operations(self):
        with mock.patch("browser_hub.upload_policy.os.open") as opened:
            with mock.patch("browser_hub.upload_policy.os.stat") as metadata:
                with mock.patch("browser_hub.upload_policy.os.read") as read:
                    self.policy.validate_paths([str(self.source)])
                    self.policy.validate_paths([str(self.root / "not-yet-existing")])
                    with self.assertRaises(UploadError):
                        self.policy.validate_paths([str(self.root / ".env")])
                    opened.assert_not_called()
                    metadata.assert_not_called()
                    read.assert_not_called()

    def test_preflight_no_reads_and_snapshot_modes_cleanup(self):
        with mock.patch("browser_hub.upload_policy.os.read") as read:
            self.assertEqual(self.policy.preflight([str(self.source)]), {"count": 1, "total_bytes": 3})
            read.assert_not_called()
        with self.policy.snapshot([str(self.source)]) as paths:
            self.assertEqual(Path(paths[0]).name, "upload-1.txt")
            self.assertNotIn("original", paths[0])
            self.assertEqual(stat.S_IMODE(os.stat(Path(paths[0]).parent).st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(os.stat(paths[0]).st_mode), 0o400)
            self.assertEqual(Path(paths[0]).read_bytes(), b"abc")
            directory = Path(paths[0]).parent
        self.assertFalse(directory.exists())

    def test_cleanup_on_browser_failure_and_cancellation(self):
        for error in (RuntimeError("browser"), asyncio.CancelledError()):
            directory = None
            with self.assertRaises(type(error)):
                with self.policy.snapshot([str(self.source)]) as paths:
                    directory = Path(paths[0]).parent
                    raise error
            self.assertFalse(directory.exists())

    def test_all_sources_checked_before_any_content_read(self):
        empty = self.root / "empty"
        empty.touch()
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        directory = self.root / "directory"
        directory.mkdir()
        link = self.root / "link"
        link.symlink_to(self.source)
        ancestor = self.root / "ancestor"
        ancestor.symlink_to(self.root, target_is_directory=True)
        large = self.root / "large"
        large.write_bytes(b"12345")
        for bad in (empty, fifo, directory, link, ancestor / self.source.name, large, self.root / "missing"):
            with self.subTest(bad=bad), mock.patch("browser_hub.upload_policy.os.read") as read:
                with self.assertRaises(UploadError):
                    with self.policy.snapshot([str(self.source), str(bad)]):
                        self.fail("rejected batch reached browser")
                read.assert_not_called()

    def test_limits_exact_and_count(self):
        second = self.root / "second.pdf"
        second.write_bytes(b"def")
        with self.policy.snapshot([str(self.source), str(second)]) as paths:
            self.assertEqual(len(paths), 2)
        with mock.patch("browser_hub.upload_policy.os.read") as read:
            for files in ([str(self.source)] * 3, [str(second)] * 2 + [str(self.source)]):
                with self.assertRaises(UploadError):
                    with self.policy.snapshot(files):
                        self.fail("too many files")
            read.assert_not_called()
        second.write_bytes(b"defg")
        with self.assertRaises(UploadError) as caught:
            self.policy.preflight([str(self.source), str(second)])
        self.assertEqual(caught.exception.code, "UPLOAD_LIMIT_EXCEEDED")
        self.source.write_bytes(b"abcd")
        with self.policy.snapshot([str(self.source)]) as paths:
            self.assertEqual(Path(paths[0]).read_bytes(), b"abcd")

    def test_open_flags_all_components(self):
        real_open = os.open
        calls = []

        def tracking(path, flags, *args, **kwargs):
            calls.append((path, flags))
            return real_open(path, flags, *args, **kwargs)

        with mock.patch("browser_hub.upload_policy.os.open", side_effect=tracking):
            self.policy.preflight([str(self.source)])
        for _, flags in calls:
            self.assertTrue(flags & os.O_NOFOLLOW)
            self.assertTrue(flags & os.O_NONBLOCK)
        self.assertEqual(calls[0][0], "/")
        self.assertEqual(calls[-1][0], self.source.name)

    def test_growth_and_replacement_never_reach_browser(self):
        real_read = os.read
        mutated = False

        def grow(fd, count):
            nonlocal mutated
            if not mutated:
                self.source.write_bytes(b"1234567")
                mutated = True
            return real_read(fd, count)

        with mock.patch("browser_hub.upload_policy.os.read", side_effect=grow):
            with self.assertRaises(UploadError):
                with self.policy.snapshot([str(self.source)]):
                    self.fail("growing source reached browser")

    def test_retained_fd_survives_path_swap(self):
        real_read = os.read
        swapped = False

        def swap(fd, count):
            nonlocal swapped
            if not swapped:
                old = self.root / "old"
                self.source.rename(old)
                self.source.write_bytes(b"bad")
                swapped = True
            return real_read(fd, count)

        # Renaming changes ctime: conservative identity recheck rejects it rather than
        # handing mutable source paths to the browser.
        with mock.patch("browser_hub.upload_policy.os.read", side_effect=swap):
            with self.assertRaises(UploadError):
                with self.policy.snapshot([str(self.source)]):
                    self.fail("changed source reached browser")


class UploadStagingLeaseAndQuotaTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="upload-staging-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src_dir = self.root / "sources"
        self.src_dir.mkdir()
        self.stage_dir = self.root / "staging"
        self.file_a = self.src_dir / "a.mp4"
        self.file_b = self.src_dir / "b.mp4"
        self.file_a.write_bytes(b"A" * 6)
        self.file_b.write_bytes(b"B" * 6)
        self.policy = UploadPolicy((str(self.src_dir),), max_files=4, max_file_bytes=20, max_total_bytes=8)

    def test_c4_cross_lease_global_byte_and_count_quotas_and_no_eviction(self):
        mgr = UploadStagingManager(staging_root=str(self.stage_dir), manager_name="quota_test", auto_reap=False)
        self.addCleanup(mgr.close)
        # Default global resident bytes = min(1280 MiB, 2 * max_total_bytes) = 16 bytes
        lease1 = self.policy.acquire_lease([str(self.file_a)], manager=mgr, scope=("s", 1, 10))
        lease1.commit()
        lease2 = self.policy.acquire_lease([str(self.file_b)], manager=mgr, scope=("s", 1, 11))
        lease2.commit()
        self.assertEqual(mgr.stats()["active_leases"], 2)
        self.assertEqual(mgr.stats()["reserved_bytes"], 12)

        # Exceeding resident byte limit rejects BEFORE reading source and never evicts active leases
        with mock.patch("browser_hub.upload_policy.os.read") as read_mock:
            with self.assertRaises(UploadError) as caught:
                self.policy.acquire_lease([str(self.file_a)], manager=mgr, scope=("s", 1, 12))
            self.assertEqual(caught.exception.code, "UPLOAD_LIMIT_EXCEEDED")
            read_mock.assert_not_called()
        self.assertTrue(Path(lease1.paths[0]).is_file())
        self.assertTrue(Path(lease2.paths[0]).is_file())

        # Duplicate revoke is idempotent (subtracts once)
        lease1.revoke()
        lease1.revoke()
        self.assertEqual(mgr.stats()["active_leases"], 1)
        self.assertEqual(mgr.stats()["reserved_bytes"], 6)

        # Count cap enforcement (max_active_leases=2)
        mgr_cnt = UploadStagingManager(
            staging_root=str(self.root / "stage_cnt"),
            manager_name="cnt_test",
            max_resident_bytes=1024,
            max_active_leases=2,
            auto_reap=False,
        )
        self.addCleanup(mgr_cnt.close)
        c1 = self.policy.acquire_lease([str(self.file_a)], manager=mgr_cnt)
        c1.commit()
        c2 = self.policy.acquire_lease([str(self.file_b)], manager=mgr_cnt)
        c2.commit()
        with mock.patch("browser_hub.upload_policy.os.read") as read_mock:
            with self.assertRaises(UploadError) as caught:
                self.policy.acquire_lease([str(self.file_a)], manager=mgr_cnt)
            self.assertEqual(caught.exception.code, "UPLOAD_LIMIT_EXCEEDED")
            read_mock.assert_not_called()

    def test_c4_quota_rollback_on_copy_error_and_no_early_release_while_on_disk(self):
        import threading

        mgr = UploadStagingManager(staging_root=str(self.stage_dir), manager_name="rollback_test", auto_reap=False)
        self.addCleanup(mgr.close)
        with mock.patch("browser_hub.upload_policy.os.read", side_effect=OSError("io boom")):
            with self.assertRaises(UploadError):
                self.policy.acquire_lease([str(self.file_a)], manager=mgr)
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)

        lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr)
        lease.commit()
        entered = threading.Event()
        allow_finish = threading.Event()
        real_cleanup = mgr._release_lease_obj

        from browser_hub import upload_policy as up_mod
        orig_safe_cleanup = up_mod._safe_cleanup_lease_dir

        def slow_cleanup(root_path, root_id, dir_name):
            entered.set()
            allow_finish.wait(timeout=2.0)
            return orig_safe_cleanup(root_path, root_id, dir_name)

        with mock.patch("browser_hub.upload_policy._safe_cleanup_lease_dir", side_effect=slow_cleanup):
            t1 = threading.Thread(target=lease.revoke)
            t1.start()
            self.assertTrue(entered.wait(timeout=2.0))
            # While files are still on disk, quota MUST NOT be freed early!
            self.assertEqual(mgr.stats()["reserved_bytes"], 6)
            self.assertEqual(mgr.stats()["active_leases"], 1)
            allow_finish.set()
            t1.join(timeout=2.0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)
        self.assertEqual(mgr.stats()["active_leases"], 0)
        del real_cleanup

    def test_c3_c4_ttl_active_reaper_and_hard_cap(self):
        import time

        for bad_ttl in (0, -1, True, 7201):
            with self.subTest(bad_ttl=bad_ttl), self.assertRaises(UploadError):
                UploadStagingManager(staging_root=str(self.stage_dir), ttl_seconds=bad_ttl)
        mgr = UploadStagingManager(
            staging_root=str(self.stage_dir),
            manager_name="ttl_test",
            ttl_seconds=0.08,
            auto_reap=True,
        )
        self.addCleanup(mgr.close)
        lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr)
        lease.commit()
        staged_path = Path(lease.paths[0])
        self.assertTrue(staged_path.is_file())
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            stats = mgr.stats()
            if (
                not staged_path.exists()
                and stats["active_leases"] == 0
                and stats["reserved_bytes"] == 0
            ):
                break
            time.sleep(0.02)
        self.assertFalse(staged_path.exists())
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)

    def test_c5_private_staging_root_symlink_uid_mode_and_nofollow_cleanup(self):
        # 1. Symlink staging root rejected
        target_dir = self.root / "real_target"
        target_dir.mkdir()
        sym_root = self.root / "sym_stage"
        sym_root.symlink_to(target_dir, target_is_directory=True)
        mgr_sym = UploadStagingManager(staging_root=str(sym_root), auto_sweep=False, auto_reap=False)
        self.addCleanup(mgr_sym.close)
        with self.assertRaises(UploadError):
            self.policy.acquire_lease([str(self.file_a)], manager=mgr_sym)

        # 2. Permissive existing root (0755) rejected
        perm_root = self.root / "perm_stage"
        perm_root.mkdir(mode=0o755)
        os.chmod(perm_root, 0o755)
        mgr_perm = UploadStagingManager(staging_root=str(perm_root), auto_sweep=False, auto_reap=False)
        self.addCleanup(mgr_perm.close)
        with self.assertRaises(UploadError):
            self.policy.acquire_lease([str(self.file_a)], manager=mgr_perm)

        # 3. Foreign UID rejected
        uid_root = self.root / "uid_stage"
        uid_root.mkdir(mode=0o700)
        mgr_uid = UploadStagingManager(staging_root=str(uid_root), auto_sweep=False, auto_reap=False)
        self.addCleanup(mgr_uid.close)
        real_fstat = os.fstat

        def fake_fstat(fd):
            res = real_fstat(fd)
            if stat.S_ISDIR(res.st_mode):
                return os.stat_result((res.st_mode, res.st_ino, res.st_dev, res.st_nlink, os.getuid() + 999,
                                       res.st_gid, res.st_size, res.st_atime, res.st_mtime, res.st_ctime))
            return res

        with mock.patch("browser_hub.upload_policy.os.fstat", side_effect=fake_fstat):
            with self.assertRaises(UploadError):
                self.policy.acquire_lease([str(self.file_a)], manager=mgr_uid)

        # 4. Read-only 0400 snapshot and no-follow cleanup when subdir is swapped to symlink
        mgr_ok = UploadStagingManager(staging_root=str(self.stage_dir), auto_sweep=False, auto_reap=False)
        self.addCleanup(mgr_ok.close)
        lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr_ok)
        lease.commit()
        staged_file = Path(lease.paths[0])
        self.assertEqual(stat.S_IMODE(os.stat(staged_file).st_mode), 0o400)
        self.assertEqual(stat.S_IMODE(os.stat(staged_file.parent).st_mode), 0o700)

        # Swap lease dir with symlink pointing to an external directory containing a file
        outside = self.root / "outside_victim"
        outside.mkdir()
        victim_file = outside / "keep.txt"
        victim_file.write_bytes(b"do-not-delete")
        # Remove real dir and replace with symlink
        os.chmod(staged_file, 0o600)
        staged_file.unlink()
        os.chmod(staged_file.parent / ".lease.meta", 0o600)
        (staged_file.parent / ".lease.meta").unlink()
        staged_file.parent.rmdir()
        staged_file.parent.symlink_to(outside, target_is_directory=True)
        lease.revoke()
        self.assertTrue(victim_file.is_file())
        self.assertEqual(victim_file.read_bytes(), b"do-not-delete")

    def test_c5_crash_recovery_orphan_sweep_preserves_live_forged_and_other_manager(self):
        # Live sibling instance
        mgr_live = UploadStagingManager(
            staging_root=str(self.stage_dir), manager_name="hub_mgr", auto_sweep=True, auto_reap=False
        )
        self.addCleanup(mgr_live.close)
        live_lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr_live)
        live_lease.commit()

        # Different manager name sharing root
        mgr_other = UploadStagingManager(
            staging_root=str(self.stage_dir), manager_name="other_mgr", auto_sweep=False, auto_reap=False
        )
        self.addCleanup(mgr_other.close)
        other_lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr_other)
        other_lease.commit()

        # Simulate crashed instance (lock fd closed without revoke/close)
        mgr_dead = UploadStagingManager(
            staging_root=str(self.stage_dir), manager_name="hub_mgr", auto_sweep=False, auto_reap=False
        )
        dead_lease = self.policy.acquire_lease([str(self.file_b)], manager=mgr_dead)
        dead_lease.commit()
        dead_dir = Path(dead_lease.paths[0]).parent
        dead_lock_name = mgr_dead._inst_lock_name
        # Close lock FD to simulate process crash without cleanup
        os.close(mgr_dead._inst_lock_fd)
        mgr_dead._inst_lock_fd = None

        # Forged prefix directories inside staging_root
        forged_a = self.stage_dir / "lease-forgedforged0001-deadbeefdeadbeef"
        forged_b = self.stage_dir / "browser-upload-forged"
        forged_a.mkdir(mode=0o700)
        (forged_a / "keep.txt").write_bytes(b"forged")
        forged_b.mkdir(mode=0o700)

        # New instance sweeps orphans on startup
        mgr_new = UploadStagingManager(
            staging_root=str(self.stage_dir), manager_name="hub_mgr", auto_sweep=True, auto_reap=False
        )
        self.addCleanup(mgr_new.close)

        # Dead orphan cleaned up, live/other/forged preserved!
        self.assertFalse(dead_dir.exists())
        self.assertFalse((self.stage_dir / dead_lock_name).exists())
        self.assertTrue(Path(live_lease.paths[0]).is_file())
        self.assertTrue(Path(other_lease.paths[0]).is_file())
        self.assertTrue((forged_a / "keep.txt").is_file())
        self.assertTrue(forged_b.is_dir())

    def test_b1_cleanup_failure_retains_quota_retries_and_preserves_lock_for_sweep(self):
        # 1. unlink EACCES: retains lease & reserved_bytes, rejects over-cap acquire, recovers on retry
        mgr = UploadStagingManager(
            staging_root=str(self.stage_dir),
            manager_name="b1_unlink",
            max_resident_bytes=6,
            max_active_leases=1,
            auto_sweep=False,
            auto_reap=False,
            register_atexit=False,
        )
        self.addCleanup(mgr.close)
        lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr)
        lease.commit()
        staged_file = Path(lease.paths[0])
        real_unlink = os.unlink

        def fail_upload_unlink(name, *args, **kwargs):
            if str(name).startswith("upload-"):
                raise PermissionError(errno.EACCES, "test-only unlink failure")
            return real_unlink(name, *args, **kwargs)

        with mock.patch("browser_hub.upload_policy.os.unlink", side_effect=fail_upload_unlink):
            self.assertFalse(mgr.revoke_lease(lease.lease_id))
            self.assertFalse(lease.released)
            self.assertFalse(lease.releasing)
            self.assertTrue(lease.cleanup_pending)
            self.assertTrue(staged_file.is_file())
            self.assertEqual(mgr.stats()["active_leases"], 1)
            self.assertEqual(mgr.stats()["cleanup_pending_leases"], 1)
            self.assertEqual(mgr.stats()["reserved_bytes"], 6)
            with self.assertRaises(UploadError) as caught:
                self.policy.acquire_lease([str(self.file_b)], manager=mgr)
            self.assertEqual(caught.exception.code, "UPLOAD_LIMIT_EXCEEDED")

        # Once unlink failure clears, retry via revoke() cleans disk & zeroes accounting idempotently
        self.assertTrue(mgr.revoke_lease(lease.lease_id))
        self.assertFalse(mgr.revoke_lease(lease.lease_id))
        self.assertTrue(lease.released)
        self.assertFalse(lease.cleanup_pending)
        self.assertFalse(staged_file.exists())
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["cleanup_pending_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)

        # 2. rmdir failure & root validation failure retain quota, then prune_expired() recovers
        lease2 = self.policy.acquire_lease([str(self.file_a)], manager=mgr)
        lease2.commit()
        with mock.patch("browser_hub.upload_policy.os.rmdir", side_effect=PermissionError(errno.EACCES, "rmdir fail")):
            self.assertFalse(mgr.revoke_lease(lease2.lease_id))
        self.assertEqual(mgr.stats()["active_leases"], 1)
        self.assertEqual(mgr.stats()["reserved_bytes"], 6)
        self.assertTrue(lease2.cleanup_pending)
        self.assertEqual(mgr.prune_expired(), 1)
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)

        lease3 = self.policy.acquire_lease([str(self.file_b)], manager=mgr)
        lease3.commit()
        from browser_hub import upload_policy as up_mod
        real_open_dir = up_mod._open_dir_nofollow

        def fail_root_open(path, *, create=False, expected_identity=None):
            if path == str(self.stage_dir) and not create:
                raise UploadError("UPLOAD_FAILED")
            return real_open_dir(path, create=create, expected_identity=expected_identity)

        with mock.patch("browser_hub.upload_policy._open_dir_nofollow", side_effect=fail_root_open):
            self.assertFalse(mgr.revoke_lease(lease3.lease_id))
        self.assertEqual(mgr.stats()["active_leases"], 1)
        self.assertEqual(mgr.stats()["reserved_bytes"], 6)
        self.assertTrue(lease3.cleanup_pending)
        self.assertTrue(mgr.revoke_lease(lease3.lease_id))
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)

        # 3. close() preserves instance lock file when leftover leases remain; new instance sweeps & cleans
        mgr_stuck = UploadStagingManager(
            staging_root=str(self.root / "stage_stuck"),
            manager_name="b1_sweep",
            max_resident_bytes=6,
            max_active_leases=1,
            auto_sweep=False,
            auto_reap=False,
            register_atexit=False,
        )
        stuck_lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr_stuck)
        stuck_lease.commit()
        stuck_dir = Path(stuck_lease.paths[0]).parent
        lock_file = Path(mgr_stuck.staging_root) / mgr_stuck._inst_lock_name
        with mock.patch("browser_hub.upload_policy.os.unlink", side_effect=fail_upload_unlink):
            mgr_stuck.close()
        self.assertIsNone(mgr_stuck._inst_lock_fd)
        self.assertEqual(mgr_stuck.stats()["active_leases"], 1)
        self.assertEqual(mgr_stuck.stats()["reserved_bytes"], 6)
        self.assertTrue(stuck_dir.is_dir())
        self.assertTrue(lock_file.is_file())

        sweeper = UploadStagingManager(
            staging_root=str(self.root / "stage_stuck"),
            manager_name="b1_sweep",
            auto_sweep=False,
            auto_reap=False,
            register_atexit=False,
        )
        self.addCleanup(sweeper.close)
        self.assertEqual(sweeper.sweep_orphans(), 1)
        self.assertFalse(stuck_dir.exists())
        self.assertFalse(lock_file.exists())

        # 4. auto_reap=True bounded retry recovers once transient error clears
        mgr_reap = UploadStagingManager(
            staging_root=str(self.root / "stage_reap"),
            manager_name="b1_reap",
            ttl_seconds=60.0,
            auto_sweep=False,
            auto_reap=True,
            register_atexit=False,
        )
        self.addCleanup(mgr_reap.close)
        reap_lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr_reap)
        reap_lease.commit()
        with mock.patch("browser_hub.upload_policy.os.unlink", side_effect=fail_upload_unlink):
            self.assertFalse(mgr_reap.revoke_lease(reap_lease.lease_id))
        self.assertTrue(reap_lease.cleanup_pending)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and mgr_reap.stats()["active_leases"] > 0:
            time.sleep(0.02)
        self.assertEqual(mgr_reap.stats()["active_leases"], 0)
        self.assertEqual(mgr_reap.stats()["reserved_bytes"], 0)

    def test_b2_concurrent_revoke_and_ttl_interleaving_under_auto_reap(self):
        from browser_hub import upload_policy as up_mod

        # 1. Dual-lease concurrent revoke with auto_reap=True
        mgr = UploadStagingManager(
            staging_root=str(self.stage_dir),
            manager_name="b2_concurrent",
            auto_sweep=False,
            auto_reap=True,
            register_atexit=False,
        )
        self.addCleanup(mgr.close)
        lease_a = self.policy.acquire_lease([str(self.file_a)], manager=mgr)
        lease_b = self.policy.acquire_lease([str(self.file_b)], manager=mgr)
        lease_a.commit()
        lease_b.commit()

        entered = threading.Event()
        resume = threading.Event()
        real_cleanup = up_mod._safe_cleanup_lease_dir
        errors: list[BaseException] = []

        def paused_cleanup(root_path, root_id, dir_name):
            if dir_name == lease_a.dir_name:
                entered.set()
                if not resume.wait(timeout=3.0):
                    raise RuntimeError("cleanup fixture timeout")
            return real_cleanup(root_path, root_id, dir_name)

        def do_revoke(lease_obj):
            try:
                lease_obj.revoke()
            except BaseException as exc:
                errors.append(exc)

        with mock.patch("browser_hub.upload_policy._safe_cleanup_lease_dir", side_effect=paused_cleanup):
            t_a = threading.Thread(target=do_revoke, args=(lease_a,))
            t_a.start()
            self.assertTrue(entered.wait(timeout=3.0))
            do_revoke(lease_b)
            resume.set()
            t_a.join(timeout=3.0)

        self.assertEqual(errors, [])
        self.assertFalse(t_a.is_alive())
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)
        self.assertIsNone(mgr._reap_timer)

        # 2. TTL reaper + concurrent revoke interleaving under auto_reap=True
        mgr_ttl = UploadStagingManager(
            staging_root=str(self.root / "stage_b2_ttl"),
            manager_name="b2_ttl_race",
            ttl_seconds=60.0,
            auto_sweep=False,
            auto_reap=True,
            register_atexit=False,
        )
        self.addCleanup(mgr_ttl.close)
        reap_entered = threading.Event()
        reap_resume = threading.Event()
        ttl_errors: list[BaseException] = []
        orig_prune = mgr_ttl.prune_expired

        def checked_prune():
            try:
                return orig_prune()
            except BaseException as exc:
                ttl_errors.append(exc)
                raise

        with mock.patch.object(mgr_ttl, "prune_expired", side_effect=checked_prune):
            short_lease = self.policy.acquire_lease([str(self.file_a)], manager=mgr_ttl, ttl_seconds=0.05)
            long_lease = self.policy.acquire_lease([str(self.file_b)], manager=mgr_ttl, ttl_seconds=60.0)
            short_lease.commit()
            long_lease.commit()

            def paused_short_cleanup(root_path, root_id, dir_name):
                if dir_name == short_lease.dir_name:
                    reap_entered.set()
                    if not reap_resume.wait(timeout=3.0):
                        raise RuntimeError("reap fixture timeout")
                return real_cleanup(root_path, root_id, dir_name)

            with mock.patch("browser_hub.upload_policy._safe_cleanup_lease_dir", side_effect=paused_short_cleanup):
                self.assertTrue(reap_entered.wait(timeout=3.0))
                try:
                    long_lease.revoke()
                except BaseException as exc:
                    ttl_errors.append(exc)
                reap_resume.set()
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline and mgr_ttl.stats()["active_leases"] > 0:
                    time.sleep(0.02)

        self.assertEqual(ttl_errors, [])
        self.assertEqual(mgr_ttl.stats()["active_leases"], 0)
        self.assertEqual(mgr_ttl.stats()["reserved_bytes"], 0)


if __name__ == "__main__":
    unittest.main()

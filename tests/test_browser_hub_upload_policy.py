"""Offline security regression tests for host-file uploads (stdlib only)."""
from __future__ import annotations

import asyncio
from dataclasses import FrozenInstanceError
import ipaddress
import os
import stat
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import urlencode, urlunsplit

from browser_hub.upload_policy import (
    UploadError,
    UploadPolicy,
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
        with mock.patch.dict(os.environ, {"BROWSER_HUB_MAX_UPLOAD_FILES": "50", "BROWSER_HUB_MAX_UPLOAD_MB": "500",
                                         "BROWSER_HUB_MAX_UPLOAD_TOTAL_MB": "500"}, clear=True):
            policy = UploadPolicy.from_env()
            self.assertEqual((policy.max_files, policy.max_file_bytes, policy.max_total_bytes),
                             (50, 500 * 1024 * 1024, 500 * 1024 * 1024))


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
                       {"max_total_bytes": -1}, {"max_total_bytes": 501 * 1024 * 1024}):
            with self.subTest(kwargs=kwargs), self.assertRaises(UploadError):
                UploadPolicy(**kwargs)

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
            self.assertEqual(stat.S_IMODE(os.stat(paths[0]).st_mode), 0o600)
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


if __name__ == "__main__":
    unittest.main()

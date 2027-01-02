#!/usr/bin/env python3
"""End-to-end config.json loading & fail-closed upload policy tests (UP1, stdlib only)."""
from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from browser_hub.config import ConfigSecurityError, load_config  # noqa: E402
from browser_hub.upload_policy import UploadError, UploadPolicy  # noqa: E402


def _write_cfg(path: Path, data: object, mode: int = 0o600) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    os.chmod(path, mode)
    return path


class BrowserHubConfigEndToEndTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="bh-cfg-e2e-")
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.home = self.root / "home"
        self.home.mkdir(mode=0o700)

    def _env_for(self, cfg_path: Path) -> dict[str, str]:
        return {"HOME": str(self.home), "BROWSER_HUB_CONFIG_FILE": str(cfg_path)}

    def test_up1_symlink_and_non_0600_config_json_raise_config_security_error(self) -> None:
        # 1. Non-0600 (0644) config.json rejected with ConfigSecurityError
        cfg_0644 = _write_cfg(self.root / "perm0644.json", {"upload_roots": ["/srv/uploads"]}, mode=0o644)
        with self.assertRaises(ConfigSecurityError):
            load_config(self._env_for(cfg_0644))

        # 2. Group-readable (0640) config.json rejected with ConfigSecurityError
        cfg_0640 = _write_cfg(self.root / "perm0640.json", {"upload_roots": ["/srv/uploads"]}, mode=0o640)
        with self.assertRaises(ConfigSecurityError):
            load_config(self._env_for(cfg_0640))

        # 3. Direct symlink config.json rejected with ConfigSecurityError
        real_cfg = _write_cfg(self.root / "real.json", {"upload_roots": ["/srv/uploads"]}, mode=0o600)
        sym_cfg = self.root / "link.json"
        sym_cfg.symlink_to(real_cfg)
        with self.assertRaises(ConfigSecurityError):
            load_config(self._env_for(sym_cfg))

        # 4. Symlink ancestor directory rejected with ConfigSecurityError
        real_dir = self.root / "real_dir"
        real_dir.mkdir(mode=0o700)
        _write_cfg(real_dir / "config.json", {"upload_roots": ["/srv/uploads"]}, mode=0o600)
        sym_dir = self.root / "sym_dir"
        sym_dir.symlink_to(real_dir)
        with self.assertRaises(ConfigSecurityError):
            load_config(self._env_for(sym_dir / "config.json"))

    def test_up1_upload_int_fields_reject_bool_str_and_float(self) -> None:
        for key in ("max_upload_mb", "max_upload_files", "max_upload_total_mb"):
            for bad_val in (True, False, "1024", "10", 10.5, 10.0, [10], {"v": 10}):
                with self.subTest(key=key, bad_val=bad_val):
                    cfg_path = _write_cfg(self.root / f"bad_{key}.json", {key: bad_val}, mode=0o600)
                    with self.assertRaises(ValueError):
                        load_config(self._env_for(cfg_path))

    def test_up1_upload_str_list_fields_reject_non_string_items(self) -> None:
        for key in ("upload_roots", "upload_deny_names", "upload_deny_paths"):
            for bad_val in ([123], [True], [None], ["/srv/ok", 42], [{"path": "/srv/a"}], 123, True, {"a": 1}):
                with self.subTest(key=key, bad_val=bad_val):
                    cfg_path = _write_cfg(self.root / f"bad_list_{key}.json", {key: bad_val}, mode=0o600)
                    with self.assertRaises(ValueError):
                        load_config(self._env_for(cfg_path))

    def test_up1_empty_segment_or_relative_paths_in_config_json_fail_closed_no_leak(self) -> None:
        # Strings with empty segments or relative paths load into BrowserHubConfig and fail-closed
        # in UploadPolicy.from_env(config=cfg) with roots == () and zero plaintext leakage in logs.
        cases = (
            ({"upload_roots": "/srv/SECRET_ROOT_A:"}, "SECRET_ROOT_A"),
            ({"upload_roots": ":/srv/SECRET_ROOT_B"}, "SECRET_ROOT_B"),
            ({"upload_roots": "/srv/SECRET_ROOT_C::/srv/other"}, "SECRET_ROOT_C"),
            ({"upload_roots": "relative/SECRET_REL_ROOT"}, "SECRET_REL_ROOT"),
            ({"upload_roots": ["/srv/ok", "relative/SECRET_LIST_REL"]}, "SECRET_LIST_REL"),
            ({"upload_roots": ["/srv/ok"], "upload_deny_names": "SECRET_DENY_A,"}, "SECRET_DENY_A"),
            ({"upload_roots": ["/srv/ok"], "upload_deny_names": "SECRET_DENY_B:"}, "SECRET_DENY_B"),
            ({"upload_roots": ["/srv/ok"], "upload_deny_paths": "/srv/SECRET_DPATH_A:"}, "SECRET_DPATH_A"),
            ({"upload_roots": ["/srv/ok"], "upload_deny_paths": "relative/SECRET_DPATH_REL"}, "SECRET_DPATH_REL"),
        )
        for idx, (payload, marker) in enumerate(cases):
            with self.subTest(idx=idx, payload=payload):
                cfg_path = _write_cfg(self.root / f"fail_closed_{idx}.json", payload, mode=0o600)
                cfg = load_config(self._env_for(cfg_path))
                with mock.patch.dict(os.environ, {}, clear=True):
                    with self.assertLogs("browser_hub.upload_policy", level="WARNING") as logs:
                        policy = UploadPolicy.from_env(config=cfg)
                self.assertEqual(policy.roots, ())
                self.assertNotIn(marker, repr(logs.output))
                with self.assertRaises(UploadError) as caught:
                    policy.validate_paths(["/srv/ok/file.bin"])
                self.assertEqual(caught.exception.code, "UPLOAD_DISABLED")

    def test_up1_valid_0600_config_json_end_to_end_with_upload_policy(self) -> None:
        cfg_path = _write_cfg(
            self.root / "valid.json",
            {
                "upload_roots": ["/srv/outbox", "/srv/renders"],
                "max_upload_files": 25,
                "max_upload_mb": 1024,
                "max_upload_total_mb": 1024,
                "upload_deny_names": "private-vault,secret-drop",
                "upload_deny_paths": "/srv/outbox/restricted:/srv/renders/internal",
            },
            mode=0o600,
        )
        cfg = load_config(self._env_for(cfg_path))
        self.assertEqual(cfg.upload_roots, ("/srv/outbox", "/srv/renders"))
        self.assertEqual(cfg.max_upload_files, 25)
        self.assertEqual(cfg.max_upload_mb, 1024)
        self.assertEqual(cfg.max_upload_total_mb, 1024)
        self.assertEqual(cfg.upload_deny_names, ("private-vault", "secret-drop"))
        self.assertEqual(cfg.upload_deny_paths, ("/srv/outbox/restricted", "/srv/renders/internal"))

        with mock.patch.dict(os.environ, {}, clear=True):
            policy = UploadPolicy.from_env(config=cfg)
        self.assertEqual(policy.roots, ("/srv/outbox", "/srv/renders"))
        self.assertEqual(policy.max_files, 25)
        self.assertEqual(policy.max_file_bytes, 1024 * 1024 * 1024)
        self.assertEqual(policy.max_total_bytes, 1024 * 1024 * 1024)
        self.assertEqual(policy.deny_names, ("private-vault", "secret-drop"))
        self.assertEqual(policy.deny_paths, ("/srv/outbox/restricted", "/srv/renders/internal"))


if __name__ == "__main__":
    unittest.main()

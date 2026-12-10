"""Prod-Release WC4/WC5/WC7 policy counterexamples, no live configuration."""
from __future__ import annotations
import json
import os
from pathlib import Path
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bridge"), str(ROOT)]
from scripts.verify_gate import NoRealBrowserFinder, install_no_real_browser_hook
import team_mirrors as policy


_owned_browser_finder = None


def setUpModule():
    """Guard test execution without leaking a finder during discovery imports."""
    global _owned_browser_finder
    if any(finder is _owned_browser_finder for finder in sys.meta_path):
        return
    _owned_browser_finder = None
    already_installed = any(isinstance(finder, NoRealBrowserFinder) for finder in sys.meta_path)
    if not already_installed:
        _owned_browser_finder = install_no_real_browser_hook()


def tearDownModule():
    """Remove only the exact finder installed by this module, never an outer guard."""
    global _owned_browser_finder
    if _owned_browser_finder is not None:
        for index, finder in enumerate(sys.meta_path):
            if finder is _owned_browser_finder:
                del sys.meta_path[index]
                break
        _owned_browser_finder = None


class TeamMirrorConfigTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.bus = Path(self.temp.name) / "bus"
        self.bus.mkdir()
        (self.bus / "federation").mkdir()
        self.project_a = Path(self.temp.name) / "project_a"
        self.project_b = Path(self.temp.name) / "project_b"
        self.project_a.mkdir()
        self.project_b.mkdir()
        self.projects = {"project_a": str(self.project_a), "project_b": str(self.project_b)}
        self.teams = {"teams": {key: {"team_id": key, "members": ["bot_a"]} for key in ("team_a", "team_b")}}
        self.doc = {"team_mirrors": {"team_a": self.record(-101), "team_b": self.record(-102)}}
        self.flush()

    def record(self, cid):
        ident = {"bot_key": "main", "user_id": 11}
        return {"chat_id": cid, "thread_id": None, "enabled": True, "binding_generation": 1,
                "acl": {"read": [ident], "write": [ident], "admins": []}}

    def flush(self):
        (self.bus / "team_config.json").write_text(json.dumps(self.doc))
        (self.bus / "federation" / "teams.json").write_text(json.dumps(self.teams))

    def load(self):
        return policy.load_team_mirrors(self.bus, projects=lambda: self.projects)

    def test_valid_immutable_identity_acl(self):
        snap = self.load()
        a = snap.for_team("team_a")
        self.assertIsNotNone(a)
        self.assertEqual(a.members, frozenset({"bot_a"}))
        self.assertTrue(snap.allows("team_a", "main", 11))
        for bot, uid in (("other", 11), ("main", "11"), ("main", True), ("main", 12)):
            self.assertFalse(snap.allows("team_a", bot, uid))
        self.assertFalse(snap.allows("team_a", "main", 11, "admin"))
        with self.assertRaises(TypeError):
            snap.bindings["bad"] = a
        with self.assertRaises(Exception):
            a.chat_id = -999

    def test_explicit_admin_not_session_role(self):
        self.doc["team_mirror_admins"] = [{"bot_key": "main", "user_id": 12}]
        self.flush()
        snap = self.load()
        self.assertTrue(snap.global_admin("main", 12))
        self.assertTrue(snap.allows("team_a", "main", 12, "admin"))
        self.assertFalse(snap.allows("unknown", "main", 12, "admin"))
        self.assertFalse(snap.allows("team_a", "admin", 11, "admin"))

    def test_team_admin_only_own_team(self):
        self.doc["team_mirrors"]["team_a"]["acl"]["admins"] = [{"bot_key": "main", "user_id": 12}]
        self.flush()
        snap = self.load()
        self.assertTrue(snap.allows("team_a", "main", 12, "admin"))
        self.assertFalse(snap.allows("team_b", "main", 12, "admin"))

    def test_invalid_single_entry_isolation(self):
        bad_fields = {"chat_id": [True, False, 0, 1, "-101", -101.0, None],
                      "thread_id": [True, False, 0, -1, "1", 1.0],
                      "enabled": [0, 1, "true", None],
                      "binding_generation": [True, 0, -1, "1", None]}
        for field, values in bad_fields.items():
            for value in values:
                with self.subTest(field=field, value=value):
                    self.doc["team_mirrors"]["team_a"] = self.record(-101)
                    self.doc["team_mirrors"]["team_a"][field] = value
                    self.flush()
                    snap = self.load()
                    self.assertIsNone(snap.for_team("team_a"))
                    self.assertIsNotNone(snap.for_team("team_b"))

    def test_missing_generation_and_acl_unknown_keys_denied(self):
        for mutation in (lambda raw: raw.pop("binding_generation"), lambda raw: raw.update(role="admin"),
                         lambda raw: raw["acl"].update(unknown=[]),
                         lambda raw: raw["acl"]["read"].append({"bot_key": "main", "user_id": True})):
            self.doc["team_mirrors"]["team_a"] = self.record(-101)
            mutation(self.doc["team_mirrors"]["team_a"])
            self.flush()
            snap = self.load()
            self.assertIsNone(snap.for_team("team_a"))
            self.assertIsNotNone(snap.for_team("team_b"))

    def test_unknown_team_and_unsafe_ids(self):
        for tid in ("unknown", "../bad", "a" * 65, "UPPER", "a/b", "a.b"):
            self.doc["team_mirrors"][tid] = self.record(-103)
            self.flush()
            self.assertIsNone(self.load().for_team(tid))
            self.doc["team_mirrors"].pop(tid)
        self.assertIsNotNone(self.load().for_team("team_a"))

    def test_duplicates_disable_both_topics_distinct(self):
        self.doc["team_mirrors"]["team_b"]["chat_id"] = -101
        self.flush()
        snap = self.load()
        self.assertIsNone(snap.for_team("team_a"))
        self.assertIsNone(snap.for_team("team_b"))
        self.doc["team_mirrors"]["team_b"]["thread_id"] = 10
        self.flush()
        snap = self.load()
        self.assertEqual(snap.for_pair(-101).team_id, "team_a")
        self.assertEqual(snap.for_pair(-101, 10).team_id, "team_b")
        self.assertIsNone(snap.for_pair(-101, 0))
        self.assertIsNone(snap.for_pair(-101, True))

    def test_legacy_collisions_and_env_precedence(self):
        from unittest import mock
        self.doc["mirror"] = {"chat_id": "-101", "thread_id": None}
        self.flush()
        self.assertIsNone(self.load().for_team("team_a"))
        with mock.patch.dict(os.environ, {"AGY_STUDIO_MIRROR_CHAT_ID": "-999"}):
            self.assertIsNotNone(self.load().for_team("team_a"))
        self.doc.pop("mirror")
        self.doc["federation_mirror"] = {"chat_id": -101}
        self.flush()
        self.assertIsNone(self.load().for_team("team_a"))
        self.assertIsNotNone(self.load().for_team("team_b"))

    def test_default_alias_has_one_binding(self):
        self.doc.update(bots={"bot_a": {}}, default_team_id="local_team")
        self.doc["team_mirrors"]["local_team"] = self.record(-103)
        self.flush()
        snap = self.load()
        self.assertEqual(snap.default_team_id, "local_team")
        self.assertIs(snap.for_team("default"), snap.for_team("lobby"))
        self.assertIs(snap.for_team("default"), snap.for_team("local_team"))
        self.assertEqual(snap.for_pair(-103).team_id, "local_team")
        self.doc["team_mirrors"]["lobby"] = self.record(-104)
        self.flush()
        self.assertEqual(self.load().for_team("lobby").chat_id, -103)

    def test_unreadable_document_never_retains_authorization(self):
        snap = self.load()
        binding = snap.for_team("team_a")
        (self.bus / "team_config.json").write_text("{")
        self.assertFalse(self.load().readable)
        self.assertFalse(snap.revalidate(binding))
        self.assertFalse(self.load().allows("team_a", "main", 11))

    def test_loaded_namespace_cannot_downgrade_by_file_or_namespace_removal(self):
        self.assertTrue(self.load().namespace_present)
        (self.bus / "team_config.json").unlink()
        self.assertFalse(self.load().readable)
        (self.bus / "team_config.json").write_text('{}')
        self.assertFalse(self.load().readable)

    def test_sanctioned_marker_survives_new_process_and_rejects_removal(self):
        import subprocess
        policy.set_team_mirror(self.bus, "team_a", self.record(-103))
        self.assertTrue((self.bus / ".team_mirrors.enabled").is_file())
        (self.bus / "team_config.json").unlink()
        code = "from bridge.team_mirrors import load_team_mirrors; import sys; assert not load_team_mirrors(sys.argv[1]).readable"
        subprocess.run([sys.executable, "-B", "-c", code, str(self.bus)], cwd=ROOT, check=True, timeout=5)

    def test_mode_marker_special_or_invalid_fails_closed(self):
        marker = self.bus / ".team_mirrors.enabled"
        os.mkfifo(marker)
        self.assertFalse(self.load().readable)
        marker.unlink()
        marker.symlink_to(self.bus / "team_config.json")
        self.assertFalse(self.load().readable)
        marker.unlink()
        marker.write_text('{"enabled": false}')
        self.assertFalse(self.load().readable)

    def test_never_configured_empty_bus_remains_legacy(self):
        other = Path(self.temp.name) / "empty_bus"
        other.mkdir()
        snap = policy.load_team_mirrors(other)
        self.assertTrue(snap.readable)
        self.assertFalse(snap.namespace_present)
        self.assertEqual(list(other.iterdir()), [])

    def test_duplicate_json_keys_fail_closed(self):
        (self.bus / "team_config.json").write_text('{"team_mirrors":{},"team_mirrors":{}}')
        self.assertFalse(self.load().readable)

    def test_oversize_and_special_files_are_bounded(self):
        cfg = self.bus / "team_config.json"
        cfg.write_bytes(b" " * (policy.MAX_CONFIG_BYTES + 1))
        self.assertFalse(self.load().readable)
        cfg.unlink()
        os.mkfifo(cfg)
        self.assertFalse(self.load().readable)
        cfg.unlink()
        cfg.symlink_to(self.bus / "federation" / "teams.json")
        self.assertFalse(self.load().readable)

    def test_symlink_bus_and_ancestors_rejected(self):
        alias = Path(self.temp.name) / "alias"
        alias.symlink_to(self.bus, target_is_directory=True)
        self.assertFalse(policy.load_team_mirrors(alias).readable)
        top_alias = Path(self.temp.name) / "parent_alias"
        top_alias.symlink_to(Path(self.temp.name), target_is_directory=True)
        self.assertFalse(policy.load_team_mirrors(top_alias / "bus").readable)

    def test_registry_symlink_fifo_and_missing(self):
        registry = self.bus / "federation" / "teams.json"
        registry.unlink()
        os.mkfifo(registry)
        self.assertFalse(self.load().readable)
        registry.unlink()
        self.assertIsNone(self.load().for_team("team_a"))
        registry.symlink_to(self.bus / "team_config.json")
        self.assertFalse(self.load().readable)

    def test_disabled_pair_reserved_no_fallback(self):
        self.doc["team_mirrors"]["team_a"]["enabled"] = False
        self.flush()
        snap = self.load()
        self.assertIsNone(snap.for_team("team_a"))
        self.assertFalse(snap.allows("team_a", "main", 11))
        self.assertIn((-101, None), snap.configured_pairs)
        self.assertIsNotNone(snap.for_team("team_a", include_disabled=True))

    def test_absent_defaults_mirror_only_no_execution_fallback(self):
        b = self.load().for_team("team_a")
        self.assertIsNotNone(b)
        self.assertIsNone(b.default_project)
        self.assertFalse(b.execution_allowed())

    def add_defaults(self, workdir=None, project="project_a"):
        self.doc["team_mirrors"]["team_a"].update(default_project=project, default_workdir=str(workdir or self.project_a))
        self.flush()

    def test_defaults_valid_subdir_and_separate_projects(self):
        sub = self.project_a / "sub"
        sub.mkdir()
        self.add_defaults(sub)
        b = self.load().for_team("team_a")
        self.assertEqual((b.default_project, b.default_workdir), ("project_a", str(sub)))
        self.assertTrue(b.execution_allowed())

    def test_defaults_path_attacks_isolated(self):
        neighbor = Path(str(self.project_a) + "_neighbor")
        neighbor.mkdir()
        link = self.project_a / "alias"
        link.symlink_to(self.project_b, target_is_directory=True)
        fifo = self.project_a / "fifo"
        os.mkfifo(fifo)
        cases = [("unknown", str(self.project_a)), ("project_a", str(self.project_b)),
                 ("project_a", str(neighbor)), ("project_a", str(link)),
                 ("project_a", str(fifo)), ("project_a", str(self.project_a / "missing")),
                 ("project_a", str(self.project_a / ".." / "project_a")),
                 ("project_a", "relative/path")]
        for project, workdir in cases:
            with self.subTest(project=project, workdir=workdir):
                self.add_defaults(workdir, project)
                snap = self.load()
                self.assertIsNone(snap.for_team("team_a"))
                self.assertIsNotNone(snap.for_team("team_b"))

    def test_queued_path_swap_and_whitelist_revocation(self):
        sub = self.project_a / "sub"
        sub.mkdir()
        self.add_defaults(sub)
        snap = self.load()
        b = snap.for_team("team_a")
        sub.rmdir()
        sub.symlink_to(self.project_b, target_is_directory=True)
        self.assertFalse(snap.revalidate(b))
        sub.unlink()
        sub.mkdir()
        snap = self.load()
        b = snap.for_team("team_a")
        self.projects.pop("project_a")
        self.assertFalse(snap.revalidate(b))

    def test_member_revoke_and_other_team_unchanged(self):
        snap = self.load()
        a, b = snap.for_team("team_a"), snap.for_team("team_b")
        self.teams["teams"]["team_a"]["members"] = []
        self.flush()
        self.assertFalse(snap.revalidate(a))
        self.assertTrue(snap.revalidate(b))

    def test_guard_checks_generation_acl_and_nested_lock(self):
        snap = self.load()
        with policy.policy_lock(self.bus):
            with snap.guard("team_a", "main", 11) as b:
                self.assertIsNotNone(b)
        self.doc["team_mirrors"]["team_a"]["acl"]["write"] = []
        self.flush()
        with snap.guard("team_a", "main", 11) as b:
            self.assertIsNone(b)

    def test_supported_writer_monotonic_delete_recreate_no_resurrection(self):
        snap = self.load()
        a = snap.for_team("team_a")
        b = snap.for_team("team_b")
        record = self.record(-103)
        record.pop("binding_generation")
        self.assertEqual(policy.set_team_mirror(self.bus, "team_a", record, expected_generation=1), 2)
        self.assertFalse(snap.revalidate(a))
        self.assertTrue(snap.revalidate(b))
        self.assertEqual(policy.delete_team_mirror(self.bus, "team_a", expected_generation=2), 3)
        original = self.record(-101)
        self.assertEqual(policy.set_team_mirror(self.bus, "team_a", original, expected_generation=3), 4)
        self.assertFalse(snap.revalidate(a))
        self.assertTrue(snap.revalidate(b))
        with self.assertRaises(ValueError):
            policy.set_team_mirror(self.bus, "team_a", record, expected_generation=1)

    def cold_runtime_pair(self, cid, *, denied):
        """Fresh process exercises real runtime ingress without bridge/live host imports."""
        import subprocess
        code = r"""
import sys
from types import SimpleNamespace
from bridge import team_mirror_runtime as runtime
host = SimpleNamespace(bot_bus=SimpleNamespace(BUS_DIR=sys.argv[1]), PROJECTS_DIR=sys.argv[2])
try:
    result = runtime.for_pair(host, int(sys.argv[3]), None, 11)
except runtime.TeamAccessRevoked:
    assert sys.argv[4] == "deny"
else:
    assert sys.argv[4] == "legacy" and result is None
"""
        env = {k: v for k, v in os.environ.items()
               if not k.startswith(("AGY_BOT_", "AGY_LLM_GATEWAY_")) and k != "AGY_AGENT_ORIGIN"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        subprocess.run([sys.executable, "-B", "-c", code, str(self.bus),
                        str(Path(self.temp.name) / "no_projects"), str(cid),
                        "deny" if denied else "legacy"], cwd=ROOT, env=env, check=True, timeout=5)

    def test_formal_delete_retired_pair_denies_cold_runtime_ingress(self):
        policy.delete_team_mirror(self.bus, "team_a")
        doc = json.loads((self.bus / "team_config.json").read_text())
        self.assertEqual(doc["team_mirror_retired_pairs"], [{"chat_id": -101, "thread_id": None}])
        self.assertIn((-101, None), self.load().configured_pairs)
        self.assertIsNone(self.load().for_pair(-101, include_disabled=True))
        self.cold_runtime_pair(-101, denied=True)
        self.cold_runtime_pair(-999, denied=False)

    def test_formal_rebind_retired_pair_denies_cold_runtime_ingress(self):
        policy.set_team_mirror(self.bus, "team_a", self.record(-103))
        self.assertIn((-101, None), self.load().configured_pairs)
        self.assertEqual(self.load().for_team("team_a").chat_id, -103)
        self.cold_runtime_pair(-101, denied=True)

    def test_legal_formal_rebind_reclaims_only_its_retired_pair(self):
        policy.set_team_mirror(self.bus, "team_a", self.record(-103))
        policy.delete_team_mirror(self.bus, "team_a")
        policy.set_team_mirror(self.bus, "team_a", self.record(-101))
        doc = json.loads((self.bus / "team_config.json").read_text())
        self.assertEqual(doc["team_mirror_retired_pairs"], [{"chat_id": -103, "thread_id": None}])
        self.assertIsNotNone(self.load().for_pair(-101))
        self.cold_runtime_pair(-103, denied=True)

    def test_retired_topics_remain_distinct_and_capacity_never_evicts(self):
        topic = self.record(-101)
        topic["thread_id"] = 7
        policy.set_team_mirror(self.bus, "team_a", topic)
        policy.delete_team_mirror(self.bus, "team_a")
        self.assertIn((-101, None), self.load().configured_pairs)
        self.assertIn((-101, 7), self.load().configured_pairs)
        self.doc = json.loads((self.bus / "team_config.json").read_text())
        self.doc["team_mirror_retired_pairs"] = [
            {"chat_id": -1000 - i, "thread_id": None} for i in range(policy.MAX_RECORDS)]
        self.flush()
        before = (self.bus / "team_config.json").read_bytes()
        with self.assertRaises(ValueError):
            policy.delete_team_mirror(self.bus, "team_b")
        self.assertEqual((self.bus / "team_config.json").read_bytes(), before)

    def test_invalid_rebind_cannot_clear_tombstone_or_commit(self):
        policy.delete_team_mirror(self.bus, "team_a")
        before = (self.bus / "team_config.json").read_bytes()
        record = self.record(-101)
        record["acl"] = {"write": [{"bot_key": "main", "user_id": True}]}
        with self.assertRaises(ValueError):
            policy.set_team_mirror(self.bus, "team_a", record)
        self.assertEqual((self.bus / "team_config.json").read_bytes(), before)
        self.cold_runtime_pair(-101, denied=True)

    def test_disabled_and_invalid_pairs_deny_cold_runtime_ingress(self):
        self.doc["team_mirrors"]["team_a"]["enabled"] = False
        self.doc["team_mirrors"]["team_b"]["acl"] = {"write": True}
        self.flush()
        self.cold_runtime_pair(-101, denied=True)
        self.cold_runtime_pair(-102, denied=True)

    def test_malformed_retired_pairs_fail_closed_and_writer_refuses(self):
        bad = [None, {}, True, "-101", [True], [{"chat_id": True, "thread_id": None}],
               [{"chat_id": -101}], [{"chat_id": -101, "thread_id": "1"}],
               [{"chat_id": -101, "thread_id": None, "extra": True}],
               [{"chat_id": -101, "thread_id": None}] * 2,
               [{"chat_id": -101, "thread_id": None}] * (policy.MAX_RECORDS + 1)]
        for raw in bad:
            with self.subTest(raw=repr(raw)[:80]):
                self.doc["team_mirror_retired_pairs"] = raw
                self.flush()
                snap = self.load()
                self.assertFalse(snap.readable)
                self.assertTrue(snap.activation_known)
                before = (self.bus / "team_config.json").read_bytes()
                with self.assertRaises(ValueError):
                    policy.set_team_mirror(self.bus, "team_a", self.record(-103))
                self.assertEqual((self.bus / "team_config.json").read_bytes(), before)
        self.cold_runtime_pair(-101, denied=True)

    def test_retired_pair_without_namespace_cannot_become_legacy(self):
        self.doc = {"team_mirror_retired_pairs": [{"chat_id": -101, "thread_id": None}]}
        self.flush()
        self.assertFalse(self.load().readable)
        self.cold_runtime_pair(-101, denied=True)

    def test_tombstone_and_active_pair_conflict_denies_until_formal_rebind(self):
        self.doc["team_mirror_retired_pairs"] = [{"chat_id": -101, "thread_id": None}]
        self.flush()
        self.assertIsNone(self.load().for_pair(-101))
        self.cold_runtime_pair(-101, denied=True)
        policy.set_team_mirror(self.bus, "team_a", self.record(-101))
        self.assertIsNotNone(self.load().for_pair(-101))

    def test_truly_legacy_config_stays_untouched_and_cold_runtime_falls_through(self):
        self.doc = {"mirror": {"chat_id": -101}, "unrelated": [1, 2]}
        self.flush()
        before = (self.bus / "team_config.json").read_bytes()
        self.cold_runtime_pair(-101, denied=False)
        self.assertEqual((self.bus / "team_config.json").read_bytes(), before)
        self.assertFalse((self.bus / ".team_mirrors.enabled").exists())

    def test_supported_writer_rejects_invalid_without_commit(self):
        before = (self.bus / "team_config.json").read_bytes()
        for record in (self.record(-102), {**self.record(-103), "chat_id": "-103"}, {**self.record(-103), "role": "admin"}):
            with self.assertRaises(ValueError):
                policy.set_team_mirror(self.bus, "team_a", record)
            self.assertEqual((self.bus / "team_config.json").read_bytes(), before)

    def test_membership_revision_fences_remove_restore_without_affecting_b(self):
        snap = self.load()
        a, b = snap.for_team("team_a"), snap.for_team("team_b")
        self.assertEqual(policy.bump_team_mirror_revision(self.bus, "team_a"), 2)
        self.assertEqual(policy.bump_team_mirror_revision(self.bus, "team_a"), 3)
        self.assertFalse(snap.revalidate(a))
        self.assertTrue(snap.revalidate(b))
        self.assertIsNone(policy.bump_team_mirror_revision(self.bus, "unconfigured"))

    def test_raw_whitelist_no_host_fallback_symlink_or_duplicate_ids(self):
        projects = Path(self.temp.name) / "projects"
        projects.mkdir()
        def write(name, doc):
            (projects / name).write_text(json.dumps(doc))
        write("a.json", {"id": "project_a", "projectResources": {"resources": [{"folderUri": "file://" + str(self.project_a)}]}})
        write("missing.json", {"id": "missing"})
        write("wrong.json", {"id": "wrong", "workdir": str(self.project_a / "missing")})
        alias = Path(self.temp.name) / "project_alias"
        alias.symlink_to(self.project_a, target_is_directory=True)
        write("link.json", {"id": "linked", "workdir": str(alias)})
        write("fifo.json", {"id": "fifo", "workdir": str(self.project_b)})
        (projects / "fifo.json").unlink()
        os.mkfifo(projects / "fifo.json")
        (projects / "linkfile.json").symlink_to(projects / "a.json")
        self.assertEqual(policy.load_project_whitelist(projects), {"project_a": str(self.project_a)})
        write("dupe.json", {"id": "project_a", "workdir": str(self.project_b)})
        self.assertEqual(policy.load_project_whitelist(projects), {})
        aliasdir = Path(self.temp.name) / "projects_alias"
        aliasdir.symlink_to(projects, target_is_directory=True)
        self.assertEqual(policy.load_project_whitelist(aliasdir), {})

    def test_studio_and_bridge_share_hardened_project_descriptor_parser(self):
        from types import SimpleNamespace
        from studio.team_mirror_service import safe_projects
        projects = Path(self.temp.name) / "shared_projects"
        projects.mkdir()
        source = SimpleNamespace(projects_dir=projects)
        for value in ("bad", [1], True, False, None, 1):
            with self.subTest(gitFolder=value):
                doc = {"id": "project_a", "workdir": str(self.project_a),
                       "projectResources": {"resources": [{"gitFolder": value}]}}
                (projects / "a.json").write_text(json.dumps(doc))
                expected = {"project_a": str(self.project_a)}
                self.assertEqual(safe_projects(source), expected)
                self.assertEqual(policy.load_project_whitelist(projects), expected)
        for resources in ("bad", True, {}, 1):
            (projects / "a.json").write_text(json.dumps({"workdir": str(self.project_a),
                                                       "projectResources": {"resources": resources}}))
            self.assertEqual(safe_projects(source), {})
        (projects / "a.json").write_text(json.dumps({"id": "same", "workdir": str(self.project_a)}))
        (projects / "b.json").write_text(json.dumps({"id": "same", "workdir": str(self.project_b)}))
        self.assertEqual(safe_projects(source), {})

    def test_activation_signal_safe_unseen_unreadable_and_missing(self):
        self.assertFalse(self.load_from_fresh_invalid_config().activation_known)
        untouched = Path(self.temp.name) / "untouched"
        untouched.mkdir()
        snap = policy.load_team_mirrors(untouched)
        self.assertTrue(snap.readable)
        self.assertFalse(snap.activation_known)
        self.assertEqual(list(untouched.iterdir()), [])

    def test_absent_legacy_root_allowed_but_observed_team_root_removal_denied(self):
        fresh = Path(self.temp.name) / "not_created_yet"
        snap = policy.load_team_mirrors(fresh)
        self.assertTrue(snap.readable)
        self.assertFalse(snap.activation_known)
        self.assertFalse(fresh.exists())
        fresh.mkdir()
        (fresh / "team_config.json").write_text('{"team_mirrors":{}}')
        self.assertTrue(policy.load_team_mirrors(fresh).activation_known)
        (fresh / "team_config.json").unlink()
        fresh.rmdir()
        snap = policy.load_team_mirrors(fresh)
        self.assertFalse(snap.readable)
        self.assertTrue(snap.activation_known)

    def load_from_fresh_invalid_config(self):
        fresh = Path(self.temp.name) / "fresh"
        fresh.mkdir()
        cfg = fresh / "team_config.json"
        cfg.write_text('{')
        snap = policy.load_team_mirrors(fresh)
        self.assertFalse(snap.readable)
        self.assertFalse(snap.allows("team_a", "main", 11))
        cfg.unlink()
        os.mkfifo(cfg)
        self.assertFalse(policy.load_team_mirrors(fresh).activation_known)
        cfg.unlink()
        cfg.symlink_to(self.bus / "team_config.json")
        self.assertFalse(policy.load_team_mirrors(fresh).activation_known)
        return snap

    def test_activation_signal_seen_namespace_removal_and_invalid_namespace(self):
        self.assertTrue(self.load().activation_known)
        (self.bus / "team_config.json").write_text('{')
        snap = self.load()
        self.assertFalse(snap.readable)
        self.assertTrue(snap.activation_known)
        (self.bus / "team_config.json").write_text('{}')
        snap = self.load()
        self.assertFalse(snap.readable)
        self.assertTrue(snap.activation_known)
        other = Path(self.temp.name) / "bad_namespace"
        other.mkdir()
        (other / "team_config.json").write_text('{"team_mirrors":null}')
        snap = policy.load_team_mirrors(other)
        self.assertFalse(snap.readable)
        self.assertTrue(snap.activation_known)

    def test_activation_signal_unsafe_root_marker_conservative_unknown(self):
        fresh = Path(self.temp.name) / "fresh_root"
        fresh.mkdir()
        alias = Path(self.temp.name) / "alias_root"
        alias.symlink_to(fresh)
        snap = policy.load_team_mirrors(alias)
        self.assertFalse(snap.readable)
        self.assertTrue(snap.activation_known)
        marker = fresh / ".team_mirrors.enabled"
        for kind in ("fifo", "symlink", "malformed"):
            if kind == "fifo":
                os.mkfifo(marker)
            elif kind == "symlink":
                marker.symlink_to(self.bus / "team_config.json")
            else:
                marker.write_text('{')
            snap = policy.load_team_mirrors(fresh)
            self.assertFalse(snap.readable)
            self.assertTrue(snap.activation_known)
            marker.unlink()

    def test_activation_signal_sanctioned_marker_survives_cold_reader(self):
        import subprocess
        policy.set_team_mirror(self.bus, "team_a", self.record(-103))
        (self.bus / "team_config.json").unlink()
        code = ("from bridge.team_mirrors import load_team_mirrors; import sys; "
                "p=load_team_mirrors(sys.argv[1]); assert not p.readable and p.activation_known")
        subprocess.run([sys.executable, "-B", "-c", code, str(self.bus)], cwd=ROOT, check=True, timeout=5)

    def test_unauthorized_registry_mutations_never_bump_revision(self):
        import importlib.util
        from unittest import mock
        spec = importlib.util.spec_from_file_location("wave_c_policy_registry", ROOT / "bridge" / "federation_registry.py")
        registry = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = registry
        self.addCleanup(sys.modules.pop, spec.name, None)
        spec.loader.exec_module(registry)
        before = (self.bus / "team_config.json").read_bytes()
        names = ("create_team", "update_team", "set_team_leader", "add_team_member", "remove_team_member", "delete_team", "update_agent", "delete_agent", "revoke_agent")
        with mock.patch.object(policy, "bump_team_mirror_revision") as bump:
            for name in names:
                with self.subTest(name=name):
                    fn = getattr(registry, name)
                    args = ["bot_a"] if name in ("update_agent", "delete_agent", "revoke_agent") else ["team_a"]
                    if name in ("add_team_member", "remove_team_member"):
                        args.append("bot_a")
                    with self.assertRaises(PermissionError) as denied:
                        fn(*args, owner_auth=None, bus_dir=str(self.bus), env={})
                    self.assertIn("for " + name, str(denied.exception))
                    self.assertEqual((self.bus / "team_config.json").read_bytes(), before)
            bump.assert_not_called()

    def test_writer_waits_for_guard_effect_commit(self):
        snap = self.load()
        started = threading.Event()
        finished = threading.Event()
        def write():
            started.set()
            policy.delete_team_mirror(self.bus, "team_a")
            finished.set()
        with snap.guard("team_a", "main", 11) as b:
            self.assertIsNotNone(b)
            thread = threading.Thread(target=write)
            thread.start()
            self.assertTrue(started.wait(1))
            self.assertFalse(finished.is_set())
        thread.join(2)
        self.assertFalse(thread.is_alive())
        self.assertTrue(finished.is_set())
        self.assertIsNone(self.load().for_team("team_a"))


if __name__ == "__main__":
    unittest.main()

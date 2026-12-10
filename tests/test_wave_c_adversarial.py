"""Independent Prod-Release counterexamples at real Team mirror adapter seams.

No live state, external transport, execution driver, or real browser is used.
"""
from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "bridge"), str(ROOT)]
from scripts.verify_gate import NoRealBrowserFinder, install_no_real_browser_hook
import bridge as host
import bot_bus
import job_queue
import team_mirror_runtime as runtime
from studio.data_sources import StudioDataSources
from studio.event_hub import StudioEventHub
from studio.room_service import StudioRoomService
from studio.team_mirror_service import load_policy, read_team_history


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


class WaveCAdversarialTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="wave_c_adversarial_")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.bus = self.root / "bus"
        (self.bus / "federation").mkdir(parents=True)
        self.projects = self.root / "projects"
        self.projects.mkdir()
        self.work = self.root / "project_a"
        self.work.mkdir()
        (self.projects / "project_a.json").write_text(json.dumps({
            "id": "project_a", "workdir": str(self.work)}))
        self.teams = {"teams": {tid: {"team_id": tid, "members": ["bot_a"]}
                                for tid in ("team_a", "team_b")}}
        (self.bus / "federation" / "teams.json").write_text(json.dumps(self.teams))
        acl = {"read": [{"bot_key": key, "user_id": 1} for key in ("main", "bot_a")],
               "write": [{"bot_key": key, "user_id": 1} for key in ("main", "bot_a")]}
        self.doc = {"team_mirrors": {tid: {
            "chat_id": -1001234567890, "thread_id": thread, "enabled": True,
            "binding_generation": 1, "acl": copy.deepcopy(acl),
            "default_project": "project_a", "default_workdir": str(self.work)}
            for tid, thread in (("team_a", 11), ("team_b", 12))}}
        self.write()
        self.ds = StudioDataSources(bus_dir=self.bus, projects_dir=self.projects)
        self.hub = StudioEventHub(mock.Mock(), self.ds)
        self.rooms = StudioRoomService(mock.Mock(), self.ds, self.hub, mock.Mock())
        for patch in (
            mock.patch.object(bot_bus, "BUS_DIR", str(self.bus)),
            mock.patch.object(host, "PROJECTS_DIR", str(self.projects)),
            mock.patch.object(host, "_current_bot_handle", return_value="bot_a"),
            mock.patch.object(host, "ALLOWED", {-1001234567890}),
            mock.patch.object(host, "_is_authorized", return_value=True),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.binding = load_policy(self.ds).for_team("team_a")
        self.assertIsNotNone(self.binding)
        self.ctx = runtime.make_context(self.binding, "main", 1)
        self.queue = job_queue.PersistentJobQueue(
            persist_path=str(self.root / "queue.json"), host=host._BRIDGE_HOST)
        patch = mock.patch.object(host, "job_q", self.queue)
        patch.start()
        self.addCleanup(patch.stop)

    def write(self):
        (self.bus / "team_config.json").write_text(json.dumps(self.doc))

    def record(self, binding=None, *, mid=71, text="identical text"):
        binding = binding or self.binding
        with runtime.activate(runtime.make_context(binding, "main", 1)):
            return bot_bus.record_group_message(binding.chat_id, thread_id=binding.thread_id,
                msg_id=mid, text=text, sender_handle="alice", source="web")

    def events(self):
        return [payload for _seq, kind, payload in self.hub._events if kind == "room_message"]

    def test_wc6_cold_first_live_event_is_not_mistaken_for_bootstrap(self):
        self.record()
        self.hub._poll_team_mirror_history()
        self.hub._poll_team_mirror_history()
        self.assertEqual(len(self.events()), 1, "cold watcher lost the first live Team event")
        self.assertEqual(self.events()[0]["team_id"], "team_a")

    def test_wc6_explicit_bootstrap_does_not_replay_history(self):
        self.record()
        self.hub._poll_team_mirror_history(bootstrap=True)
        self.assertEqual(self.events(), [])
        self.record(mid=72)
        self.hub._poll_team_mirror_history()
        self.hub._poll_team_mirror_history()
        self.assertEqual(len(self.events()), 1)

    def test_wc6_http_receipt_and_watcher_publish_once(self):
        team = self.teams["teams"]["team_a"]
        async def send(**_kw):
            self.record(mid=73)
            return 202, {"ok": True, "origin_msg_id": 73, "queued": True}
        with mock.patch.object(self.rooms, "_resolve_team_for_room", return_value=(True, team, "")), \
             mock.patch.object(self.rooms, "_build_team_member_details", return_value=(True, [], {
                 "bot_a": {"online": True, "ipc_online": True}}, {}, "")), \
             mock.patch.object(self.rooms, "_call_bot_tg_group_send", side_effect=send):
            response = asyncio.run(self.rooms._send_team_mirror(mock.Mock(),
                {"bot": "main", "user_id": 1}, "team_team_a", self.binding,
                "hello", "hello", None, "normal"))
        self.assertEqual(response.status, 201)
        self.hub._poll_team_mirror_history()
        self.assertEqual(len(self.events()), 1)
        self.assertEqual(len(read_team_history(self.ds, self.binding, "team_team_a")[0]), 1)

    def test_wc1_missing_namespace_or_config_cannot_downgrade_team_acl(self):
        stranger = {"bot": "main", "user_id": 2}
        self.assertFalse(self.rooms._room_access("team_team_a", stranger, "read"))
        for missing in ("namespace", "document"):
            with self.subTest(missing=missing):
                if missing == "namespace":
                    (self.bus / "team_config.json").write_text("{}")
                else:
                    (self.bus / "team_config.json").unlink()
                self.assertFalse(self.rooms._room_access("team_team_a", stranger, "read"),
                    "removing policy must not grant access to an existing Team room")
                self.assertFalse(self.rooms._room_access("team_team_a", stranger, "write"))
                self.write()

    def test_wc2_unknown_disabled_missing_binding_never_uses_legacy_route(self):
        request = {"user_id": 1, "content": "hello", "channel": "team_mirror:team_a",
            "team_id": "team_a", "bot_key": "main", "binding_generation": self.binding.generation,
            "dispatch_turn": True, "mirror_human_to_tg": True}
        for state in ("unknown", "disabled", "missing"):
            with self.subTest(state=state), mock.patch.object(host, "send") as send, \
                 mock.patch.object(host, "_resolve_studio_mirror_target") as legacy:
                candidate = dict(request)
                if state == "unknown":
                    candidate.update(channel="team_mirror:unknown", team_id="unknown")
                elif state == "disabled":
                    self.doc["team_mirrors"]["team_a"]["enabled"] = False
                    self.write()
                else:
                    del self.doc["team_mirrors"]["team_a"]
                    self.write()
                status, _result = host._studio_ipc_tg_group_send(candidate)
                self.assertIn(status, (400, 403, 409))
                send.assert_not_called()
                legacy.assert_not_called()
                self.assertTrue(self.queue.empty())

    def test_wc5_no_execution_defaults_means_no_global_fallback(self):
        del self.doc["team_mirrors"]["team_a"]["default_project"]
        del self.doc["team_mirrors"]["team_a"]["default_workdir"]
        self.write()
        binding = load_policy(self.ds).for_team("team_a")
        self.assertIsNotNone(binding)
        req = {"user_id": 1, "content": "hello", "channel": "team_mirror:team_a",
            "team_id": "team_a", "bot_key": "main", "binding_generation": binding.generation,
            "dispatch_turn": True, "mirror_human_to_tg": True}
        with mock.patch.object(host, "send") as send:
            self.assertEqual(host._studio_ipc_tg_group_send(req)[0], 403)
            send.assert_not_called()
        self.assertTrue(self.queue.empty())

    def test_wc7_recovered_missing_context_not_upgraded_to_rebound_generation(self):
        old_scope = f"team_mirror:team_a:{self.binding.generation}"
        self.doc["team_mirrors"]["team_a"]["binding_generation"] = 2
        self.write()
        record = {"kind": "chat_turn", "chat_id": self.binding.chat_id,
            "thread_id": 11, "scope_key": old_scope,
            "payload": {"prompt": "queued before rebind", "user_id": 1}}
        self.assertIsNone(self.queue._deserialize_record(record, host=host._BRIDGE_HOST))
        # A recovered worker invocation must also reject an absent immutable context.
        # A sink replaces only the execution driver; the real run adapter resolves policy.
        sink = mock.Mock()
        namespace = {"_BRIDGE_HOST": host._BRIDGE_HOST, "sink": sink}
        exec("def execute(chat_id, prompt, *args, **kw):\n    return sink(chat_id, prompt, *args, **kw)", namespace)
        guarded = runtime.wrap_run(namespace["execute"])
        with self.assertRaises(runtime.TeamAccessRevoked):
            guarded(self.binding.chat_id, "queued before rebind", thread_id=11,
                scope_key=old_scope, user_id=1)
        sink.assert_not_called()

    def test_wc6_same_message_id_is_partitioned_by_topic_team_and_generation(self):
        other = load_policy(self.ds).for_team("team_b")
        self.assertIsNotNone(self.record())
        self.assertIsNone(self.record())
        self.assertIsNotNone(self.record(other))
        self.assertEqual(len(read_team_history(self.ds, other, "team_team_b")[0]), 1)
        self.doc["team_mirrors"]["team_a"]["binding_generation"] = 2
        self.write()
        rebound = load_policy(self.ds).for_team("team_a")
        self.assertIsNotNone(self.record(rebound))
        self.assertEqual(read_team_history(self.ds, self.binding, "team_team_a"), ([], 0))
        current, _seq = read_team_history(self.ds, rebound, "team_team_a")
        self.assertEqual(len(current), 1)
        self.assertEqual(len(read_team_history(self.ds, other, "team_team_b")[0]), 1)

    def test_wc7_media_album_cannot_retry_in_main_topic(self):
        files = [self.root / "one.png", self.root / "two.png"]
        for path in files:
            path.write_bytes(b"synthetic image bytes")
        response = types.SimpleNamespace(status_code=400, json=lambda: {
            "ok": False, "description": "message thread not found"})
        with mock.patch.object(host.http_session, "post", return_value=response) as post:
            # Team albums still use legacy disk paths and are explicitly unavailable.
            # Reject before file opens/network instead of exercising unsafe paths.
            with runtime.activate(self.ctx), self.assertRaises(runtime.TeamAccessRevoked):
                host.send_media_group(self.binding.chat_id, files, thread_id=11)
            post.assert_not_called()
            self.doc["team_mirrors"]["team_a"]["enabled"] = False
            self.write()
            with runtime.activate(self.ctx), self.assertRaises(runtime.TeamAccessRevoked):
                host.send_media_group(self.binding.chat_id, files, thread_id=11)
            post.assert_not_called()

    def test_wc6_duplicate_actual_ingress_enqueues_once_per_team_topic(self):
        contexts = []
        def queued(*_args, **_kw):
            contexts.append(runtime.current())
        with mock.patch.object(host, "_get_user_role", return_value="admin"), \
             mock.patch.object(host, "_should_ignore_group_message", return_value=False), \
             mock.patch.object(host, "_apply_reply_context", side_effect=lambda text, _msg: text), \
             mock.patch.object(host, "enqueue", side_effect=queued):
            for topic in (11, 12):
                message = {"chat": {"id": self.binding.chat_id, "is_forum": True}, "from": {"id": 1},
                    "is_topic_message": True, "message_thread_id": topic, "message_id": 81, "text": "same request"}
                host.handle_message(copy.deepcopy(message))
                host.handle_message(copy.deepcopy(message))
        self.assertEqual(len(contexts), 2, "duplicate TG update executed more than once")
        self.assertEqual({ctx["team_id"] for ctx in contexts}, {"team_a", "team_b"})

    def test_wc1_default_alias_config_deletion_never_consults_legacy_history(self):
        self.doc["default_team_id"] = "team_a"
        self.write()
        allowed = {"bot": "main", "user_id": 1}
        stranger = {"bot": "main", "user_id": 2}
        self.assertTrue(self.rooms._room_access("lobby", allowed, "read"))
        self.assertFalse(self.rooms._room_access("lobby", stranger, "read"))
        request = types.SimpleNamespace(match_info={"room_id": "lobby"}, query={})
        auth = mock.AsyncMock(return_value=(True, stranger, "", 200))
        (self.bus / "team_config.json").unlink()
        with mock.patch.object(self.rooms.auth_mgr, "authenticate_request", auth), \
             mock.patch.object(self.ds, "resolve_tg_mirror", side_effect=AssertionError(
                 "deleted Team alias downgraded to legacy mirror history")) as legacy:
            response = asyncio.run(self.rooms.handle_get_room_messages(request))
        self.assertIn(response.status, (403, 404))
        legacy.assert_not_called()

    def test_wc1_default_alias_binding_deletion_never_uses_remaining_legacy_mirror(self):
        self.doc["default_team_id"] = "team_a"
        self.doc["mirror"] = {"chat_id": -123456789, "thread_id": 21, "enabled": True}
        self.write()
        stranger = {"bot": "main", "user_id": 2}
        self.assertFalse(self.rooms._room_access("lobby", stranger, "read"))
        del self.doc["team_mirrors"]["team_a"]
        self.write()
        request = types.SimpleNamespace(match_info={"room_id": "lobby"}, query={})
        auth = mock.AsyncMock(return_value=(True, stranger, "", 200))
        with mock.patch.object(self.rooms.auth_mgr, "authenticate_request", auth), \
             mock.patch.object(self.ds, "resolve_tg_mirror", side_effect=AssertionError(
                 "deleted default Team binding fell back to remaining legacy mirror")) as legacy:
            response = asyncio.run(self.rooms.handle_get_room_messages(request))
        self.assertIn(response.status, (403, 404))
        legacy.assert_not_called()

    def test_wc8_runpy_entry_installs_no_real_browser_guard(self):
        # Fresh interpreters cover both entry paths without cached browser imports.
        source = """
import importlib
import runpy
import sys
from scripts.verify_gate import (
    NoRealBrowserFinder, _UNITTEST_NO_REAL_BROWSER_RUNNER, install_no_real_browser_hook,
)

before = tuple(sys.meta_path)
if sys.argv[1] == 'import':
    module = vars(importlib.import_module('tests.test_wave_c_adversarial'))
else:
    module = runpy.run_path(sys.argv[2], run_name='wave_c_guard_probe')
assert tuple(sys.meta_path) == before, 'module import leaked a browser guard'
assert 'camoufox' not in sys.modules, 'cached browser would mask a missing guard'

for preinstalled in ('none', 'installer', 'runner'):
    external = None
    if preinstalled == 'installer':
        external = install_no_real_browser_hook()
    elif preinstalled == 'runner':
        # The gate runner defines a separate class, not the installer's finder type.
        exec(_UNITTEST_NO_REAL_BROWSER_RUNNER.split('unittest.main(')[0], {})
        external = sys.meta_path[0]
    baseline = tuple(sys.meta_path)
    module['setUpModule']()
    module['setUpModule']()
    try:
        guards = [finder for finder in sys.meta_path if isinstance(finder, NoRealBrowserFinder)]
        assert len(guards) == 1, 'module setup duplicated the browser guard'
        if preinstalled == 'installer':
            assert guards[0] is external, 'module setup replaced an external guard'
        try:
            importlib.import_module('camoufox')
        except ImportError as exc:
            assert 'NoRealBrowser hook' in str(exc), str(exc)
        else:
            raise AssertionError('module setup did not block real browser imports')
    finally:
        module['tearDownModule']()
    assert tuple(sys.meta_path) == baseline, 'module teardown changed unrelated guards'
    module['tearDownModule']()
    assert tuple(sys.meta_path) == baseline, 'repeated teardown changed unrelated guards'
    if external is not None:
        assert any(finder is external for finder in sys.meta_path), 'external guard removed'
        try:
            importlib.import_module('camoufox')
        except ImportError as exc:
            assert 'NoRealBrowser hook' in str(exc), str(exc)
        else:
            raise AssertionError('teardown disabled the external browser guard')
        sys.meta_path.remove(external)
assert tuple(sys.meta_path) == before, 'browser guard lifecycle leaked state'
"""
        for entry in ("import", "runpy"):
            with self.subTest(entry=entry):
                result = subprocess.run(
                    [sys.executable, "-B", "-c", source, entry, str(Path(__file__))],
                    capture_output=True, text=True, cwd=ROOT, timeout=30)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)



if __name__ == "__main__":
    unittest.main()

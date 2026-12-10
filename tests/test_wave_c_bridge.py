"""Wave C Bridge counterexamples. All transports and execution drivers are mocked."""
from __future__ import annotations
import json
import os
import subprocess
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "bridge")]
from scripts.verify_gate import NoRealBrowserFinder, install_no_real_browser_hook
import bridge as host
import bot_bus
import job_queue
import studio_ipc_handlers
import team_mirror_runtime as runtime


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


class WaveCBridge(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bus = self.root / "bus"
        self.bus.mkdir()
        (self.bus / "federation").mkdir()
        self.proj = self.root / "project_a"
        self.proj.mkdir()
        self.projb = self.root / "project_b"
        self.projb.mkdir()
        self.teams = {"teams": {"team_a": {"team_id": "team_a", "members": ["bot_a"]},
                                 "team_b": {"team_id": "team_b", "members": ["bot_a"]}}}
        (self.bus / "federation" / "teams.json").write_text(json.dumps(self.teams))
        acl = {"read": [{"bot_key": "main", "user_id": 1}, {"bot_key": "bot_a", "user_id": 1}],
               "write": [{"bot_key": "main", "user_id": 1}, {"bot_key": "bot_a", "user_id": 1}]}
        self.doc = {"team_mirrors": {"team_a": {"chat_id": -101, "thread_id": 11, "enabled": True,
                    "binding_generation": 1, "acl": acl, "default_project": "project_a", "default_workdir": str(self.proj)},
                "team_b": {"chat_id": -102, "thread_id": 12, "enabled": True,
                    "binding_generation": 1, "acl": acl, "default_project": "project_b", "default_workdir": str(self.projb)}}}
        self.write()
        self.projects = self.root / "projects"
        self.projects.mkdir()
        for pid, work in (("project_a", self.proj), ("project_b", self.projb)):
            (self.projects / (pid + ".json")).write_text(json.dumps({"id": pid, "workdir": str(work)}))
        self.patches = [mock.patch.object(host, "PROJECTS_DIR", str(self.projects)),
mock.patch.object(bot_bus, "BUS_DIR", str(self.bus)),
                        mock.patch.object(host, "list_agy_projects", return_value=[{"id": "project_a", "workdir": str(self.proj)}, {"id": "project_b", "workdir": str(self.projb)}]),
                        mock.patch.object(host, "_current_bot_handle", return_value="bot_a"),
                        mock.patch.object(host, "ALLOWED", {-101, -102}),
                        mock.patch.object(host, "_is_authorized", return_value=True)]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        self.q = job_queue.PersistentJobQueue(persist_path=str(self.root / "queue.json"), host=host._BRIDGE_HOST)
        p = mock.patch.object(host, "job_q", self.q)
        p.start()
        self.addCleanup(p.stop)
        self.binding = runtime.snapshot(host._BRIDGE_HOST).for_team("team_a")
        self.assertIsNotNone(self.binding)
        self.req = {"user_id": 1, "actor_username": "alice", "content": "hello", "channel": "team_mirror:team_a",
                    "team_id": "team_a", "bot_key": "main", "binding_generation": self.binding.generation,
                    "dispatch_turn": True, "mirror_human_to_tg": True}

    def write(self):
        (self.bus / "team_config.json").write_text(json.dumps(self.doc))

    def test_wc2_handler_selector_injection_and_membership(self):
        with mock.patch.object(host, "send", return_value=31) as send:
            for bad in ({"role": "admin"}, {"nested": {"chat_id": -102}}, {"default_workdir": "bad"},
                        {"channel": "team_mirror:unknown"}, {"team_id": "team_b"},
                        {"bot_key": "other"}, {"relay_sender": "remote", "dispatch_turn": True}):
                req = dict(self.req)
                req.update(bad)
                self.assertIn(host._studio_ipc_tg_group_send(req)[0], (400, 403, 409))
            send.assert_not_called()
            self.teams["teams"]["team_a"]["members"] = ["other"]
            (self.bus / "federation" / "teams.json").write_text(json.dumps(self.teams))
            self.assertIn(host._studio_ipc_tg_group_send(self.req)[0], (403, 409))

    def test_wc5_handler_queue_defaults_roundtrip(self):
        with mock.patch.object(host, "send", return_value=31):
            status, result = host._studio_ipc_tg_group_send(self.req)
        self.assertEqual(status, 202)
        self.assertTrue(result["queued"])
        rec = json.loads((self.root / "queue.json").read_text())["items"][0]
        self.assertEqual(rec["payload"]["override_workdir"], str(self.proj))
        item = self.q._deserialize_record(rec, host=host._BRIDGE_HOST)
        self.assertEqual(item[2], f"team_mirror:team_a:{self.binding.generation}")
        self.assertEqual(item[3][1]["team_context"]["project"], "project_a")
        self.doc["team_mirrors"]["team_a"]["enabled"] = False
        self.write()
        self.assertIsNone(self.q._deserialize_record(rec, host=host._BRIDGE_HOST))

    def test_wc5_queue_legacy_missing_context_rejected(self):
        rec = {"kind": "text", "chat_id": -101, "thread_id": 11, "scope_key": "-101:11", "payload": "old"}
        self.assertIsNone(self.q._deserialize_record(rec, host=host._BRIDGE_HOST))
        ctx = runtime.make_context(self.binding, "main", 1)
        with runtime.activate(ctx):
            self.q.put((-101, 11, "ignored", "new"))
        qid, item = self.q.get_entry()
        self.assertEqual(item[3][1]["team_context"], ctx)
        self.q.task_done(qid)

    def test_wc7_final_handler_revalidation(self):
        def mutate(*a, **kw):
            self.doc["team_mirrors"]["team_a"]["enabled"] = False
            self.write()
            return 31
        with mock.patch.object(host, "send", side_effect=mutate), mock.patch.object(bot_bus, "record_group_message") as record:
            status, result = host._studio_ipc_tg_group_send(self.req)
        self.assertEqual(status, 403)
        self.assertFalse(result["queued"])
        self.assertTrue(self.q.empty())
        record.assert_not_called()

    def test_wc7_transport_topic_no_downgrade_and_revocation(self):
        ctx = runtime.make_context(self.binding, "main", 1)
        response = types.SimpleNamespace(status_code=400, json=lambda: {"ok": False, "description": "message thread not found"})
        with mock.patch.object(host.http_session, "post", return_value=response) as post:
            with runtime.activate(ctx):
                host.tg_send_in_route("sendMessage", -101, thread_id=11, text="x")
            self.assertEqual(post.call_count, 1)
            with runtime.activate(ctx):
                with self.assertRaises(runtime.TeamAccessRevoked):
                    host.tg("sendMessage", chat_id=-101, text="root downgrade")
            self.doc["team_mirrors"]["team_a"]["enabled"] = False
            self.write()
            with runtime.activate(ctx):
                with self.assertRaises(runtime.TeamAccessRevoked):
                    host.tg_send_in_route("sendMessage", -101, thread_id=11, text="stale")
            self.assertEqual(post.call_count, 1)

    def test_wc6_timeout_never_queued(self):
        with mock.patch.object(host.http_session, "post", side_effect=TimeoutError("uncertain")) as post:
            status, result = host._studio_ipc_tg_group_send(self.req)
        self.assertEqual(status, 502)
        self.assertEqual(result["code"], "reconciliation_required")
        self.assertFalse(result["queued"])
        self.assertTrue(self.q.empty())
        self.assertEqual(post.call_count, 1)

    def test_wc6_ledger_identity_team_generation(self):
        a = runtime.make_context(self.binding, "main", 1)
        b = runtime.make_context(runtime.snapshot(host._BRIDGE_HOST).for_team("team_b"), "main", 1)
        with runtime.activate(a):
            first = bot_bus.record_group_message(-101, msg_id=7, thread_id=11, text="same")
            duplicate = bot_bus.record_group_message(-101, msg_id=7, thread_id=11, text="same")
        with runtime.activate(b):
            other = bot_bus.record_group_message(-102, msg_id=7, thread_id=12, text="same")
        self.assertEqual(first["team_id"], "team_a")
        self.assertIsNone(duplicate)
        self.assertEqual(other["team_id"], "team_b")

    def test_wc4_bus_parent_and_fifo_bounded(self):
        link = self.root / "link"
        link.symlink_to(self.bus, target_is_directory=True)
        ok, _, _ = studio_ipc_handlers._read_team_config_no_symlink(str(link))
        self.assertFalse(ok)
        (self.bus / "team_config.json").unlink()
        os.mkfifo(self.bus / "team_config.json")
        ok, _, _ = studio_ipc_handlers._read_team_config_no_symlink(str(self.bus))
        self.assertFalse(ok)

    def test_wc8_legacy_handler_unchanged(self):
        req = {"user_id": 1, "content": "legacy", "dispatch_turn": False, "mirror_human_to_tg": True}
        with mock.patch.object(host, "_resolve_studio_mirror_target", return_value=(-101, 11)), mock.patch.object(host, "send", return_value=32):
            self.assertEqual(host._studio_ipc_tg_group_send(req)[0], 202)

    def test_wc5_actual_handle_message_captures_before_record(self):
        msg = {"chat": {"id": -101, "is_forum": True}, "from": {"id": 1}, "message_thread_id": 11, "message_id": 9, "text": "hello"}
        contexts = []
        with mock.patch.object(host, "_get_user_role", return_value="admin"), mock.patch.object(host, "_record_human_group_msg", side_effect=lambda m: contexts.append(runtime.current()) or ""), mock.patch.object(host, "_should_ignore_group_message", return_value=True):
            host.handle_message(msg)
        self.assertEqual(contexts[0]["team_id"], "team_a")
        self.doc["team_mirrors"]["team_a"]["enabled"] = False
        self.write()
        with mock.patch.object(host, "_record_human_group_msg") as record:
            host.handle_message(msg)
            record.assert_not_called()

    def test_wc6_actual_ingress_and_ipc_durable_reservations(self):
        msg = {"chat": {"id": -101, "is_forum": True}, "from": {"id": 1}, "message_thread_id": 11, "message_id": 91, "text": "same"}
        with mock.patch.object(host, "_get_user_role", return_value="admin"), mock.patch.object(host, "_record_human_group_msg") as record, mock.patch.object(host, "_should_ignore_group_message", return_value=True):
            host.handle_message(msg)
            host.handle_message(msg)
            self.assertEqual(record.call_count, 1)
            # Reset only volatile runtime memory: durable claim still rejects.
            runtime._SEEN_PAIRS.clear()
            host.handle_message(msg)
            self.assertEqual(record.call_count, 1)
            host.handle_message(dict(msg, message_id=92))
            self.assertEqual(record.call_count, 2)
        req = dict(self.req, mirror_human_to_tg=False, origin_msg_id=50)
        self.assertEqual(host._studio_ipc_tg_group_send(req)[0], 202)
        self.assertEqual(host._studio_ipc_tg_group_send(req)[0], 409)
        self.assertEqual(self.q.qsize(), 1)
        ctx = runtime.make_context(self.binding, "main", 1)
        self.assertTrue(runtime.reserve(host._BRIDGE_HOST, ctx, "execution", "telegram:50"))
        runtime._SEEN_PAIRS.clear()
        self.assertFalse(runtime.reserve(host._BRIDGE_HOST, ctx, "execution", "telegram:50"))

    def test_wc6_claim_survives_fresh_process(self):
        ctx = runtime.make_context(self.binding, "main", 1)
        ctx["turn_id"] = "telegram:500"
        self.assertTrue(runtime.reserve(host._BRIDGE_HOST, ctx, "execution", ctx["turn_id"]))
        script = """import json,sys,types
sys.path[:0] = [sys.argv[1], sys.argv[1] + '/bridge']
from scripts.verify_gate import install_no_real_browser_hook
install_no_real_browser_hook()
import team_mirror_runtime as r
h=types.SimpleNamespace(bot_bus=types.SimpleNamespace(BUS_DIR=sys.argv[2]), PROJECTS_DIR=sys.argv[3], _current_bot_handle=lambda:'bot_a', ALLOWED={-101,-102}, _is_authorized=lambda cid:True)
c=json.loads(sys.argv[4])
assert r.reserve(h,c,'execution',c['turn_id']) is False
"""
        result = subprocess.run([sys.executable, "-B", "-c", script, str(ROOT), str(self.bus), str(self.projects), json.dumps(ctx)], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wc4_cold_process_unreadable_policy_never_downgrades(self):
        script = """import json,sys
from unittest import mock
sys.path[:0] = [sys.argv[1], sys.argv[1] + '/bridge']
from scripts.verify_gate import install_no_real_browser_hook
install_no_real_browser_hook()
import bridge as h
import bot_bus,team_mirror_runtime as r
msg={'chat':{'id':-101,'is_forum':True},'from':{'id':1},'message_thread_id':11,'message_id':800,'text':'hello'}
assert not r._SEEN_PAIRS
with mock.patch.object(bot_bus,'BUS_DIR',sys.argv[2]), mock.patch.object(h,'PROJECTS_DIR',sys.argv[3]), mock.patch.object(h,'_current_bot_handle',return_value='bot_a'), mock.patch.object(h,'ALLOWED',{-101}), mock.patch.object(h,'_is_authorized',return_value=True), mock.patch.object(h,'_get_user_role',return_value='admin'), mock.patch.object(h,'_should_ignore_group_message',return_value=True), mock.patch.object(h,'_record_human_group_msg') as ledger, mock.patch.object(h,'enqueue') as enqueue, mock.patch.object(h,'send') as send:
    h.handle_message(msg)
    assert ledger.call_count==int(sys.argv[4]), (ledger.call_count,sys.argv[4])
    enqueue.assert_not_called()
    send.assert_not_called()
"""
        cases = (("malformed", "{", True, 0), ("missing", None, True, 0),
                 ("removed_namespace", "{}", True, 0), ("never_configured", "{}", False, 1),
                 ("malformed_unmarked", "{", False, 0), ("symlink", None, False, 0),
                 ("fifo", None, False, 0), ("missing_legacy", None, False, 1))
        for name, config, marked, ledger_count in cases:
            with self.subTest(name=name):
                bus = self.root / ("cold_" + name)
                bus.mkdir()
                if marked:
                    (bus / ".team_mirrors.enabled").write_text(json.dumps({"enabled": True}))
                if name == "symlink":
                    (bus / "team_config.json").symlink_to(self.bus / "team_config.json")
                elif name == "fifo":
                    os.mkfifo(bus / "team_config.json")
                elif config is not None:
                    (bus / "team_config.json").write_text(config)
                result = subprocess.run([sys.executable, "-B", "-c", script, str(ROOT), str(bus), str(self.projects), str(ledger_count)], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_wc7_busy_fastlane_and_delegate_fail_closed(self):
        ctx = runtime.make_context(self.binding, "main", 1)
        ctx["turn_id"] = "telegram:99"
        with runtime.activate(ctx), mock.patch.object(host, "_describe_active_busy_task", return_value=(True, "busy", 0)), mock.patch.object(host, "BUS_FAST_CHAT_ENABLED", True), mock.patch.object(host, "_is_fast_chat_candidate", return_value=True), mock.patch.object(host, "send", return_value=10), mock.patch.object(host.threading, "Thread") as thread:
            host.enqueue(-101, "hello", thread_id=11, origin_msg_id=99, user_id=1, allow_preempt=False)
            thread.assert_not_called()
            self.assertEqual(self.q.qsize(), 1)
            host.cmd_delegate(-101, "@" + "bot_a unsafe", thread_id=11)
            thread.assert_not_called()
            self.assertEqual(self.q.qsize(), 1)

    def test_wc6_request_id_prevents_second_mirror(self):
        req = dict(self.req, request_id="request_a")
        with mock.patch.object(host, "send", return_value=90) as send:
            self.assertEqual(host._studio_ipc_tg_group_send(req)[0], 202)
            self.assertEqual(host._studio_ipc_tg_group_send(req)[0], 409)
            send.assert_called_once()
        self.assertEqual(self.q.qsize(), 1)

    def test_wc7_exact_topic_one_transport(self):
        self.doc["team_mirrors"]["team_a"]["thread_id"] = 1
        self.write()
        ctx = runtime.make_context(runtime.snapshot(host._BRIDGE_HOST).for_team("team_a"), "main", 1)
        response = types.SimpleNamespace(status_code=200, json=lambda: {"ok": True, "result": {"message_id": 88}})
        with runtime.activate(ctx), mock.patch.object(host.http_session, "post", return_value=response) as post:
            host.tg_send_in_route("sendMessage", -101, thread_id=1, text="topic one")
            self.assertEqual(post.call_args.kwargs["json"]["message_thread_id"], 1)


    def _callback(self, data="action:files", chat=-101, thread=11, mid=99):
        return {"id": "synthetic_callback", "from": {"id": 1}, "data": data,
                "message": {"message_id": mid, "message_thread_id": thread,
                            "chat": {"id": chat, "is_forum": True}}}

    def _issued_callback(self, action="action:files", binding=None):
        ctx = runtime.make_context(binding or self.binding, "bot_a", 1)
        with runtime.activate(ctx):
            kb = runtime.bind_callback_markup(host._BRIDGE_HOST,
                {"inline_keyboard": [[{"text": "file", "callback_data": action}]]})
        return self._callback(kb["inline_keyboard"][0][0]["callback_data"])

    def test_round3_b1_files_get_and_cid_never_inherit_legacy(self):
        (self.proj / "only_a.txt").write_text("TEAM_A")
        (self.projb / "only_b.txt").write_text("TEAM_B")
        fake_state = {"scopes": {"-101:11": {"workdir": str(self.projb), "project": "project_b",
                       "conversation_id": "legacy_b"}}, "conversation_id": "global_cid"}
        a = runtime.make_context(self.binding, "bot_a", 1)
        b = runtime.make_context(runtime.snapshot(host._BRIDGE_HOST).for_team("team_b"), "bot_a", 1)
        response = types.SimpleNamespace(json=lambda: {"ok": True})
        with mock.patch.object(host, "state", fake_state), mock.patch.object(host, "WORKDIR", str(self.projb)), mock.patch.object(host, "send") as send, mock.patch.object(host, "send_file", return_value=response) as file:
            with runtime.activate(a):
                self.assertEqual(host.current_workdir("-101:11"), str(self.proj))
                self.assertEqual(host.current_project("-101:11"), "project_a")
                self.assertIsNone(host.get_scope_state("-101:11")["conversation_id"])
                host.update_scope_state("-101:11", conversation_id="cid_a")
                host.cmd_files(-101, "", thread_id=11, scope_key="-101:11")
                self.assertIn("only_a.txt", send.call_args.args[1])
                self.assertNotIn("only_b.txt", send.call_args.args[1])
                host.cmd_get(-101, "only_a.txt", thread_id=11)
                self.assertEqual(file.call_args.kwargs["file_bytes"], b"TEAM_A")
                self.assertEqual(file.call_args.args[1], str(self.proj / "only_a.txt"))
                with self.assertRaises(runtime.TeamAccessRevoked):
                    host.cmd_get(-101, str(self.projb / "only_b.txt"), thread_id=11)
                with self.assertRaises(runtime.TeamAccessRevoked):
                    host.cmd_get(-101, "../project_b/only_b.txt", thread_id=11)
            with runtime.activate(b):
                self.assertEqual(host.current_workdir("-101:11"), str(self.projb))
                self.assertIsNone(host.get_scope_state("-101:11")["conversation_id"])
                host.update_scope_state(conversation_id="cid_b")
            with runtime.activate(a):
                self.assertEqual(host.get_scope_state()["conversation_id"], "cid_a")
                self.assertEqual(host.scope_key_for(-101, 11), f"team_mirror:team_a:{a['binding_generation']}")
            self.assertEqual(fake_state["scopes"]["-101:11"]["conversation_id"], "legacy_b")
            self.assertEqual(file.call_count, 1)

    def test_round3_b1_files_get_callback_use_current_team_root(self):
        (self.proj / "only_a.txt").write_text("TEAM_A")
        (self.projb / "only_b.txt").write_text("TEAM_B")
        response = types.SimpleNamespace(json=lambda: {"ok": True})
        with mock.patch.object(host, "_get_user_role", return_value="admin"), mock.patch.object(host, "tg") as tg, mock.patch.object(host, "send") as send, mock.patch.object(host, "send_file", return_value=response) as file:
            host.handle_callback(self._issued_callback())
            self.assertIn("only_a.txt", send.call_args.args[1])
            self.assertNotIn("only_b.txt", send.call_args.args[1])
            host.handle_callback(self._issued_callback("get:only_a.txt"))
            self.assertEqual(file.call_args.kwargs["file_bytes"], b"TEAM_A")
            file.reset_mock()
            send.reset_mock()
            tg.reset_mock()
            host.handle_callback(self._issued_callback("get:" + str(self.projb / "only_b.txt")))
            file.assert_not_called()
            send.assert_not_called()

    def test_round3_b1_project_replacement_and_symlink_rejected(self):
        (self.proj / "a.txt").write_text("TEAM_A")
        (self.projb / "b.txt").write_text("TEAM_B")
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        (self.proj / "escape").symlink_to(self.projb, target_is_directory=True)
        (self.proj / "file_link").symlink_to(self.projb / "b.txt")
        with runtime.activate(ctx), mock.patch.object(host, "send") as send, mock.patch.object(host, "send_file") as file:
            for name in ("escape/b.txt", "file_link"):
                with self.assertRaises(runtime.TeamAccessRevoked):
                    host.cmd_get(-101, name, thread_id=11)
            host.cmd_files(-101, "", thread_id=11)
            self.assertNotIn("b.txt", send.call_args.args[1])
            self.assertNotIn("file_link", send.call_args.args[1])
            send.reset_mock()
            moved = self.root / "old_project_a"
            self.proj.rename(moved)
            self.proj.mkdir()
            (self.proj / "a.txt").write_text("REPLACED")
            for fn, arg in ((host.cmd_files, ""), (host.cmd_get, "a.txt")):
                with self.assertRaises(runtime.TeamAccessRevoked):
                    fn(-101, arg, thread_id=11)
            file.assert_not_called()
            send.assert_not_called()

    def test_round3_b1_transport_snapshots_and_revalidates_before_send(self):
        import tg_transport
        (self.proj / "a.txt").write_text("TEAM_A")
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        response = types.SimpleNamespace(status_code=200, json=lambda: {"ok": True})
        captured = []
        def sink(*args, **kwargs):
            captured.append(kwargs["files"]["document"][1].read())
            return response
        with runtime.activate(ctx), mock.patch.object(host.http_session, "post", side_effect=sink) as post:
            tg_transport.send_file(-101, str(self.proj / "a.txt"), thread_id=11)
            self.assertEqual(captured, [b"TEAM_A"])
            self.doc["team_mirrors"]["team_a"]["enabled"] = False
            self.write()
            with self.assertRaises(runtime.TeamAccessRevoked):
                tg_transport.send_file(-101, str(self.proj / "a.txt"), thread_id=11)
            self.assertEqual(post.call_count, 1)

    def test_round3_b1_multipart_invalid_topic_never_retries_general(self):
        import tg_transport
        (self.proj / "a.txt").write_text("TEAM_A")
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        response = types.SimpleNamespace(status_code=400, json=lambda: {"ok": False, "description": "message thread not found"})
        with runtime.activate(ctx), mock.patch.object(host.http_session, "post", return_value=response) as post:
            tg_transport.send_file(-101, str(self.proj / "a.txt"), thread_id=11)
            self.assertEqual(post.call_count, 1)
            self.assertEqual(post.call_args.kwargs["data"]["message_thread_id"], 11)

    def test_round3_b3_actual_files_transport_issues_generation_bound_buttons(self):
        (self.proj / "a.txt").write_text("TEAM_A")
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        response = types.SimpleNamespace(status_code=200, json=lambda: {"ok": True, "result": {"message_id": 99}})
        with runtime.activate(ctx), mock.patch.object(host.http_session, "post", return_value=response) as post:
            host.cmd_files(-101, "", thread_id=11)
            markup = post.call_args.kwargs["json"]["reply_markup"]
            token = markup["inline_keyboard"][0][0]["callback_data"]
            self.assertRegex(token, r"^tmcb:[0-9a-f]{32}$")
        with runtime.callback_context(host._BRIDGE_HOST, self._callback(token)) as cb:
            self.assertEqual(cb["data"], "get:a.txt")
            self.assertEqual(runtime.current()["team_id"], "team_a")

    def test_round3_b1_hardlinks_and_listing_width_fail_closed(self):
        (self.projb / "external.txt").write_text("TEAM_B")
        os.link(self.projb / "external.txt", self.proj / "hardlink.txt")
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        with runtime.activate(ctx), mock.patch.object(host, "send_file") as send:
            with self.assertRaises(runtime.TeamAccessRevoked):
                host.cmd_get(-101, "hardlink.txt", thread_id=11)
            self.assertNotIn("hardlink.txt", [name for name, size in runtime.workspace_files(host._BRIDGE_HOST)])
            send.assert_not_called()
        with runtime.activate(ctx):
            with self.assertRaises(runtime.TeamAccessRevoked):
                runtime.bind_callback_markup(host._BRIDGE_HOST, {"inline_keyboard": [[{"text":"x","callback_data":"get:x"}]] * 65})

    def test_round3_b1_module_command_export_guard_and_legacy_passthrough(self):
        import browser_panel
        self.assertIs(host.cmd_browser, browser_panel.cmd_browser)
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        with runtime.activate(ctx), mock.patch.object(host, "send") as send, mock.patch.object(host, "build_browser_panel") as panel:
            browser_panel.cmd_browser(-101, "status", thread_id=11)
            panel.assert_not_called()
            send.assert_called_once()
        # A non-bridge module has no _BRIDGE_HOST global; legacy calls must
        # retain their original behavior without looking up a Team host.
        original = mock.Mock(return_value="legacy")
        original.__name__ = "cmd_external"
        self.assertEqual(runtime.wrap_command(original)(1, "status"), "legacy")
        original.assert_called_once_with(1, "status")

    def test_round3_b1_unadapted_commands_fail_closed(self):
        ctx = runtime.make_context(self.binding, "bot_a", 1)
        with runtime.activate(ctx), mock.patch.object(host, "send") as send, mock.patch.object(host, "cmd_sessions") as sessions, mock.patch.object(host, "cmd_resume") as resume, mock.patch.object(host, "_record_human_group_msg") as ledger:
            for cmd in ("/sessions", "/resume legacy", "/project project_b", "/cd /outside"):
                host.handle_message.__wrapped__({"chat": {"id": -101}, "text": cmd})
            sessions.assert_not_called()
            resume.assert_not_called()
            ledger.assert_not_called()
            self.assertEqual(send.call_count, 4)

    def test_round3_b3_callbacks_revoked_before_any_effect(self):
        issued = self._issued_callback()
        original_doc = json.loads(json.dumps(self.doc))
        original_teams = json.loads(json.dumps(self.teams))
        cases = ("acl", "member", "disabled", "generation", "whitelist")
        for case in cases:
            with self.subTest(case=case):
                self.doc = json.loads(json.dumps(original_doc))
                self.teams = json.loads(json.dumps(original_teams))
                if case == "acl":
                    self.doc["team_mirrors"]["team_a"]["acl"] = {}
                if case == "member":
                    self.teams["teams"]["team_a"]["members"] = []
                if case == "disabled":
                    self.doc["team_mirrors"]["team_a"]["enabled"] = False
                if case == "generation":
                    self.doc["team_mirrors"]["team_a"]["binding_generation"] += 1
                self.write()
                (self.bus / "federation" / "teams.json").write_text(json.dumps(self.teams))
                allowed = {-102} if case == "whitelist" else {-101, -102}
                with mock.patch.object(host, "ALLOWED", allowed), mock.patch.object(host, "_get_user_role", return_value="admin"), mock.patch.object(host, "tg") as tg, mock.patch.object(host, "send") as send, mock.patch.object(host, "cmd_files") as files, mock.patch.object(host, "update_scope_state") as update:
                    host.handle_callback(issued)
                    tg.assert_not_called()
                    send.assert_not_called()
                    files.assert_not_called()
                    update.assert_not_called()

    def test_round3_b3_raw_forged_and_unadapted_callback_denied(self):
        for cb in (self._callback(), self._callback("get:secret"), self._callback("tmcb:" + "0" * 32), self._callback("action:files;team_id=team_a;generation=1"), self._issued_callback("project:project_b")):
            with mock.patch.object(host, "_get_user_role", return_value="admin"), mock.patch.object(host, "tg") as tg, mock.patch.object(host, "send") as send, mock.patch.object(host, "cmd_files") as files, mock.patch.object(host, "update_scope_state") as update:
                host.handle_callback(cb)
                tg.assert_not_called()
                send.assert_not_called()
                files.assert_not_called()
                update.assert_not_called()

    def test_round3_b3_answer_callback_and_edit_have_final_guard(self):
        issued = self._issued_callback()
        response = types.SimpleNamespace(status_code=200, json=lambda: {"ok": True})
        with runtime.callback_context(host._BRIDGE_HOST, issued), mock.patch.object(host.http_session, "post", return_value=response) as post:
            host.tg("answerCallbackQuery", callback_query_id="synthetic_callback")
            self.assertEqual(post.call_count, 1)
            self.doc["team_mirrors"]["team_a"]["binding_generation"] += 1
            self.write()
            for method, kwargs in (("answerCallbackQuery", {"callback_query_id": "synthetic_callback"}), ("editMessageText", {"chat_id": -101, "message_id": 99, "text": "no"})):
                with self.assertRaises(runtime.TeamAccessRevoked):
                    host.tg(method, **kwargs)
            self.assertEqual(post.call_count, 1)

    def test_round3_b1_shared_upload_paths_fail_closed(self):
        msg = {"chat": {"id": -101, "is_forum": True}, "from": {"id": 1},
               "message_thread_id": 11, "message_id": 801,
               "document": {"file_id": "synthetic", "file_name": "a.txt"}}
        with mock.patch.object(host, "send") as send, mock.patch.object(host, "tg_download") as download, mock.patch.object(host, "_record_human_group_msg") as ledger:
            host.handle_media(msg)
            host.handle_voice(dict(msg, message_id=802, voice={"file_id": "synthetic"}))
            download.assert_not_called()
            ledger.assert_not_called()
            self.assertEqual(send.call_count, 2)

    def test_round3_b2_cold_subprocess_ingress_and_queue_delete_rebind(self):
        from team_mirrors import set_team_mirror, delete_team_mirror
        script = """import sys
from unittest import mock
sys.path[:0]=[sys.argv[1],sys.argv[1]+'/bridge']
from scripts.verify_gate import install_no_real_browser_hook
install_no_real_browser_hook()
import bridge as h
import bot_bus,team_mirror_runtime as r,job_queue
assert not r._SEEN_PAIRS
msg={'chat':{'id':-101,'is_forum':True},'from':{'id':1},'message_thread_id':11,'message_id':701,'text':'hello'}
with mock.patch.object(bot_bus,'BUS_DIR',sys.argv[2]), mock.patch.object(h,'PROJECTS_DIR',sys.argv[3]), mock.patch.object(h,'_current_bot_handle',return_value='bot_a'), mock.patch.object(h,'ALLOWED',{-101,-102}), mock.patch.object(h,'_is_authorized',return_value=True), mock.patch.object(h,'_get_user_role',return_value='admin'), mock.patch.object(h,'_record_human_group_msg') as ledger, mock.patch.object(h,'enqueue') as enqueue, mock.patch.object(h,'send') as send, mock.patch.object(h,'tg') as tg:
    h.handle_message(msg)
    h.handle_callback({'id':'cb','from':{'id':1},'data':'action:files','message':msg})
    q=job_queue.PersistentJobQueue(persist_path=sys.argv[4],host=h._BRIDGE_HOST)
    rec={'kind':'text','chat_id':-101,'thread_id':11,'scope_key':'-101:11','payload':'legacy queued'}
    assert q._deserialize_record(rec,host=h._BRIDGE_HOST) is None
    ledger.assert_not_called();enqueue.assert_not_called();send.assert_not_called();tg.assert_not_called()
"""
        original = dict(self.doc["team_mirrors"]["team_a"])
        for mode in ("delete", "rebind"):
            with self.subTest(mode=mode):
                set_team_mirror(str(self.bus), "team_a", original, projects={"project_a":str(self.proj),"project_b":str(self.projb)})
                if mode == "delete":
                    delete_team_mirror(str(self.bus), "team_a")
                else:
                    set_team_mirror(str(self.bus), "team_a", dict(original, thread_id=13), projects={"project_a":str(self.proj),"project_b":str(self.projb)})
                result = subprocess.run([sys.executable, "-B", "-c", script, str(ROOT), str(self.bus), str(self.projects), str(self.root / "cold_queue.json")], capture_output=True, text=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_round3_b2_retired_pair_queue_and_ingress_do_not_downgrade(self):
        from team_mirrors import delete_team_mirror
        delete_team_mirror(str(self.bus), "team_a")
        runtime._SEEN_PAIRS.clear()
        rec = {"kind": "text", "chat_id": -101, "thread_id": 11, "scope_key": "-101:11", "payload": "old"}
        self.assertIsNone(self.q._deserialize_record(rec, host=host._BRIDGE_HOST))
        with mock.patch.object(host, "_get_user_role", return_value="admin"), mock.patch.object(host, "_record_human_group_msg") as ledger, mock.patch.object(host, "send") as send, mock.patch.object(host, "enqueue") as enqueue:
            host.handle_message({"chat": {"id": -101, "is_forum": True}, "from": {"id": 1}, "message_id": 501,
                "message_thread_id": 11, "text": "hello"})
            ledger.assert_not_called()
            send.assert_not_called()
            enqueue.assert_not_called()


if __name__ == "__main__":
    unittest.main()

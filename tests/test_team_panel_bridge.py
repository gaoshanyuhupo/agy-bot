"""Offline TP5/TP7/TP8 tests of the real bridge panel integration.

Only selected AST function definitions are executed: importing the live bridge
would initialize runtime state and is deliberately forbidden by this harness.
No import hooks, network calls, services, or live Bot Bus files are involved.
"""
from __future__ import annotations

import ast
from contextlib import nullcontext
import dataclasses
import hashlib
import html
import importlib.util
import os
from pathlib import Path
import re
import sys
import types
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
BRIDGE_SOURCE = ROOT / "bridge" / "bridge.py"


def _safe_module(name, filename):
    """Load a stdlib-only leaf module without importing bridge/__init__.py."""
    spec = importlib.util.spec_from_file_location(name, ROOT / "bridge" / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


panel = _safe_module("_team_panel_bridge_test_leaf", "team_panel.py")
access = _safe_module("_team_panel_bridge_test_access", "access_control.py")


class _Host:
    def __init__(self, namespace):
        self.namespace = namespace

    def __getattr__(self, name):
        try:
            return self.namespace[name]
        except KeyError as exc:
            raise AttributeError(name) from exc


def _fake_function(name, globals_dict):
    def template(*args, **kwargs):
        return None
    return types.FunctionType(template.__code__, globals_dict, name=name)


def _extract_functions(path, namespace, names):
    source = path.read_text()
    tree = ast.parse(source, filename=str(path))
    definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name in names]
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(path), "exec"), namespace)


def _extract_bridge(namespace):
    tree = ast.parse(BRIDGE_SOURCE.read_text(), filename=str(BRIDGE_SOURCE))
    names = {
        "_role_badge", "_format_bot_model_badge", "_format_bot_model_button_label",
        "_team_bot_token", "_resolve_team_bot_token", "build_team_panel",
        "_team_panel_selection", "_emit_team_panel", "_handle_team_callback",
        "_execute_team_callback",
    }
    # Include all dedicated helper functions as their names evolve, but never
    # module-level assignments/imports or the callback dispatcher's live paths.
    definitions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                   and (node.name in names or node.name.startswith("_team_panel_"))]
    isolated = ast.Module(body=definitions, type_ignores=[])
    exec(compile(isolated, str(BRIDGE_SOURCE), "exec"), namespace)


def _row(handle, *, remote=False, **extra):
    return {
        "handle": handle, "display_name": handle, "role": "worker",
        "online": True, "busy": False, "queue_depth": 0,
        "default_workdir": "/project", "model_mode": "default",
        "federated": remote, **extra,
    }


def _buttons(keyboard):
    return [button for row in keyboard["inline_keyboard"] for button in row]


class TeamPanelBridge(unittest.TestCase):
    def setUp(self):
        self.roster = [_row("local_bot"), _row("example_bot", remote=True)]
        self.config = {"bots": {"local_bot": {"role": "worker"}}}
        self.bus = types.SimpleNamespace(
            MODEL_MODE_DEFAULT="default", MODEL_MODE_FOLLOW="follow",
            MODEL_MODE_CUSTOM="custom", normalize_handle=lambda value: str(value or "").strip().lstrip("@").lower(),
            load_team_config=mock.Mock(side_effect=lambda: self.config),
            list_local_bot_handles=mock.Mock(side_effect=lambda: set(self.config["bots"])),
            list_roster=mock.Mock(side_effect=lambda **kw: self.roster),
            list_jobs=mock.Mock(return_value=[]),
        )
        self.writes = {}
        for name in ("set_bot_role", "set_role", "promote_sole_coordinator", "set_all_peers",
                     "update_bot_config", "set_bot_model", "retry_job", "set_mirror"):
            self.writes[name] = mock.Mock(name=name)
            setattr(self.bus, name, self.writes[name])
        self.selection = self.make_selection()
        self.sent = []
        self.transport = []
        self.role = "admin"
        self.role_calls = []
        self.policy_readable = True
        self.policy_write = True
        self.snapshot = types.SimpleNamespace(
            readable=True, namespace_present=True, activation_known=True,
            global_admin=lambda *args: self.policy_write,
            allows=lambda *args: self.policy_write if args[-1] == "write" else self.policy_readable,
        )
        self.runtime = types.SimpleNamespace(
            snapshot=lambda host: self.snapshot,
            policy=types.SimpleNamespace(policy_lock=lambda bus_dir: nullcontext()),
        )
        self.ns = {
            "__name__": "_isolated_team_panel_bridge", "team_panel": panel,
            "bot_bus": self.bus, "access_control": access,
            "team_mirror_runtime": self.runtime, "_effective_bus_dir": lambda: "/offline/bus",
            "_resolve_target_bot_driver": lambda *args, **kwargs: "agy",
            "_resolve_model_cb_token": mock.Mock(return_value=None),
            "html_mod": html, "hashlib": hashlib, "re": re, "os": os,
            "HOME": "/tmp/offline", "ALLOWED": {-101, 1},
            "_TEAM_BOT_CB_MAP": {}, "_TEAM_PANEL_REGISTRY": panel.PanelRegistry(),
            "_current_bot_handle": lambda: "local_bot",
            "_current_bot_cfg": lambda: self.config["bots"].get("local_bot", {}),
            "_get_user_role": self.get_role,
            "_normalize_thread_id": lambda value: value if type(value) is int and value > 0 else None,
            "_format_scope_badge": lambda cid, tid: f"{cid}:{tid}",
            "_fmt_usd": lambda value: str(value), "scope_key_for": lambda cid, tid: f"{cid}:{tid}",
            "send": self.send, "tg": self.tg, "_tg_ok": lambda result: bool(result.get("ok")),
            "_publish_bot_heartbeat": mock.Mock(), "invalidate_session": mock.Mock(),
            "register_bot_commands_async": mock.Mock(), "log": mock.Mock(),
            "_set_team_bot_model": mock.Mock(),
            "build_team_model_panel": mock.Mock(return_value=("model", {"inline_keyboard": []})),
        }
        self.ns["_BRIDGE_HOST"] = _Host(self.ns)
        _extract_bridge(self.ns)
        self.runtime_ns = {"__name__": "_isolated_team_panel_runtime_test", "re": re,
                           "functools": __import__("functools"),
                           "TeamAccessRevoked": type("TeamAccessRevoked", (Exception,), {})}
        _extract_functions(ROOT / "bridge" / "team_mirror_runtime.py", self.runtime_ns,
                           {"_handle", "_panel_command", "wrap_ingress", "wrap_command"})
        self.resolve = mock.Mock(side_effect=lambda *args, **kwargs: self.selection)
        self.patch = mock.patch.object(panel, "resolve", self.resolve)
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def make_selection(self, *, roster=None, members=None, **overrides):
        rows = self.roster if roster is None else roster
        values = dict(team_id="team_a", chat_id=-101, thread_id=11, user_id=1,
                      view="team_a", local_handle="local_bot",
                      members=tuple(row["handle"] for row in rows) if members is None else members,
                      roster=tuple(rows), jobs=(), policy_fingerprint="policy-v1", label="Team A")
        values.update(overrides)
        return panel.PanelSelection(**values)

    def get_role(self, chat_id, from_user=None, allow_uid_fallback=False):
        self.role_calls.append((chat_id, from_user, allow_uid_fallback))
        return self.role

    def send(self, *args, **kwargs):
        self.sent.append((args, kwargs))
        return 9001

    def tg(self, method, **kwargs):
        self.transport.append((method, kwargs))
        return {"ok": True, "result": {"message_id": kwargs.get("message_id", 9001)}}

    def assert_no_writes(self):
        for spy in self.writes.values():
            spy.assert_not_called()
        self.ns["_set_team_bot_model"].assert_not_called()

    def raw_keyboard(self, page=0):
        return self.ns["build_team_panel"]("-101:11", selection=self.selection, page=page)

    def issue(self, data, *, target=None, page=0):
        registry = self.ns["_TEAM_PANEL_REGISTRY"]
        scope = registry.create_scope(self.selection, view=self.selection.view, page=page)
        keyboard = registry.wrap_keyboard(scope, {"inline_keyboard": [[{
            "text": "test", "callback_data": data, "_panel_target": target,
        }]]})
        registry.bind_message(scope, 9001)
        return keyboard["inline_keyboard"][0][0]["callback_data"]

    def callback(self, data, *, chat_id=-101, thread_id=11, msg_id=9001, from_user=None):
        return self.ns["_handle_team_callback"](
            "callback-test", chat_id, thread_id, f"{chat_id}:{thread_id}", msg_id, data,
            from_user={"id": 1, "is_bot": False} if from_user is None else from_user,
        )

    def test_tp5_requires_resolved_selection(self):
        with self.assertRaises(panel.PanelDenied):
            self.ns["build_team_panel"]("-101:11")
        self.bus.list_roster.assert_not_called()
        self.bus.list_jobs.assert_not_called()

    def test_tp5_all_sixty_roster_entries_have_bounded_reachable_pages(self):
        self.roster = [_row(f"bot_{index:02d}", remote=index >= 30) for index in range(60)]
        self.config = {"bots": {row["handle"]: {"role": "worker"} for row in self.roster[:30]}}
        self.selection = self.make_selection()
        seen = set()
        for page_num in range(8):
            text, keyboard = self.raw_keyboard(page_num)
            buttons = _buttons(keyboard)
            self.assertLessEqual(len(text), 4096)
            self.assertLessEqual(len(buttons), 32)
            self.assertTrue(all(len(button["callback_data"].encode("utf-8")) <= 64
                                for button in buttons if "callback_data" in button))
            visible = {row["handle"] for row in self.roster if f"@{row['handle']}" in text}
            self.assertLessEqual(len(visible), 8)
            seen.update(visible)
        self.assertEqual({row["handle"] for row in self.roster}, seen)
        self.bus.list_roster.assert_not_called()
        self.bus.list_jobs.assert_not_called()

    def test_tp5_remote_rows_have_no_mutating_buttons_and_local_not_flag_based(self):
        self.roster = [_row("local_bot", remote=True), _row("example_bot", remote=False)]
        self.selection = self.make_selection()
        text, keyboard = self.raw_keyboard()
        self.assertIn("@example_bot", text)
        targets = [button.get("_panel_target") for button in _buttons(keyboard)
                   if button.get("callback_data", "").startswith(("team:cycle:", "team:model:"))]
        self.assertIn("local_bot", targets)
        self.assertNotIn("example_bot", targets)
        self.assert_no_writes()

    def test_tp7_heartbeat_only_local_target_has_buttons_but_remote_does_not(self):
        # Heartbeat-only identity is supplied by the authoritative local API,
        # never inferred from the roster's forgeable federation marker.
        self.assertNotIn("heartbeat_bot", self.config["bots"])
        self.roster = [_row("heartbeat_bot", remote=True), _row("example_bot", remote=False)]
        self.bus.list_local_bot_handles.side_effect = lambda: {"local_bot", "heartbeat_bot"}
        self.selection = self.make_selection()
        _, keyboard = self.raw_keyboard()
        targets = {button.get("_panel_target") for button in _buttons(keyboard)
                   if button.get("callback_data", "").startswith(("team:cycle:", "team:model:"))}
        self.assertEqual({"heartbeat_bot"}, targets)
        self.assertEqual("heartbeat_bot", self.ns["_team_panel_local_target"](self.selection, "heartbeat_bot"))
        for handle in ("example_bot", "heartbeat_bo", "heartbeat_bot_extra"):
            with self.subTest(handle=handle), self.assertRaises(panel.PanelDenied):
                self.ns["_team_panel_local_target"](self.selection, handle)
        executor = self.ns["_execute_team_callback"] = mock.Mock()
        self.callback(self.issue("team:cycle:example_bot", target="example_bot"))
        executor.assert_not_called()
        self.assert_no_writes()

    def test_tp8_nonmirror_global_admin_write_and_readonly_read_only(self):
        self.selection = self.make_selection(team_id=None, view="default", global_view=True)
        self.snapshot.namespace_present = False
        self.snapshot.activation_known = False
        self.policy_write = False  # No mirror-admin identity is required without a mirror namespace.
        self.callback(self.issue("team:cycle:local_bot", target="local_bot"))
        self.bus.update_bot_config.assert_called_once_with("local_bot", role="peer", require_existing=True)
        self.bus.update_bot_config.reset_mock()
        self.role = "readonly"
        emitter = self.ns["_emit_team_panel"] = mock.Mock()
        self.callback(self.issue("team:refresh"))
        emitter.assert_called_once()
        emitter.reset_mock()
        self.callback(self.issue("team:cycle:local_bot", target="local_bot"))
        self.assert_no_writes()
        emitter.assert_not_called()

    def test_tp8_global_mirror_namespace_or_activation_requires_mirror_admin(self):
        self.selection = self.make_selection(team_id=None, view="all", global_view=True)
        self.policy_write = False
        for namespace_present, activation_known in ((True, False), (False, True), (True, True)):
            with self.subTest(namespace_present=namespace_present, activation_known=activation_known):
                self.snapshot.namespace_present = namespace_present
                self.snapshot.activation_known = activation_known
                self.callback(self.issue("team:cycle:local_bot", target="local_bot"))
                self.callback(self.issue("team:refresh"))
                self.assert_no_writes()
        self.assertFalse(any(method == "editMessageText" for method, _ in self.transport))
        self.assertEqual([], self.sent)

    def test_tp7_remote_unknown_prefix_and_removed_targets_do_not_execute(self):
        executor = self.ns["_execute_team_callback"] = mock.Mock()
        for handle in ("example_bot", "local_bo", "local_bot_extra", "missing_bot"):
            with self.subTest(handle=handle):
                self.callback(self.issue(f"team:cycle:{handle}", target=handle))
        removed = self.issue("team:cycle:local_bot", target="local_bot")
        self.config["bots"].pop("local_bot")
        self.callback(removed)
        executor.assert_not_called()
        self.assert_no_writes()

    def test_tp8_wrong_message_chat_thread_and_unknown_tokens_do_not_execute(self):
        executor = self.ns["_execute_team_callback"] = mock.Mock()
        token = self.issue("team:cycle:local_bot", target="local_bot")
        for overrides in ({"msg_id": 9002}, {"chat_id": -102}, {"thread_id": 12}):
            with self.subTest(overrides=overrides):
                self.callback(token, **overrides)
        self.callback("~tpunknown.invalid")
        executor.assert_not_called()
        self.assert_no_writes()

    def test_tp8_current_rbac_and_missing_actor_fail_closed_without_uid_fallback(self):
        executor = self.ns["_execute_team_callback"] = mock.Mock()
        token = self.issue("team:cycle:local_bot", target="local_bot")
        self.role = "readonly"
        self.callback(token)
        self.role = "denied"
        self.callback(token)
        self.role = "admin"
        self.callback(token, from_user={})
        self.callback(token, from_user={"id": 1, "is_bot": True})
        executor.assert_not_called()
        self.assertTrue(self.role_calls)
        self.assertTrue(all(not call[2] for call in self.role_calls))
        self.assert_no_writes()

    def test_tp8_policy_change_and_member_removal_invalidate_old_action(self):
        executor = self.ns["_execute_team_callback"] = mock.Mock()
        token = self.issue("team:cycle:local_bot", target="local_bot")
        original = self.selection
        self.selection = dataclasses.replace(original, policy_fingerprint="policy-v2")
        self.callback(token)
        self.selection = dataclasses.replace(original, members=("example_bot",),
                                             roster=(self.roster[1],))
        self.callback(token)
        executor.assert_not_called()
        self.assert_no_writes()

    def test_tp8_emitter_wraps_and_binds_actual_message(self):
        emitter = self.ns["_emit_team_panel"]
        emitter(-101, 11, {"id": 1, "is_bot": False}, self.selection, page=0)
        self.assertTrue(self.sent)
        _, sent_kwargs = self.sent[-1]
        buttons = [button for button in _buttons(sent_kwargs["reply_markup"]) if "callback_data" in button]
        self.assertTrue(buttons)
        self.assertTrue(all(button["callback_data"].startswith("~tp") for button in buttons))
        self.assertTrue(all("_panel_target" not in button for button in buttons))
        emitter = self.ns["_emit_team_panel"] = mock.Mock()
        refresh = next(button["callback_data"] for button in buttons if "刷新" in button["text"])
        self.callback(refresh, msg_id=9002)
        emitter.assert_not_called()
        self.callback(refresh)
        emitter.assert_called_once()
        self.assert_no_writes()

    def test_tp8_legacy_target_callbacks_also_revalidate_exact_membership(self):
        executor = self.ns["_execute_team_callback"] = mock.Mock()
        for data in ("team:cycle:example_bot", "team:cycle:local_bo", "team:cycle:missing_bot",
                     "team:model:example_bot", "team:tmd:example_bot"):
            with self.subTest(data=data):
                self.callback(data)
        executor.assert_not_called()
        self.assert_no_writes()

    def test_tp7_real_cycle_executor_writes_only_exact_local_member(self):
        token = self.issue("team:cycle:local_bot", target="local_bot", page=2)
        self.callback(token)
        self.bus.update_bot_config.assert_called_once_with(
            "local_bot", role="peer", require_existing=True, chat_id=-101
        )
        self.assertTrue(any(method == "editMessageText" for method, _ in self.transport))
        self.assertTrue(self.resolve.called)
        self.assertTrue(all(not call[2] for call in self.role_calls))

    def test_tp8_current_policy_revocation_blocks_local_write(self):
        token = self.issue("team:cycle:local_bot", target="local_bot")
        self.policy_write = False
        self.callback(token)
        self.assert_no_writes()

    def test_tp8_unknown_model_token_does_not_write(self):
        token = self.issue("team:tms:local_bot:unknown-model", target="local_bot")
        self.callback(token)
        self.ns["_resolve_model_cb_token"].assert_called_once_with("unknown-model", driver="agy")
        self.assert_no_writes()

    def test_tp8_real_model_navigation_and_back_preserve_roster_context(self):
        self.ns["build_team_model_panel"].return_value = ("Model selector", {"inline_keyboard": [[
            {"text": "model page", "callback_data": "team:tmp:local_bot:2"},
            {"text": "back", "callback_data": "team:refresh"},
        ]]})
        self.callback(self.issue("team:model:local_bot", target="local_bot", page=3))
        self.ns["build_team_model_panel"].assert_called_once_with(
            "local_bot", page=0, provider_id=None, providers=None)
        first = next(kwargs for method, kwargs in reversed(self.transport) if method == "editMessageText")
        buttons = _buttons(first["reply_markup"])
        self.assertTrue(all(button["callback_data"].startswith("~tp") for button in buttons))
        self.callback(buttons[0]["callback_data"])
        self.ns["build_team_model_panel"].assert_called_with(
            "local_bot", page=2, provider_id=None, providers=None)
        second = next(kwargs for method, kwargs in reversed(self.transport) if method == "editMessageText")
        back = next(button for button in _buttons(second["reply_markup"]) if button["text"] == "back")
        emitter = self.ns["_emit_team_panel"] = mock.Mock()
        self.callback(back["callback_data"])
        self.assertEqual(3, emitter.call_args.kwargs["page"])
        self.assertEqual(self.selection.view, emitter.call_args.args[3].view)
        self.assert_no_writes()

    def test_tp8_runtime_panel_ingress_bypasses_write_guard_only_for_bare_read_commands(self):
        calls = []
        host = types.SimpleNamespace(
            _extract_thread_id=lambda msg: None,
            cmd_team=lambda cid, raw, **kw: calls.append((cid, raw, kw)) or "panel",
            send=mock.Mock(),
        )
        handler_globals = {"_BRIDGE_HOST": host, "calls": calls}
        exec("def handle_message(msg, *args, **kwargs):\n    calls.append((msg, args, kwargs))\n    return 'ordinary ingress'", handler_globals)
        handler = handler_globals["handle_message"]
        events = []
        original = self.runtime_ns["reserve"] = lambda *args: events.append("reserve") or False
        self.runtime_ns.update({
            "current": lambda: None, "for_pair": lambda *args: events.append("for_pair") or {"turn_id": "offline"},
            "activate": lambda ctx: nullcontext(), "reserve": original,
            "guard": lambda *args, **kwargs: nullcontext(),
        })
        wrapped = self.runtime_ns["wrap_ingress"](handler)
        result = wrapped({"text": "/team", "chat": {"id": -101}, "from": {"id": 1}})
        self.assertEqual("ordinary ingress", result)
        self.assertEqual("/team", calls[-1][0]["text"])
        self.assertEqual([], events)
        self.assertIsNone(wrapped({"text": "/team dispatch", "chat": {"id": -101}, "from": {"id": 1}}))
        self.assertEqual(["for_pair", "reserve"], events)

    def real_ingress(self, *, handle="local_bot", role="worker"):
        """Execute real authorization, routing and slash dispatch without live imports."""
        namespace = dict(self.ns)
        namespace.update({
            "BOT_META": {"resolved": True, "bot_id": 99},
            "_current_bot_handle": lambda: handle, "_current_bot_role": lambda: role,
            "_record_human_group_msg": mock.Mock(return_value=""),
            "_extract_thread_id": lambda msg: msg.get("message_thread_id"),
            "_KNOWN_BRIDGE_COMMANDS": {"/team", "/bots"}, "cmd_team": mock.Mock(),
            "team_mirror_runtime": types.SimpleNamespace(current=lambda: None),
        })
        host = _Host(namespace)
        namespace["_BRIDGE_HOST"] = host
        _extract_functions(BRIDGE_SOURCE, namespace,
                           {"handle_message", "_parse_slash_command", "_should_ignore_group_message"})
        self.runtime_ns.update({
            "current": lambda: None, "activate": lambda ctx: nullcontext(),
            "for_pair": mock.Mock(return_value=None),
        })
        return self.runtime_ns["wrap_ingress"](namespace["handle_message"]), namespace

    def test_tp8_real_panel_ingress_denied_chat_is_silent(self):
        self.role = "denied"
        handler, ns = self.real_ingress()
        for command in ("/team", "/bots", "/team all", "/bots all"):
            handler({"text": command, "chat": {"id": -101}, "from": {"id": 1}})
        ns["cmd_team"].assert_not_called()
        ns["_record_human_group_msg"].assert_not_called()
        self.assertEqual([], self.sent)
        self.assertEqual([], self.transport)
        self.runtime_ns["for_pair"].assert_not_called()

    def test_tp8_real_panel_ingress_worker_waits_for_online_coordinator(self):
        self.roster = [_row("local_bot"), _row("main_bot", role="coordinator", allowed_chats=[-101])]
        handler, ns = self.real_ingress()
        for command in ("/team", "/bots", "/team all", "/bots all"):
            handler({"text": command, "chat": {"id": -101}, "from": {"id": 1}})
        ns["cmd_team"].assert_not_called()
        self.assertEqual([], self.sent)
        self.runtime_ns["for_pair"].assert_not_called()

    def test_tp8_real_panel_ingress_explicit_worker_and_coordinator_respond(self):
        self.roster = [_row("local_bot"), _row("main_bot", role="coordinator", allowed_chats=[-101])]
        for handle, role in (("local_bot", "worker"), ("main_bot", "coordinator")):
            handler, ns = self.real_ingress(handle=handle, role=role)
            for command in (f"/team@{handle}", f"/bots@{handle} all"):
                handler({"text": command, "chat": {"id": -101}, "from": {"id": 1}})
            self.assertEqual(2, ns["cmd_team"].call_count)
            self.runtime_ns["for_pair"].assert_not_called()
        handler, ns = self.real_ingress(handle="main_bot", role="coordinator")
        handler({"text": "/team", "chat": {"id": -101}, "from": {"id": 1}})
        ns["cmd_team"].assert_called_once()

    def test_tp8_real_panel_ingress_preserves_command_rbac(self):
        handler, ns = self.real_ingress(role="coordinator")
        with mock.patch.object(access, "is_command_allowed_for_role", return_value=(False, "/team")) as check:
            handler({"text": "/team", "chat": {"id": -101}, "from": {"id": 1}})
        check.assert_called_once_with("admin", "/team", "")
        ns["cmd_team"].assert_not_called()
        self.assertEqual(1, len(self.sent))

    def action_team_callback(self, *, chat_id=-101):
        namespace = dict(self.ns)
        namespace.update({"cmd_team": mock.Mock(), "_extract_thread_id": lambda msg: msg.get("message_thread_id")})
        _extract_functions(BRIDGE_SOURCE, namespace, {"_handle_callback_resolved"})
        message = {"message_id": 9001, "message_thread_id": 11}
        if chat_id is not None:
            message["chat"] = {"id": chat_id}
        namespace["_handle_callback_resolved"]({
            "id": "callback-test", "data": "action:team", "from": {"id": 1, "is_bot": False},
            "message": message,
        })
        return namespace["cmd_team"]

    def test_tp8_action_team_missing_or_denied_exact_chat_only_alerts(self):
        for chat_id, role in ((None, "admin"), (-101, "denied"), (1, "denied")):
            with self.subTest(chat_id=chat_id, role=role):
                self.role = role
                self.transport.clear()
                self.role_calls.clear()
                command = self.action_team_callback(chat_id=chat_id)
                command.assert_not_called()
                self.assertEqual([], self.sent)
                self.assertEqual([("answerCallbackQuery", {
                    "callback_query_id": "callback-test", "text": "Unauthorized", "show_alert": True,
                })], self.transport)
                self.assertTrue(all(not call[2] for call in self.role_calls))
                if chat_id is None:
                    self.assertEqual([], self.role_calls)

    def test_tp8_action_team_authorized_exact_chat_acknowledges_and_dispatches(self):
        command = self.action_team_callback()
        command.assert_called_once_with(-101, "", thread_id=11, from_user={"id": 1, "is_bot": False})
        self.assertEqual([(-101, {"id": 1, "is_bot": False}, False)], self.role_calls)
        self.assertEqual([("answerCallbackQuery", {"callback_query_id": "callback-test"})], self.transport)
        self.assertEqual([], self.sent)

    def test_tp8_runtime_panel_ingress_keeps_atomic_team_commands_guarded(self):
        calls = []
        host = types.SimpleNamespace(
            _extract_thread_id=lambda msg: None,
            cmd_team=lambda cid, raw, **kw: calls.append((cid, raw, kw)),
            send=mock.Mock(),
        )
        handler = _fake_function("handle_message", {"_BRIDGE_HOST": host})
        wrapped = self.runtime_ns["wrap_ingress"](handler)
        events = []
        self.runtime_ns.update({
            "current": lambda: None, "for_pair": lambda *args: events.append("for_pair") or {"turn_id": "offline"},
            "activate": lambda ctx: nullcontext(), "reserve": lambda *args: events.append("reserve") or False,
            "guard": lambda *args, **kwargs: nullcontext(),
        })
        wrapped({"text": "/team dispatch @bot task", "chat": {"id": -101}, "from": {"id": 1}})
        self.assertEqual([], calls)
        self.assertEqual(["for_pair", "reserve"], events)

    def test_tp8_runtime_read_command_wrapper_bypasses_generic_write_guard(self):
        events = []
        self.runtime_ns.update({
            "current": lambda: None, "activate": lambda ctx: nullcontext(),
            "guard": lambda *args, **kwargs: events.append("guard") or nullcontext(),
        })
        command_calls = []
        command_globals = {"command_calls": command_calls}
        exec("def cmd_team(*args, **kwargs):\n    command_calls.append((args, kwargs))", command_globals)
        command = command_globals["cmd_team"]
        wrapped = self.runtime_ns["wrap_command"](command)
        wrapped(-101, "all")
        self.assertEqual(1, len(command_calls))
        self.assertEqual([], events)

    def test_tp5_html_and_long_roster_fields_stay_within_telegram_text_budget(self):
        hostile = _row("<bot&>", display_name="<&" * 100, specialty="<script>" * 100)
        self.roster = [hostile]
        self.selection = self.make_selection(roster=self.roster, label="<&" * 100)
        text, keyboard = self.raw_keyboard()
        self.assertLessEqual(len(text), 4096)
        self.assertNotIn("<script>", text)
        self.assertIn("&lt;", text)
        self.assertTrue(_buttons(keyboard))

    def test_tp8_atomic_team_subcommands_are_not_misclassified_as_panel_reads(self):
        for command in ("/team list", "/team create x", "/team leader x", "/team members",
                        "/team delete x", "/team dispatch @bot task", "/team lock"):
            with self.subTest(command=command):
                msg = {"text": command, "chat": {"id": -101}}
                self.assertIsNone(self.runtime_ns["_panel_command"](types.SimpleNamespace(
                    _current_bot_handle=lambda: "local_bot"), msg))

    def test_tp8_model_mode_write_uses_current_policy_and_bound_target(self):
        self.callback(self.issue("team:tmd:local_bot", target="local_bot", page=3))
        self.ns["_set_team_bot_model"].assert_called_once_with(
            "local_bot", "default", chat_id=-101, thread_id=11, require_existing=True)
        self.ns["build_team_model_panel"].assert_called_once()

    def test_tp8_refresh_preserves_selected_view_and_roster_page(self):
        emitter = self.ns["_emit_team_panel"] = mock.Mock()
        token = self.issue("team:refresh", page=3)
        self.callback(token)
        emitter.assert_called_once()
        args, kwargs = emitter.call_args
        self.assertEqual(self.selection.view, args[3].view)
        self.assertEqual(3, kwargs["page"])
        self.assertEqual(9001, kwargs["msg_id"])
        self.assertTrue(self.resolve.called)
        self.assert_no_writes()


if __name__ == "__main__":
    unittest.main()

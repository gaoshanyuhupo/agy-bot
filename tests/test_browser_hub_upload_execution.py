"""Offline upload execution/endpoint contract; no browser imports or launches."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import importlib.util
import json
import os
import tempfile
from pathlib import Path
import types
import unittest
from unittest import mock

from browser_hub.upload_execution import ChooserStore, execute_upload
from browser_hub.upload_policy import UploadError, UploadPolicy


class Policy:
    def __init__(self):
        self.reads = 0
        self.preflights = 0
        self.closed = 0

    def preflight(self, files):
        self.preflights += 1
        return {"count": len(files)}

    @contextmanager
    def snapshot(self, files):
        self.reads += 1
        try:
            yield ["/private-stage/upload-1.txt"] * len(files)
        finally:
            self.closed += 1


class Page:
    def __init__(self):
        self.calls = []
        self.count_value = 1
        self.file = True
        self.multiple = True
        self.after = lambda: None
        self.listeners = 0
        self.fail_click = False
        self.saved = []

    def locator(self, selector):
        self.calls.append("locator")
        return self

    async def count(self):
        self.calls.append("count")
        self.after()
        return self.count_value

    async def element_handle(self):
        self.calls.append("handle")
        self.after()
        return self

    async def evaluate(self, expression):
        self.calls.append("evaluate")
        self.after()
        return {"file": self.file, "multiple": self.multiple}

    async def wait_for_timeout(self, milliseconds):
        self.calls.append("dispatch")
        self.after()

    async def set_input_files(self, paths, **kwargs):
        self.saved.append(paths)
        self.after()

    def is_multiple(self):
        return self.multiple

    async def set_files(self, paths, **kwargs):
        self.saved.append(paths)
        self.after()

    def expect_file_chooser(self, **kwargs):
        page = self

        class Expect:
            async def __aenter__(self):
                page.listeners += 1
                page.after()
                return self

            async def __aexit__(self, *args):
                page.listeners -= 1

            @property
            def value(self):
                async def value():
                    return page
                return value()
        return Expect()

    async def click(self, **kwargs):
        self.calls.append("click")
        assert self.listeners == 1
        self.after()
        if self.fail_click:
            raise RuntimeError("driver /private/name.txt")


class ExecutionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.page = Page()
        self.policy = Policy()
        self.valid = True
        self.request = {"files": ["/allowed/file.txt"], "session_gen": 2, "selector": "input[type=file]"}

    def guard(self):
        if not self.valid:
            raise UploadError("UPLOAD_SESSION_CHANGED")

    async def run_upload(self, **kwargs):
        return await execute_upload(self.page, self.request, policy=self.policy, guard=self.guard, **kwargs)

    async def test_hidden_file_input_works_and_snapshots_cleanup(self):
        self.assertEqual(await self.run_upload(), {"ok": True, "count": 1})
        self.assertEqual((self.policy.preflights, self.policy.reads, self.policy.closed), (1, 1, 1))

    async def test_denied_paths_zero_browser_calls(self):
        self.policy.preflight = mock.Mock(side_effect=UploadError("UPLOAD_PATH_DENIED"))
        with self.assertRaises(UploadError):
            await self.run_upload()
        self.assertEqual(self.page.calls, [])

    async def test_host_dynamic_policy_denies_before_open_and_browser_calls(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            pinned = root / "pinned-acct-demo"
            pinned.mkdir()
            (pinned / "secret.txt").write_bytes(b"synthetic private payload")
            variant = root / "PINNED-ACCT-DEMO"
            variant.mkdir()
            (variant / "secret.txt").write_bytes(b"synthetic private payload")
            sibling = root / "pinned-acct-demo-public"
            sibling.mkdir()
            allowed = sibling / "ok.mp4"
            allowed.write_bytes(b"synthetic public payload")
            name_keys = ("BROWSER_HUB_UPLOAD_DENY_NAMES", "AGY_LIVE_BROWSER_UPLOAD_DENY_NAMES",
                         "AGY_LIVE_BROWSER_PINNED_PROFILE", "BROWSER_HUB_PINNED_PROFILE")
            path_keys = ("BROWSER_HUB_UPLOAD_DENY_PATHS", "AGY_LIVE_BROWSER_UPLOAD_DENY_PATHS",
                         "AGY_LIVE_BROWSER_PINNED_PROFILE_DIR", "GOOGLE_PROFILE_DIR")
            for key in (*name_keys, *path_keys):
                for directory in ((pinned, variant) if key in name_keys else (pinned,)):
                    env = {"BROWSER_HUB_UPLOAD_ROOTS": str(root),
                           key: pinned.name if key in name_keys else str(pinned)}
                    with self.subTest(key=key, directory=directory), mock.patch.dict(os.environ, env, clear=True):
                        self.policy = UploadPolicy.from_env()
                        self.page = Page()
                        self.request["files"] = [str(directory / "secret.txt")]
                        with mock.patch("browser_hub.upload_policy.os.open") as opened:
                            with self.assertRaises(UploadError) as caught:
                                await self.run_upload()
                            self.assertEqual(caught.exception.code, "UPLOAD_PATH_DENIED")
                            opened.assert_not_called()
                        self.assertEqual(self.page.calls, [])
                        self.request["files"] = [str(allowed)]
                        self.assertEqual(await self.run_upload(), {"ok": True, "count": 1})

    async def test_initial_guard_zero_source_or_browser_calls(self):
        self.valid = False
        with self.assertRaises(UploadError):
            await self.run_upload()
        self.assertEqual((self.policy.reads, self.policy.preflights, self.page.calls), (0, 0, []))

    async def test_each_selector_await_rechecks_before_content(self):
        for boundary in ("count", "handle", "evaluate"):
            with self.subTest(boundary=boundary):
                self.setUp()
                def after():
                    if self.page.calls[-1] == boundary:
                        self.valid = False
                self.page.after = after
                with self.assertRaises(UploadError):
                    await self.run_upload()
                self.assertEqual(self.policy.reads, 0)
                self.assertEqual(self.page.saved, [])

    async def test_noninput_ambiguous_and_multiple_reject(self):
        for attribute, value in (("file", False), ("count_value", 2), ("multiple", False)):
            with self.subTest(attribute=attribute):
                self.setUp()
                self.request["files"] *= 2
                setattr(self.page, attribute, value)
                with self.assertRaises(UploadError):
                    await self.run_upload()
                self.assertEqual(self.policy.reads, 0)

    async def test_chooser_single_use_and_cross_binding(self):
        store = ChooserStore()
        store.register("abc", self.page, (1, 2))
        self.request.pop("selector")
        self.request["chooser_id"] = "abc"
        with self.assertRaises(UploadError):
            await self.run_upload(chooser_store=store, binding=(2, 3))
        self.assertEqual((self.policy.reads, self.policy.preflights), (0, 0))
        results = await asyncio.gather(self.run_upload(chooser_store=store, binding=(1, 2)),
                                       self.run_upload(chooser_store=store, binding=(1, 2)), return_exceptions=True)
        self.assertEqual(sum(isinstance(r, dict) for r in results), 1)
        self.assertEqual(len(self.page.saved), 1)

    async def test_chooser_ttl_cap_and_duplicate(self):
        with mock.patch("browser_hub.upload_execution.time.monotonic", return_value=1000):
            store = ChooserStore(cap=1, ttl=10)
            store.register("abc", self.page, ())
            with self.assertRaises(UploadError):
                store.register("abc", self.page, ())
            with self.assertRaises(UploadError):
                store.register("def", self.page, ())
        with mock.patch("browser_hub.upload_execution.time.monotonic", return_value=1011):
            with self.assertRaises(UploadError):
                await store.claim("abc", (), self.guard)

    async def test_trigger_installed_before_click_and_cleanup_failure(self):
        self.request.pop("selector")
        self.request["trigger_selector"] = "button.upload"
        self.page.fail_click = True
        with self.assertRaises(UploadError) as raised:
            await self.run_upload()
        self.assertNotIn("name.txt", str(raised.exception))
        self.assertEqual(self.page.listeners, 0)
        self.assertEqual(self.policy.reads, 0)

    async def test_trigger_revocation_after_enter_cleanup(self):
        self.request.pop("selector")
        self.request["trigger_selector"] = "button.upload"
        self.page.after = lambda: setattr(self, "valid", not bool(self.page.listeners))
        with self.assertRaises(UploadError):
            await self.run_upload()
        self.assertEqual(self.page.listeners, 0)
        self.assertNotIn("click", self.page.calls)

    async def test_navigation_queued_during_snapshot_blocks_commit_and_cleans(self):
        original_snapshot = self.policy.snapshot
        queued = [False]

        @contextmanager
        def snapshot(files):
            with original_snapshot(files) as paths:
                queued[0] = True
                yield paths

        self.policy.snapshot = snapshot
        def after():
            if self.page.calls[-1] == "dispatch" and queued[0]:
                self.valid = False
        self.page.after = after
        with self.assertRaises(UploadError):
            await self.run_upload()
        self.assertEqual(self.page.saved, [])
        self.assertEqual((self.policy.reads, self.policy.closed), (1, 1))

    async def test_native_chooser_pending_navigation_blocks_content_read(self):
        store = ChooserStore()
        store.register("abc", self.page, ())
        self.request.pop("selector")
        self.request["chooser_id"] = "abc"
        self.page.after = lambda: setattr(self, "valid", False)
        with self.assertRaises(UploadError):
            await self.run_upload(chooser_store=store)
        self.assertEqual((self.policy.reads, self.page.saved), (0, []))

    async def test_post_commit_guard_not_success_and_snapshot_cleaned(self):
        original = self.page.set_input_files
        async def set_files(*args, **kwargs):
            await original(*args, **kwargs)
            self.valid = False
        self.page.set_input_files = set_files
        with self.assertRaises(UploadError):
            await self.run_upload()
        self.assertEqual(self.policy.closed, 1)


_SCRIPT = Path(__file__).resolve().parents[1] / ".agents/skills/live-browser/scripts/live_browser_server.py"
_spec = importlib.util.spec_from_file_location("upload_endpoint_test_server", _SCRIPT)
srv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(srv)


class EndpointTests(unittest.IsolatedAsyncioTestCase):
    def hub(self):
        page = Page()
        page.is_closed = lambda: False
        hub = types.SimpleNamespace(local_token="unit-local", engine_mode="async_hosted", session_gen=2,
              session_owner=None, owner_kind="external_harness", owner_id="owner-a", takeover_gen=0,
              takeover=False, _tab_select_rev=0, active_tab_index=0, url="https://example.test/",
              _sync_lease_id=None, _sync_upload_page_token=None, _sync_upload_nav_epoch=None,
              _current_page=lambda: page, _is_page_closed=lambda p: False,
              _has_verified_session_owner=lambda: False, _effective_resource_owner=lambda: (None, None),
              active_profile="test", _takeover_lock=asyncio.Lock(), _exec_lock=asyncio.Lock(),
              pending_filechoosers={}, _local_upload_page_ids=set(), _chooser_claim_lock=asyncio.Lock())
        return hub, page

    def request(self, body, *, hub=None, token="unit-local"):
        if hub is None:
            hub, _ = self.hub()
        return types.SimpleNamespace(app={"hub": hub}, remote="127.0.0.1",
             headers={"X-Live-Token": token}, json=mock.AsyncMock(return_value=body))

    async def test_auth_before_body_and_policy(self):
        request = self.request({}, token="bad")
        with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env") as policy:
            with self.assertRaises(srv.web.HTTPForbidden):
                await srv.internal_upload(request)
            request.json.assert_not_called()
            policy.assert_not_called()

    async def test_stale_missing_bool_owner_takeover_reject_before_policy(self):
        for mutation in ({"session_gen": None}, {"session_gen": True}, {"session_gen": 9},
                         {"owner_id": "other"}, {"session_gen": 2, "takeover": True}):
            with self.subTest(mutation=mutation):
                hub, _ = self.hub()
                body = {"files": ["/allowed/file.txt"], "session_gen": 2, "selector": "input", "owner_id": "owner-a"}
                body.update({k: v for k, v in mutation.items() if k != "takeover"})
                hub.takeover = mutation.get("takeover", False)
                with mock.patch.object(srv, "_verify_internal_caller_control", return_value=(True, "", None, {})), \
                     mock.patch("browser_hub.upload_policy.UploadPolicy.from_env") as policy:
                    response = await srv.internal_upload(self.request(body, hub=hub))
                    self.assertNotEqual(response.status, 200)
                    policy.assert_not_called()

    async def test_endpoint_success_and_navigation_revocation(self):
        for revoke in (False, True):
            hub, page = self.hub()
            body = {"files": ["/allowed/file.txt"], "session_gen": 2, "selector": "input", "owner_id": "owner-a"}
            if revoke:
                page.after = lambda: setattr(hub, "_tab_select_rev", 1)
            policy = Policy()
            with mock.patch.object(srv, "_verify_internal_caller_control", return_value=(True, "", None, {})), \
                 mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=policy):
                response = await srv.internal_upload(self.request(body, hub=hub))
            self.assertEqual(response.status, 409 if revoke else 200)
            self.assertEqual(policy.reads, 0 if revoke else 1)
            self.assertNotIn("file.txt", response.text)

    async def test_queued_native_chooser_cannot_adopt_new_binding(self):
        for changed in ("takeover_gen", "owner_kind", "owner_id", "active_profile"):
            with self.subTest(changed=changed):
                hub, page = self.hub()
                listeners = {}
                page.on = lambda event, callback: listeners.__setitem__(event, callback)
                hub._attached_pages = set()
                hub._is_active_google_allowed = lambda: True
                hub._track_bg_task = lambda task: None
                hub.mark_active = mock.Mock()
                hub._cleanup_pending_filechoosers = lambda **kwargs: []
                hub._handle_page_filechooser = types.MethodType(srv.LiveBrowserHub._handle_page_filechooser, hub)
                srv.LiveBrowserHub._attach_page_listeners(hub, page)
                listeners["filechooser"](page)
                # No yield: the callback task has not begun registration yet.
                value = getattr(hub, changed)
                setattr(hub, changed, value + 1 if isinstance(value, int) else "changed")
                await asyncio.sleep(0)
                self.assertEqual(hub.pending_filechoosers, {})
                hub.mark_active.assert_not_called()

    async def test_real_control_crossowner_readonly_and_midawait_revocation(self):
        for role, owner_uid, revoke in (("readonly", 1001, False), ("admin", 2002, False), ("admin", 1001, True)):
            hub, page = self.hub()
            hub.session_owner = ("test-bot", owner_uid)
            hub._has_verified_session_owner = lambda: True
            hub.resolve_bot_key = lambda raw: "test-bot" if raw == "test-bot" else None
            hub._viewer_can_mutate = lambda bot, uid, live_role: (bot, uid) == hub.session_owner and live_role == "admin"
            body = {"files": ["/allowed/file.txt"], "session_gen": 2, "selector": "input",
                    "bot": "test-bot", "user_id": 1001, "source": "tg_cmd"}
            live_role = [role]
            if revoke:
                page.after = lambda: live_role.__setitem__(0, "readonly")
            with mock.patch.object(srv, "_check_live_user_role", side_effect=lambda *a: live_role[0]), \
                 mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=Policy()) as factory:
                response = await srv.internal_upload(self.request(body, hub=hub))
            self.assertEqual(response.status, 403)
            self.assertEqual(page.saved, [])
            if not revoke:
                factory.assert_not_called()


class SyncEndpointTests(EndpointTests):
    def hub(self):
        hub, page = super().hub()
        hub.engine_mode = "sync_external"
        hub.ctx = None
        hub._sync_lease_id = "test-lease"
        hub._sync_upload_page_token = "page-a"
        hub._sync_upload_nav_epoch = 7
        hub._sync_upload_choosers = {}
        hub._pending_sync_uploads = {}
        hub.sync_cmd_queue = []
        hub._sync_last_push_ts = None
        return hub, page

    # These hosted-page tests are inherited only by name, not run for sync.
    test_real_control_crossowner_readonly_and_midawait_revocation = None
    test_queued_native_chooser_cannot_adopt_new_binding = None
    test_endpoint_success_and_navigation_revocation = None

    async def test_sync_queue_check_result_and_cleanup(self):
        hub, _ = self.hub()
        body = {"files": ["/allowed/file.txt"], "session_gen": 2, "selector": "input",
                "owner_id": "owner-a", "engine": "external_chromium"}
        with mock.patch.object(srv, "_verify_internal_caller_control", return_value=(True, "", None, {})), \
             mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=Policy()):
            pending = asyncio.create_task(srv.internal_upload(self.request(body, hub=hub)))
            await asyncio.sleep(0)
            self.assertEqual(len(hub.sync_cmd_queue), 1)
            cmd = hub.sync_cmd_queue[0]
            metadata = {k: v for k, v in cmd.items() if k in {
                "upload_id", "session_gen", "takeover_gen", "profile", "page_url",
                "active_tab_index", "upload_page_token", "upload_nav_epoch"}}
            metadata["lease_id"] = hub._sync_lease_id
            req = self.request(metadata, hub=hub)
            req.headers["X-Sync-Lease-Id"] = hub._sync_lease_id
            self.assertEqual((await srv.internal_sync_upload_check(req)).status, 200)
            req.json.return_value = {**metadata, "result": {"ok": True, "path": "/secret/name.txt"}}
            self.assertEqual((await srv.internal_sync_upload_result(req)).status, 200)
            response = await pending
            self.assertEqual(json.loads(response.text), {"ok": True, "count": 1})
            self.assertEqual(hub._pending_sync_uploads, {})
            self.assertEqual(hub.sync_cmd_queue, [])
            self.assertEqual((await srv.internal_sync_upload_result(req)).status, 409)

    async def test_sync_wrong_lease_rejects_before_body(self):
        hub, _ = self.hub()
        req = self.request({}, hub=hub)
        req.headers["X-Sync-Lease-Id"] = "wrong"
        self.assertEqual((await srv.internal_sync_upload_check(req)).status, 409)
        req.json.assert_not_called()

    async def test_sync_nav_epoch_invalidates_pending_and_cancellation_cleanup(self):
        hub, _ = self.hub()
        body = {"files": ["/allowed/file.txt"], "session_gen": 2, "selector": "input", "owner_id": "owner-a"}
        with mock.patch.object(srv, "_verify_internal_caller_control", return_value=(True, "", None, {})), \
             mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=Policy()):
            pending = asyncio.create_task(srv.internal_upload(self.request(body, hub=hub)))
            await asyncio.sleep(0)
            cmd = hub.sync_cmd_queue[0]
            metadata = {k: v for k, v in cmd.items() if k in {
                "upload_id", "session_gen", "takeover_gen", "profile", "page_url",
                "active_tab_index", "upload_page_token", "upload_nav_epoch"}}
            metadata["lease_id"] = hub._sync_lease_id
            req = self.request(metadata, hub=hub)
            req.headers["X-Sync-Lease-Id"] = hub._sync_lease_id
            hub._sync_upload_nav_epoch += 1
            self.assertEqual((await srv.internal_sync_upload_check(req)).status, 409)
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
            self.assertEqual(hub._pending_sync_uploads, {})
            self.assertEqual(hub.sync_cmd_queue, [])


if __name__ == "__main__":
    unittest.main()

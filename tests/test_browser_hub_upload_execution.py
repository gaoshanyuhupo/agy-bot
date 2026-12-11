"""Offline upload execution/endpoint contract; no browser imports or launches."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager
import hashlib
import importlib.util
import json
import os
import tempfile
from pathlib import Path
import types
import unittest
from unittest import mock

from browser_hub.upload_execution import ChooserStore, execute_upload
from browser_hub.upload_policy import UploadError, UploadPolicy, UploadStagingManager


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

    async def test_c1_async_delayed_chunked_read_survives_source_mutation_and_deletion(self):
        payload = b"async-chunk-" * 4096
        expected_sha = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory(prefix="c1-async-") as tmp:
            root = Path(tmp)
            stage_dir = root / "stage"
            mgr = UploadStagingManager(staging_root=str(stage_dir), manager_name="c1_async", auto_reap=False)
            self.addCleanup(mgr.close)
            policy = UploadPolicy((str(root),))
            for entry in ("selector", "chooser_id", "trigger_selector"):
                with self.subTest(entry=entry):
                    src = root / f"clip-{entry}.mp4"
                    src.write_bytes(payload)
                    page = Page()
                    req = {"files": [str(src)], "session_gen": 2}
                    kwargs = {"policy": policy, "guard": self.guard, "lease_manager": mgr,
                              "lease_scope": ("async_hosted", 2, id(page))}
                    if entry == "selector":
                        req["selector"] = "input[type=file]"
                    elif entry == "chooser_id":
                        store = ChooserStore()
                        store.register("c1-cid", page, (2,))
                        req["chooser_id"] = "c1-cid"
                        kwargs["chooser_store"] = store
                        kwargs["binding"] = (2,)
                    else:
                        req["trigger_selector"] = "button.pick"

                    res = await execute_upload(page, req, **kwargs)
                    self.assertEqual(res, {"ok": True, "count": 1})
                    staged_path = Path(page.saved[0][0])
                    self.assertNotEqual(staged_path.resolve(), src.resolve())
                    # Modify, replace, then unlink original source AFTER set_input_files returned
                    src.write_bytes(b"mutated")
                    replaced = root / f"rep-{entry}.mp4"
                    replaced.write_bytes(b"replaced")
                    replaced.replace(src)
                    src.unlink()
                    # Delayed chunked read
                    await asyncio.sleep(0.01)
                    chunks = []
                    with staged_path.open("rb") as fh:
                        while True:
                            chunk = fh.read(4096)
                            if not chunk:
                                break
                            chunks.append(chunk)
                    self.assertEqual(hashlib.sha256(b"".join(chunks)).hexdigest(), expected_sha)

    async def test_c2_async_failure_and_cancellation_zero_residue(self):
        with tempfile.TemporaryDirectory(prefix="c2-async-") as tmp:
            root = Path(tmp)
            src = root / "video.mp4"
            src.write_bytes(b"video-data")
            stage_dir = root / "stage"
            mgr = UploadStagingManager(staging_root=str(stage_dir), manager_name="c2_async", auto_reap=False)
            self.addCleanup(mgr.close)
            policy = UploadPolicy((str(root),))

            for mode in ("pre_set_guard", "set_exc", "set_cancel", "post_set_guard", "commit_race"):
                with self.subTest(mode=mode):
                    self.valid = True
                    page = Page()
                    store = ChooserStore()
                    store.register("cid-1", page, (2,))
                    req = {"files": [str(src)], "session_gen": 2, "chooser_id": "cid-1"}

                    if mode == "pre_set_guard":
                        def after():
                            if page.calls and page.calls[-1] == "dispatch":
                                self.valid = False
                        page.after = after
                        expected_exc = UploadError
                    elif mode == "set_exc":
                        async def bad_set(*a, **kw):
                            raise RuntimeError("driver error /secret/path.mp4")
                        page.set_files = bad_set
                        expected_exc = UploadError
                    elif mode == "set_cancel":
                        async def cancel_set(*a, **kw):
                            raise asyncio.CancelledError()
                        page.set_files = cancel_set
                        expected_exc = asyncio.CancelledError
                    elif mode == "post_set_guard":
                        orig_set = page.set_files
                        async def post_bad(*a, **kw):
                            await orig_set(*a, **kw)
                            self.valid = False
                        page.set_files = post_bad
                        expected_exc = UploadError
                    else:
                        orig_set = page.set_files
                        async def revoke_mid(*a, **kw):
                            await orig_set(*a, **kw)
                            mgr.revoke_all()
                        page.set_files = revoke_mid
                        expected_exc = UploadError

                    with self.assertRaises(expected_exc):
                        await execute_upload(
                            page, req, policy=policy, guard=self.guard,
                            chooser_store=store, binding=(2,),
                            lease_manager=mgr, lease_scope=("async_hosted", 2, id(page)),
                        )
                    self.assertEqual(mgr.stats()["active_leases"], 0)
                    self.assertEqual(mgr.stats()["reserved_bytes"], 0)
                    # Chooser MUST NOT be restored after claim failure
                    self.assertEqual(store.entries, {})
                    # No lease-* subdirs remain in staging root
                    leftover = [p for p in stage_dir.iterdir() if p.name.startswith("lease-")] if stage_dir.exists() else []
                    self.assertEqual(leftover, [])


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


class UF9UF10LifecycleAndOwnershipTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="uf9-uf10-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.src = self.root / "upload.mp4"
        self.src.write_bytes(b"payload-bytes-1234")
        self.stage_dir = self.root / "stage"
        self.policy = UploadPolicy((str(self.root),))

    def make_hub(self, *, mode="async_hosted", owner_kind="external_harness", owner_id="pi-agent",
                 session_owner=None):
        page = Page()
        page.is_closed = lambda: False
        page.on_callbacks = {}
        page.on = lambda ev, cb: page.on_callbacks.__setitem__(ev, cb)
        mgr = UploadStagingManager(staging_root=str(self.stage_dir), manager_name="test_hub", auto_reap=False)
        self.addCleanup(mgr.close)
        hub = types.SimpleNamespace(
            local_token="unit-local",
            engine_mode=mode,
            session_gen=2,
            session_owner=session_owner,
            owner_kind=owner_kind,
            owner_id=owner_id,
            takeover_gen=0,
            takeover=False,
            _tab_select_rev=0,
            active_tab_index=0,
            url="https://example.test/upload",
            _sync_lease_id="lease-sync" if mode == "sync_external" else None,
            _sync_last_push_ts=None,
            _sync_upload_page_token="page-tok" if mode == "sync_external" else None,
            _sync_upload_nav_epoch=5 if mode == "sync_external" else None,
            _sync_upload_choosers={},
            _pending_sync_uploads={},
            sync_cmd_queue=[],
            ctx=None if mode == "sync_external" else object(),
            _current_page=lambda: page,
            _is_page_closed=lambda p: False,
            _has_verified_session_owner=lambda: (
                hub.session_owner is not None
                and bool(hub.session_owner[0])
                and isinstance(hub.session_owner[1], int)
                and not isinstance(hub.session_owner[1], bool)
                and hub.session_owner[1] > 0
            ),
            _effective_resource_owner=lambda: (
                (hub.session_owner[0], hub.session_owner[1]) if hub._has_verified_session_owner() else (None, None)
            ),
            active_profile="test-prof",
            _takeover_lock=asyncio.Lock(),
            _exec_lock=asyncio.Lock(),
            pending_filechoosers={},
            _local_upload_page_ids=set(),
            _chooser_claim_lock=asyncio.Lock(),
            _attached_pages=set(),
            _closing_unguarded_pages=set(),
            _explicit_close_tab_in_flight=0,
            _tabs_dirty=False,
            _is_active_google_allowed=lambda: True,
            _track_bg_task=lambda task: task,
            mark_active=mock.Mock(),
            _cleanup_pending_filechoosers=lambda **kw: [],
            _cleanup_pending_filechoosers_async=mock.AsyncMock(return_value=None),
            _cleanup_pending_dialogs=mock.AsyncMock(return_value=None),
            _upload_staging=mgr,
            resolve_bot_key=lambda raw: raw if raw in {"test-bot", "notifier-bot"} else None,
            _viewer_can_mutate=lambda bot, uid, role: (
                role == "admin" and (
                    hub.owner_kind == "external_harness" or (bot, uid) == hub.session_owner
                )
            ),
            tg=types.SimpleNamespace(verify_card_control=lambda *a, **kw: (True, "ok", {})),
        )
        return hub, page, mgr

    def req(self, body, *, hub):
        return types.SimpleNamespace(
            app={"hub": hub},
            remote="127.0.0.1",
            headers={"X-Live-Token": "unit-local"},
            json=mock.AsyncMock(return_value=body),
        )

    async def test_c3_async_hosted_lifecycle_spa_nav_and_stale_close_isolation(self):
        hub, page, mgr = self.make_hub()
        # Attach listeners at session_gen=1 (stale callback), then re-attach at session_gen=2
        hub.session_gen = 1
        srv.LiveBrowserHub._attach_page_listeners(hub, page)
        stale_close_cb = page.on_callbacks["close"]
        hub._attached_pages.clear()
        hub.session_gen = 2
        srv.LiveBrowserHub._attach_page_listeners(hub, page)
        live_close_cb = page.on_callbacks["close"]
        spa_nav_cb = page.on_callbacks["framenavigated"]

        body = {"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "pi-agent"}
        with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
            resp = await srv.internal_upload(self.req(body, hub=hub))
        self.assertEqual(resp.status, 200)
        self.assertEqual(mgr.stats()["active_leases"], 1)
        staged_file = Path(page.saved[0][0])
        self.assertTrue(staged_file.is_file())

        # Same-origin SPA framenavigated MUST NOT delete in-flight snapshot
        spa_nav_cb(types.SimpleNamespace(url="https://example.test/video/123/edit"))
        self.assertTrue(staged_file.is_file())
        self.assertEqual(mgr.stats()["active_leases"], 1)

        # Stale page close callback from session_gen=1 MUST NOT delete session_gen=2 lease
        stale_close_cb()
        self.assertTrue(staged_file.is_file())
        self.assertEqual(mgr.stats()["active_leases"], 1)

        # Current gen=2 page close MUST delete lease immediately
        live_close_cb()
        self.assertFalse(staged_file.exists())
        self.assertEqual(mgr.stats()["active_leases"], 0)

        # Generation switch and shutdown cleanup
        hub._tab_select_rev = 0
        with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
            resp2 = await srv.internal_upload(self.req(body, hub=hub))
        self.assertEqual(resp2.status, 200)
        self.assertEqual(mgr.stats()["active_leases"], 1)
        mgr.revoke_other_generations(3)
        self.assertEqual(mgr.stats()["active_leases"], 0)

    async def test_c6_external_harness_notify_true_tg_card_allows_upload_both_engines(self):
        # 1. async_hosted: compare notify=false (session_owner=None) vs notify=true (TG card bound)
        for sess_owner in (None, ("notifier-bot", 9001)):
            with self.subTest(engine="async_hosted", session_owner=sess_owner):
                hub, page, mgr = self.make_hub(
                    mode="async_hosted", owner_kind="external_harness", owner_id="pi-agent",
                    session_owner=sess_owner,
                )
                body = {
                    "files": [str(self.src)],
                    "session_gen": 2,
                    "selector": "input",
                    "owner_id": "pi-agent",
                    "source": "external_harness",
                }
                with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
                    resp = await srv.internal_upload(self.req(body, hub=hub))
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.text), {"ok": True, "count": 1})
                self.assertEqual(mgr.stats()["active_leases"], 1)

        # 2. sync_external: notify=true (TG card bound) + external_harness
        for sess_owner in (None, ("notifier-bot", 9001)):
            with self.subTest(engine="sync_external", session_owner=sess_owner):
                hub, _page, _mgr = self.make_hub(
                    mode="sync_external", owner_kind="external_harness", owner_id="pi-agent",
                    session_owner=sess_owner,
                )
                body = {
                    "files": [str(self.src)],
                    "session_gen": 2,
                    "selector": "input",
                    "owner_id": "pi-agent",
                    "engine": "external_chromium",
                    "source": "external_harness",
                }
                with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
                    pending = asyncio.create_task(srv.internal_upload(self.req(body, hub=hub)))
                    await asyncio.sleep(0)
                    cmd = hub.sync_cmd_queue[0]
                    meta = {k: cmd[k] for k in (
                        "upload_id", "session_gen", "takeover_gen", "profile", "page_url",
                        "active_tab_index", "upload_page_token", "upload_nav_epoch"
                    )}
                    meta["lease_id"] = hub._sync_lease_id
                    chk = self.req(meta, hub=hub)
                    chk.headers["X-Sync-Lease-Id"] = hub._sync_lease_id
                    self.assertEqual((await srv.internal_sync_upload_check(chk)).status, 200)
                    res_req = self.req({**meta, "result": {"ok": True}}, hub=hub)
                    res_req.headers["X-Sync-Lease-Id"] = hub._sync_lease_id
                    self.assertEqual((await srv.internal_sync_upload_result(res_req)).status, 200)
                    resp = await pending
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.text), {"ok": True, "count": 1})

    async def test_c7_pure_tg_session_rejects_spoofed_harness_and_preserves_tg_path(self):
        hub, page, mgr = self.make_hub(
            mode="async_hosted", owner_kind="agy_bot", owner_id=None, session_owner=("test-bot", 1001)
        )
        # Illegal schema key owner_kind=external_harness -> 400 before reading/staging
        with mock.patch("browser_hub.upload_policy.os.open") as opened, \
             mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
            bad_schema = {"files": [str(self.src)], "session_gen": 2, "selector": "input",
                          "owner_kind": "external_harness", "owner_id": "pi-agent"}
            resp_400 = await srv.internal_upload(self.req(bad_schema, hub=hub))
            self.assertEqual(resp_400.status, 400)
            opened.assert_not_called()

        # Valid schema non-TG spoofs -> 403 UPLOAD_UNAUTHORIZED, zero file read/staging
        spoofs = [
            {"files": [str(self.src)], "session_gen": 2, "selector": "input", "source": "external_harness", "owner_id": "pi-agent"},
            {"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "pi-agent"},
            {"files": [str(self.src)], "session_gen": 2, "selector": "input"},
            {"files": [str(self.src)], "session_gen": 2, "selector": "input", "bot": "test-bot"},
        ]
        for spoof in spoofs:
            with self.subTest(spoof=spoof), \
                 mock.patch("browser_hub.upload_policy.os.open") as opened, \
                 mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
                resp = await srv.internal_upload(self.req(spoof, hub=hub))
                self.assertEqual(resp.status, 403)
                self.assertEqual(json.loads(resp.text)["code"], "UPLOAD_UNAUTHORIZED")
                opened.assert_not_called()
                self.assertEqual(mgr.stats()["active_leases"], 0)

        # Legitimate TG private chat admin upload still succeeds
        tg_body = {"files": [str(self.src)], "session_gen": 2, "selector": "input",
                   "bot": "test-bot", "user_id": 1001, "source": "tg_cmd"}
        with mock.patch.object(srv, "_check_live_user_role", return_value="admin"), \
             mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
            resp_ok = await srv.internal_upload(self.req(tg_body, hub=hub))
        self.assertEqual(resp_ok.status, 200)
        self.assertEqual(mgr.stats()["active_leases"], 1)

    async def test_c8_cross_owner_takeover_and_midflight_revocation_races(self):
        # 1. Cross-owner / missing / empty / misconfigured owner_id rejected
        hub, page, mgr = self.make_hub(
            mode="async_hosted", owner_kind="external_harness", owner_id="harness-a",
            session_owner=("notifier-bot", 1001),
        )
        for req_body, expected_status in (
            ({"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "harness-b"}, 403),
            ({"files": [str(self.src)], "session_gen": 2, "selector": "input"}, 403),
            ({"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": ""}, 400),
            ({"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "harness-a", "bot": "notifier-bot"}, 403),
        ):
            with self.subTest(req_body=req_body), \
                 mock.patch("browser_hub.upload_policy.os.open") as opened, \
                 mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
                resp = await srv.internal_upload(self.req(req_body, hub=hub))
                self.assertEqual(resp.status, expected_status)
                opened.assert_not_called()

        # Misconfigured server with owner_id=None on external_harness
        hub_no_id, _, _ = self.make_hub(
            mode="async_hosted", owner_kind="external_harness", owner_id=None, session_owner=("notifier-bot", 1001)
        )
        with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
            resp_noid = await srv.internal_upload(self.req(
                {"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "harness-a"},
                hub=hub_no_id,
            ))
        self.assertEqual(resp_noid.status, 403)

        # 2. Mid-flight takeover=True / owner_id change / session_gen change in async_hosted
        for phase in ("after_copy_before_set", "after_set_files"):
            for mutation in ("takeover", "owner_id", "session_gen"):
                with self.subTest(phase=phase, mutation=mutation):
                    hub, page, mgr = self.make_hub(
                        mode="async_hosted", owner_kind="external_harness", owner_id="harness-a",
                        session_owner=("notifier-bot", 1001),
                    )
                    def apply_mutation():
                        if mutation == "takeover":
                            hub.takeover = True
                        elif mutation == "owner_id":
                            hub.owner_id = "harness-b"
                        else:
                            hub.session_gen += 1

                    if phase == "after_copy_before_set":
                        calls = []
                        orig_wait = page.wait_for_timeout
                        async def mut_wait(ms):
                            calls.append(ms)
                            await orig_wait(ms)
                            if len(calls) == 2:  # right after acquire_lease copied, before set_input_files
                                apply_mutation()
                        page.wait_for_timeout = mut_wait
                    else:
                        orig_set = page.set_input_files
                        async def mut_set(*a, **kw):
                            await orig_set(*a, **kw)
                            apply_mutation()
                        page.set_input_files = mut_set

                    body = {"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "harness-a"}
                    with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
                        resp = await srv.internal_upload(self.req(body, hub=hub))
                    self.assertIn(resp.status, (403, 409) if mutation == "session_gen" else (409,))
                    self.assertEqual(mgr.stats()["active_leases"], 0)
                    self.assertEqual(mgr.stats()["reserved_bytes"], 0)
                    if mutation == "takeover":
                        self.assertTrue(hub.takeover)  # Never auto-release human takeover

        # 3. Sync_external mid-flight takeover / owner change race
        for mutation in ("takeover", "owner_id", "session_gen"):
            with self.subTest(engine="sync_external", mutation=mutation):
                hub, _, _ = self.make_hub(
                    mode="sync_external", owner_kind="external_harness", owner_id="harness-a",
                    session_owner=("notifier-bot", 1001),
                )
                body = {"files": [str(self.src)], "session_gen": 2, "selector": "input", "owner_id": "harness-a"}
                with mock.patch("browser_hub.upload_policy.UploadPolicy.from_env", return_value=self.policy):
                    pending = asyncio.create_task(srv.internal_upload(self.req(body, hub=hub)))
                    await asyncio.sleep(0)
                    cmd = hub.sync_cmd_queue[0]
                    meta = {k: cmd[k] for k in (
                        "upload_id", "session_gen", "takeover_gen", "profile", "page_url",
                        "active_tab_index", "upload_page_token", "upload_nav_epoch"
                    )}
                    meta["lease_id"] = hub._sync_lease_id
                    if mutation == "takeover":
                        hub.takeover = True
                    elif mutation == "owner_id":
                        hub.owner_id = "harness-b"
                    else:
                        hub.session_gen += 1
                    chk = self.req(meta, hub=hub)
                    chk.headers["X-Sync-Lease-Id"] = hub._sync_lease_id
                    expected_statuses = (403, 409) if mutation == "session_gen" else (409,)
                    self.assertIn((await srv.internal_sync_upload_check(chk)).status, expected_statuses)
                    res_req = self.req({**meta, "result": {"ok": False, "code": "UPLOAD_SESSION_CHANGED"}}, hub=hub)
                    res_req.headers["X-Sync-Lease-Id"] = hub._sync_lease_id
                    self.assertIn((await srv.internal_sync_upload_result(res_req)).status, expected_statuses)
                    resp = await pending
                self.assertIn(resp.status, expected_statuses)
                if mutation == "takeover":
                    self.assertTrue(hub.takeover)


if __name__ == "__main__":
    unittest.main()

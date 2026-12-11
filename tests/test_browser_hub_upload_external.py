"""Offline external-engine upload routing and producer race regression tests."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from browser_hub.adapters.external_chromium import ExternalChromiumAdapter
from browser_hub.config import BrowserHubConfig
from browser_hub.upload_execution import SyncChooserStore, execute_upload_sync
from browser_hub.upload_policy import UploadError, UploadPolicy, UploadStagingManager

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "upload_test_ctl", ROOT / ".agents/skills/live-browser/scripts/live_browser_ctl.py"
)
assert SPEC is not None and SPEC.loader is not None
ctl = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ctl)


class Response:
    status_code = 200

    def __init__(self, data=None):
        self.data = {"ok": True} if data is None else data

    def json(self):
        return self.data


class Page:
    url = "https://example.test/upload"
    viewport_size = {"width": 800, "height": 600}

    def __init__(self):
        self.main_frame = object()
        self.events = {}
        self.uploads = []
        self.locator_count = 1
        self.is_file = True
        self.multiple = True
        self.closed = False
        self.on_count = None

    def on(self, event, callback):
        self.events[event] = callback

    def is_closed(self):
        return self.closed

    def locator(self, selector):
        return self

    def count(self):
        if self.on_count:
            self.on_count()
        return self.locator_count

    def element_handle(self):
        return self

    def evaluate(self, script):
        return {"file": self.is_file, "multiple": self.multiple}

    def set_input_files(self, files, **kwargs):
        self.uploads.append([Path(path).read_bytes() for path in files])

    def is_multiple(self):
        return self.multiple

    def set_files(self, files, **kwargs):
        self.set_input_files(files, **kwargs)

    def screenshot(self, **kwargs):
        return b"jpeg"

    def title(self):
        return "Upload"

    def wait_for_timeout(self, timeout):
        pass


class ExternalUploadTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "document.txt"
        self.source.write_bytes(b"document payload")
        self.policy = UploadPolicy((str(self.root),))

    def bridge(self):
        page = Page()
        bridge = ctl.SyncLiveBridge.__new__(ctl.SyncLiveBridge)
        bridge.raw_ctx = SimpleNamespace(pages=[page])
        bridge.enabled = True
        bridge.active_idx = 0
        bridge._sync_lease_id = "lease"
        bridge._sync_session_gen = 4
        bridge._last_takeover_gen = 2
        bridge._last_takeover = False
        bridge._profile_name = "work"
        bridge._owner_kind = "external_harness"
        bridge._owner_id = "harness"
        bridge._upload_pages = {}
        bridge._upload_chooser_store = None
        bridge._upload_executing = False
        bridge.client = SimpleNamespace(base_url="http://127.0.0.1:18795", _headers=lambda: {},
                                        session=SimpleNamespace(post=mock.Mock(return_value=Response())))
        state = bridge._upload_page_state(page)
        command = {"action": "upload", "upload_id": "job", "session_gen": 4, "takeover_gen": 2,
                   "profile": "work", "page_url": page.url, "active_tab_index": 0,
                   "upload_page_token": state["token"], "upload_nav_epoch": 0,
                   "request": {"files": [str(self.source)], "session_gen": 4,
                               "selector": "input[type=file]"}}
        return bridge, page, command

    def run_job(self, bridge, command):
        with mock.patch.object(UploadPolicy, "from_env", return_value=self.policy):
            bridge._exec_upload_sync(command)
        return bridge.client.session.post.call_args.kwargs["json"]["result"]

    def test_external_routes_only_to_authenticated_hub(self):
        config = BrowserHubConfig(default_profile="work")
        adapter = ExternalChromiumAdapter(config)
        with mock.patch("browser_hub.adapters.camoufox.CamoufoxAdapter.set_input_files",
                        return_value={"ok": True, "count": 1}) as route, \
                mock.patch.object(adapter, "_run_cli", side_effect=AssertionError("CLI forbidden")):
            result = adapter.set_input_files([str(self.source)], session_gen=4, selector="input")
        self.assertEqual(result, {"ok": True, "count": 1})
        self.assertEqual(route.call_args.kwargs["engine"], "external_chromium")
        self.assertEqual(route.call_args.kwargs["profile"], "work")

    def test_remote_hub_refused_before_routing(self):
        adapter = ExternalChromiumAdapter(BrowserHubConfig(hub_url="https://example.test:443",
                                                           default_profile="work"))
        with mock.patch("browser_hub.adapters.camoufox.CamoufoxAdapter.set_input_files") as route:
            with self.assertRaises(UploadError):
                adapter.set_input_files([str(self.source)], session_gen=4, selector="input")
        route.assert_not_called()

    def test_producer_positive_snapshots_not_original(self):
        bridge, page, command = self.bridge()
        self.assertEqual(self.run_job(bridge, command), {"ok": True, "count": 1})
        self.assertEqual(page.uploads, [[b"document payload"]])
        calls = bridge.client.session.post.call_args_list
        self.assertGreater(len(calls), 5)
        self.assertTrue(all(call.kwargs["allow_redirects"] is False for call in calls))

    def test_producer_auth_rejected_before_source_open(self):
        bridge, page, command = self.bridge()
        bridge.client.session.post.return_value = SimpleNamespace(status_code=403, json=lambda: {"ok": False})
        with mock.patch.object(UploadPolicy, "preflight", side_effect=AssertionError("source forbidden")):
            result = self.run_job(bridge, command)
        self.assertFalse(result["ok"])
        self.assertEqual(page.uploads, [])

    def test_pending_native_chooser_navigation_aborts_before_snapshot_read(self):
        bridge, page, command = self.bridge()
        page.events["filechooser"](page)
        chooser_id = next(iter(bridge._upload_chooser_store.entries))
        command["request"] = {"files": [str(self.source)], "session_gen": 4,
                              "chooser_id": chooser_id}
        page.wait_for_timeout = lambda timeout: page.events["framenavigated"](page.main_frame)
        with mock.patch.object(UploadPolicy, "acquire_lease", side_effect=AssertionError("no content read")) as acq:
            self.assertFalse(self.run_job(bridge, command)["ok"])
        acq.assert_not_called()
        self.assertEqual(page.uploads, [])

    def test_navigation_queued_during_snapshot_aborts_commit_and_cleans(self):
        bridge, page, command = self.bridge()
        pending = False
        cleaned = False
        pumps = 0
        staged_file = self.root / "staged.txt"
        staged_file.write_bytes(b"staged")

        class FakeLease:
            paths = [str(staged_file)]

            def commit(self):
                raise AssertionError("must not commit after navigation")

            def revoke(self):
                nonlocal cleaned
                cleaned = True

        def fake_acquire(policy_self, files, **kwargs):
            nonlocal pending
            pending = True
            return FakeLease()

        def pump(timeout):
            nonlocal pending, pumps
            pumps += 1
            if pending:
                pending = False
                page.events["framenavigated"](page.main_frame)

        page.wait_for_timeout = pump
        with mock.patch.object(UploadPolicy, "acquire_lease", fake_acquire):
            self.assertFalse(self.run_job(bridge, command)["ok"])
        self.assertEqual(pumps, 2)
        self.assertTrue(cleaned)
        self.assertEqual(page.uploads, [])

    def test_metadata_rejected_paths_never_pump_or_touch_browser(self):
        symlink = self.root / "linked.txt"
        symlink.symlink_to(self.source)
        for source in (str(symlink), "/etc/passwd", str(self.root / "missing.txt")):
            with self.subTest(source=source):
                page = Page()
                page.locator = mock.Mock(side_effect=AssertionError("no browser"))
                page.wait_for_timeout = mock.Mock(side_effect=AssertionError("no pump"))
                with self.assertRaises(UploadError):
                    execute_upload_sync(page, {"files": [source], "session_gen": 4,
                                               "selector": "input"}, policy=self.policy, guard=lambda: None)
                page.locator.assert_not_called()
                page.wait_for_timeout.assert_not_called()

    def test_same_url_navigation_rejected_at_browser_boundary(self):
        bridge, page, command = self.bridge()
        page.on_count = lambda: page.events["framenavigated"](page.main_frame)
        self.assertFalse(self.run_job(bridge, command)["ok"])
        self.assertEqual(page.uploads, [])

    def test_stale_tab_gen_profile_owner_and_takeover_rejected(self):
        mutations = {
            "boolean_gen": lambda b, p, c: c.update(session_gen=True),
            "profile": lambda b, p, c: c.update(profile="other"),
            "takeover": lambda b, p, c: setattr(b, "_last_takeover", True),
            "tab": lambda b, p, c: setattr(b, "active_idx", 1),
            "navigation": lambda b, p, c: c.update(upload_nav_epoch=1),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                bridge, page, command = self.bridge()
                bridge.raw_ctx.pages.append(Page())
                mutate(bridge, page, command)
                self.assertFalse(self.run_job(bridge, command)["ok"])
                self.assertEqual(page.uploads, [])

    def test_sync_selector_ambiguity_and_nonfile_rejected(self):
        for count, is_file in ((0, True), (2, True), (1, False)):
            page = Page()
            page.locator_count, page.is_file = count, is_file
            with self.assertRaises(UploadError):
                execute_upload_sync(page, {"files": [str(self.source)], "session_gen": 4,
                                           "selector": "input"}, policy=self.policy, guard=lambda: None)
            self.assertEqual(page.uploads, [])

    def test_native_chooser_bound_single_use(self):
        bridge, page, command = self.bridge()
        page.events["filechooser"](page)
        store = bridge._upload_chooser_store
        chooser_id = next(iter(store.entries))
        command["request"] = {"files": [str(self.source)], "session_gen": 4, "chooser_id": chooser_id}
        self.assertTrue(self.run_job(bridge, command)["ok"])
        self.assertFalse(self.run_job(bridge, command)["ok"])
        self.assertEqual(len(page.uploads), 1)

    def test_native_chooser_revoked_by_owner_profile_takeover_rollover(self):
        for attribute, value in (("_owner_id", "changed"), ("_owner_kind", "human"),
                                 ("_profile_name", "other"), ("_last_takeover_gen", 3)):
            with self.subTest(attribute=attribute):
                bridge, page, command = self.bridge()
                page.events["filechooser"](page)
                chooser_id = next(iter(bridge._upload_chooser_store.entries))
                command["request"] = {"files": [str(self.source)], "session_gen": 4,
                                      "chooser_id": chooser_id}
                setattr(bridge, attribute, value)
                self.assertFalse(self.run_job(bridge, command)["ok"])
                self.assertEqual(page.uploads, [])

    def test_sync_chooser_ttl_cap_binding(self):
        store = SyncChooserStore(ttl=0, cap=1)
        store.register("id", Page(), (1,))
        with self.assertRaises(UploadError):
            store.claim("id", (1,), lambda: None)
        store = SyncChooserStore(cap=1)
        store.register("id", Page(), (1,))
        with self.assertRaises(UploadError):
            store.register("id2", Page(), (1,))
        with self.assertRaises(UploadError):
            store.claim("id", (2,), lambda: None)

    def test_checkpoint_dispatches_upload_without_takeover(self):
        bridge, page, command = self.bridge()
        bridge._in_checkpoint = False
        bridge._held_buttons = {}
        bridge._last_clip = ""
        bridge._acked_tab_cmds = []
        bridge._rejected_tab_cmds = []
        bridge._pending_toasts = []
        bridge.notify = False
        bridge.client.bot = None
        bridge._read_x11_clip = lambda: ""
        bridge.client.session.post.return_value = Response({
            "ok": True, "sync_lease_id": "lease", "session_gen": 4, "takeover_gen": 2,
            "takeover": False, "commands": [command],
        })
        with mock.patch.object(bridge, "_exec_upload_sync") as execute:
            bridge.sync_checkpoint(allow_takeover_loop=False)
        execute.assert_called_once_with(command)
        push = bridge.client.session.post.call_args.args[0]
        self.assertIn("upload_page_token=", push)
        self.assertIn("upload_nav_epoch=0", push)

    def test_checkpoint_full_producer_upload_and_takeover_barrier(self):
        for takeover in (False, True):
            with self.subTest(takeover=takeover):
                bridge, page, command = self.bridge()
                bridge._in_checkpoint = False
                bridge._held_buttons = {}
                bridge._last_clip = ""
                bridge._acked_tab_cmds = []
                bridge._rejected_tab_cmds = []
                bridge._pending_toasts = []
                bridge.notify = False
                bridge.client.bot = None
                bridge._read_x11_clip = lambda: ""

                def post(url, **kwargs):
                    if "/internal/sync/push?" in url:
                        return Response({"ok": True, "sync_lease_id": "lease", "session_gen": 4,
                                         "takeover_gen": 2, "takeover": takeover,
                                         "commands": [command]})
                    return Response()

                bridge.client.session.post.side_effect = post
                with mock.patch.object(UploadPolicy, "from_env", return_value=self.policy):
                    bridge.sync_checkpoint(allow_takeover_loop=False)
                self.assertEqual(len(page.uploads), 0 if takeover else 1)
                result = bridge.client.session.post.call_args.kwargs["json"]["result"]
                self.assertEqual(result["ok"], not takeover)

    def test_trigger_expectation_installed_before_click_and_cleaned(self):
        page = Page()
        events = []

        class Expectation:
            value = page

            def __enter__(self):
                events.append("enter")
                return self

            def __exit__(self, *args):
                events.append("exit")

        page.expect_file_chooser = lambda **kw: Expectation()
        page.click = lambda **kw: events.append("click")
        execute_upload_sync(page, {"files": [str(self.source)], "session_gen": 4,
                                   "trigger_selector": "button"}, policy=self.policy, guard=lambda: None)
        self.assertEqual(events, ["enter", "click", "exit"])
        self.assertEqual(len(page.uploads), 1)

    def test_trigger_post_enter_revocation_cleans_listener(self):
        page = Page()
        events = []
        revoked = False

        class Expectation:
            def __enter__(self):
                nonlocal revoked
                revoked = True
                events.append("enter")

            def __exit__(self, *args):
                events.append("exit")

        def guard():
            if revoked:
                raise UploadError("UPLOAD_UNAUTHORIZED")

        page.expect_file_chooser = lambda **kw: Expectation()
        page.click = lambda **kw: events.append("click")
        with self.assertRaises(UploadError):
            execute_upload_sync(page, {"files": [str(self.source)], "session_gen": 4,
                                       "trigger_selector": "button"}, policy=self.policy, guard=guard)
        self.assertEqual(events, ["enter", "exit"])
        self.assertEqual(page.uploads, [])

    def test_navigation_removes_native_chooser_capability(self):
        bridge, page, command = self.bridge()
        page.events["filechooser"](page)
        self.assertEqual(len(bridge._upload_chooser_store.entries), 1)
        page.events["framenavigated"](page.main_frame)
        self.assertEqual(bridge._upload_chooser_store.entries, {})

    def test_multiple_capability_enforced(self):
        second = self.root / "second.txt"
        second.write_bytes(b"second")
        page = Page()
        page.multiple = False
        with self.assertRaises(UploadError):
            execute_upload_sync(page, {"files": [str(self.source), str(second)], "session_gen": 4,
                                       "selector": "input"}, policy=self.policy, guard=lambda: None)
        self.assertEqual(page.uploads, [])

    def test_external_result_nested_scrub(self):
        adapter = ExternalChromiumAdapter(BrowserHubConfig(default_profile="work"))
        with mock.patch("browser_hub.adapters.camoufox.CamoufoxAdapter.set_input_files",
                        return_value={"ok": True, "nested": {"filename": "document.txt",
                                                             "detail": str(self.source)}}):
            result = adapter.set_input_files([str(self.source)], session_gen=4, selector="input")
        self.assertNotIn("document.txt", json.dumps(result))
        self.assertNotIn(str(self.root), json.dumps(result))

    def test_c1_sync_delayed_chunked_read_survives_source_mutation_and_deletion(self):
        payload = b"video-stream-" * 2048
        expected_sha = hashlib.sha256(payload).hexdigest()
        for entry in ("selector", "chooser_id", "trigger_selector"):
            with self.subTest(entry=entry):
                src = self.root / f"media-{entry}.mp4"
                src.write_bytes(payload)
                stage_dir = self.root / f"stage-{entry}"
                mgr = UploadStagingManager(staging_root=str(stage_dir), manager_name="sync_c1", auto_reap=False)
                self.addCleanup(mgr.close)
                bridge, page, command = self.bridge()
                bridge._upload_staging = mgr
                recorded_paths = []
                page.set_input_files = lambda files, **kw: recorded_paths.extend(files)
                page.set_files = lambda files, **kw: recorded_paths.extend(files)

                if entry == "selector":
                    command["request"] = {"files": [str(src)], "session_gen": 4, "selector": "input[type=file]"}
                elif entry == "chooser_id":
                    page.events["filechooser"](page)
                    cid = next(iter(bridge._upload_chooser_store.entries))
                    command["request"] = {"files": [str(src)], "session_gen": 4, "chooser_id": cid}
                else:
                    class Expectation:
                        value = page

                        def __enter__(self):
                            return self

                        def __exit__(self, *args):
                            return False

                    page.expect_file_chooser = lambda **kw: Expectation()
                    page.click = lambda **kw: None
                    command["request"] = {"files": [str(src)], "session_gen": 4, "trigger_selector": "button.upload"}

                res = self.run_job(bridge, command)
                self.assertEqual(res, {"ok": True, "count": 1})
                self.assertEqual(len(recorded_paths), 1)
                staged_path = Path(recorded_paths[0])
                self.assertNotEqual(staged_path.resolve(), src.resolve())
                # Modify, replace, and delete original source AFTER set_input_files returned
                src.write_bytes(b"corrupted")
                replacement = self.root / f"replacement-{entry}.mp4"
                replacement.write_bytes(b"replaced-content")
                os.replace(replacement, src)
                src.unlink()
                self.assertFalse(src.exists())
                self.assertTrue(staged_path.is_file())

                # Delayed chunked read from staged snapshot
                chunks = []
                with staged_path.open("rb") as fh:
                    while True:
                        part = fh.read(4096)
                        if not part:
                            break
                        chunks.append(part)
                self.assertEqual(hashlib.sha256(b"".join(chunks)).hexdigest(), expected_sha)

    def test_c2_c3_sync_failure_result_reject_page_close_and_spa_nav(self):
        stage_dir = self.root / "stage_lifecycle"
        mgr = UploadStagingManager(staging_root=str(stage_dir), manager_name="sync_c2_c3", auto_reap=False)
        self.addCleanup(mgr.close)

        # 1. C2: post-set-files guard rejection -> immediate revoke, zero residue, chooser not restored
        bridge, page, command = self.bridge()
        bridge._upload_staging = mgr
        page.events["filechooser"](page)
        cid = next(iter(bridge._upload_chooser_store.entries))
        command["request"] = {"files": [str(self.source)], "session_gen": 4, "chooser_id": cid}
        orig_set = page.set_files

        def revoke_after_set(files, **kw):
            orig_set(files, **kw)
            bridge._last_takeover = True

        page.set_files = revoke_after_set
        res = self.run_job(bridge, command)
        self.assertFalse(res["ok"])
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)
        self.assertEqual(bridge._upload_chooser_store.entries, {})

        # 2. C2: /internal/sync/upload/result rejected (409) or network error -> revokes committed lease
        for fail_mode in ("http_409", "timeout_exc"):
            with self.subTest(fail_mode=fail_mode):
                bridge, page, command = self.bridge()
                bridge._upload_staging = mgr

                def post_resp(url, **kwargs):
                    if url.endswith("/internal/sync/upload/result"):
                        if fail_mode == "http_409":
                            r = Response({"ok": False, "code": "UPLOAD_SESSION_CHANGED"})
                            r.status_code = 409
                            return r
                        raise TimeoutError("result timeout")
                    return Response()

                bridge.client.session.post.side_effect = post_resp
                with mock.patch.object(UploadPolicy, "from_env", return_value=self.policy):
                    bridge._exec_upload_sync(command)
                self.assertEqual(mgr.stats()["active_leases"], 0)
                self.assertEqual(mgr.stats()["reserved_bytes"], 0)

        # 3. C3: Same-origin SPA framenavigated MUST NOT delete committed snapshot; page close MUST delete it
        bridge, page, command = self.bridge()
        bridge._upload_staging = mgr
        recorded = []
        page.set_input_files = lambda files, **kw: recorded.extend(files)
        self.assertEqual(self.run_job(bridge, command), {"ok": True, "count": 1})
        staged = Path(recorded[0])
        self.assertTrue(staged.is_file())
        # Same-origin SPA navigation
        page.events["framenavigated"](page.main_frame)
        self.assertTrue(staged.is_file())
        self.assertEqual(mgr.stats()["active_leases"], 1)
        # Page close triggers immediate cleanup
        page.closed = True
        page.events["close"]()
        self.assertFalse(staged.exists())
        self.assertEqual(mgr.stats()["active_leases"], 0)
        self.assertEqual(mgr.stats()["reserved_bytes"], 0)

        # 4. C3: Bridge.close() revokes remaining active leases
        bridge2, page2, command2 = self.bridge()
        bridge2._upload_staging = mgr
        recorded2 = []
        page2.set_input_files = lambda files, **kw: recorded2.extend(files)
        self.assertEqual(self.run_job(bridge2, command2), {"ok": True, "count": 1})
        self.assertTrue(Path(recorded2[0]).is_file())
        bridge2.close(skip_final_checkpoint=True)
        self.assertFalse(Path(recorded2[0]).exists())
        self.assertEqual(mgr.stats()["active_leases"], 0)


if __name__ == "__main__":
    unittest.main()

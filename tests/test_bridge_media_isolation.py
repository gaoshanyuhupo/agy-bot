#!/usr/bin/env python3
"""Offline unit tests for cross-bot screenshot isolation and bridge media anti-crosstalk (C1-C7)."""

from __future__ import annotations

import importlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))


_VALID_PNG_BYTES = (
    b"\x89PNG\r\n\x1a\n"
    + b"\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde"
    + b"\x00" * 128
)


def _write_img(path: Path, mtime: float | None = None, payload: bytes = _VALID_PNG_BYTES) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def _load_isolated_bridge(
    tmp: str,
    *,
    bot_token: str = "1234567890:EXAMPLE_TOKEN_MEDIA_ISOLATION_A",
    state_name: str = ".agy-tg-bridge-alpha-state.json",
    workdir: str | None = None,
    extra_env: dict[str, str] | None = None,
):
    fake_home = os.path.join(tmp, "home")
    os.makedirs(fake_home, exist_ok=True)
    ws_dir = workdir or os.path.join(fake_home, "agy-workspace")
    os.makedirs(ws_dir, exist_ok=True)
    state_file = os.path.join(fake_home, state_name)
    claims_file = os.path.join(tmp, "claims.json")
    outbox_dir = os.path.join(tmp, "outbox-alpha")
    os.makedirs(outbox_dir, exist_ok=True)
    env_patch = {
        "HOME": fake_home,
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": state_file,
        "AGY_TG_WORKDIR": ws_dir,
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "-1001234567890,111",
        "AGY_TG_ALLOWED_USERS": "111",
        "AGY_TG_BOT_TOKEN": bot_token,
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_BOT_CHAIN": "",
        "AGY_BOT_ORIGIN_MSG_ID": "0",
        "AGY_BOT_MENTION_HOP": "0",
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import agent_driver  # noqa: E402
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(agent_driver)
        importlib.reload(bot_bus)
        importlib.reload(bridge)
        bridge.HOME = fake_home
        bridge.STATE_FILE = state_file
        bridge.IMG_CLAIMS_FILE = claims_file
        bridge.BOT_OUTBOX_DIR = outbox_dir
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        return bridge, agent_driver, fake_home, ws_dir


class _FakeDriverSession:
    """Minimal AgentSession double for deterministic `run_turn` testing."""

    driver_name = "fake_media"

    def __init__(self, events):
        self._events = list(events)
        self.capabilities = mock.MagicMock(
            engine_name="fake_media",
            supports_transcript=False,
            supports_compact=False,
            supports_resume=True,
        )
        self.last_used = time.time()
        self.cid = None

    def send_user_prompt(self, prompt, **kwargs):
        return True

    def next_event(self, timeout=0.25):
        if self._events:
            return self._events.pop(0)
        return {"event": "__eof__"}

    def is_alive(self):
        return True

    def close(self, force=False):
        pass

    def get_stderr_text(self):
        return ""


class _FakeTgResp:
    status_code = 200
    text = '{"ok": true, "result": {}}'

    def json(self):
        return {"ok": True, "result": {}}


class TestC1SiblingConcurrencyAndOverlap(unittest.TestCase):
    """C1: `_other_bridge_is_busy(since_ts)` hardening + Step 4 suppression without claiming."""

    def test_other_bridge_is_busy_skips_sidecars_corrupt_and_non_dict_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, _ws = _load_isolated_bridge(tmp)
            home_p = Path(fake_home)
            now = time.time()

            # Own state is in_flight, must be ignored when checking sibling bridges
            (home_p / ".agy-tg-bridge-alpha-state.json").write_text(
                json.dumps({"in_flight": {"started_at": now - 2}}),
                encoding="utf-8",
            )
            # Sidecar queue/reload files and corrupt/array JSON files must be skipped safely
            (home_p / ".agy-tg-bridge-beta-state.json.queue.json").write_text(
                json.dumps([{"id": "q1", "in_flight": {"started_at": now}}]),
                encoding="utf-8",
            )
            (home_p / ".agy-tg-bridge-beta-state.json.reload_pending.json").write_text(
                json.dumps({"in_flight": {"started_at": now}}),
                encoding="utf-8",
            )
            (home_p / ".agy-tg-bridge-00-corrupt-state.json").write_text(
                "{not valid json",
                encoding="utf-8",
            )
            (home_p / ".agy-tg-bridge-01-array-state.json").write_text(
                json.dumps(["unexpected", "array"]),
                encoding="utf-8",
            )

            self.assertFalse(bridge._other_bridge_is_busy())
            self.assertFalse(bridge._other_bridge_is_busy(since_ts=now - 10))

            # Add an actually active sibling alphabetically after corrupt/array files
            (home_p / ".agy-tg-bridge-zz-live-state.json").write_text(
                json.dumps(
                    {
                        "in_flight": None,
                        "scopes": {"200": {"in_flight": {"started_at": now - 3}}},
                    }
                ),
                encoding="utf-8",
            )
            self.assertTrue(bridge._other_bridge_is_busy())
            self.assertTrue(bridge._other_bridge_is_busy(since_ts=now - 10))

    def test_other_bridge_is_busy_overlap_window_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, _ws = _load_isolated_bridge(tmp)
            home_p = Path(fake_home)
            now = time.time()

            sibling_state = home_p / ".agy-tg-bridge-beta-state.json"
            sibling_state.write_text(
                json.dumps(
                    {
                        "in_flight": None,
                        "scopes": {
                            "300": {
                                "in_flight": None,
                                "last_turn": {
                                    "started_at": int(now - 12),
                                    "finished_at": now - 4.0,
                                    "status": "SUCCESS",
                                },
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            # No active in_flight when since_ts=0
            self.assertFalse(bridge._other_bridge_is_busy(since_ts=0.0))
            # Overlaps [now - 8, now] because finished_at = now - 4 >= now - 8
            self.assertTrue(bridge._other_bridge_is_busy(since_ts=now - 8.0))
            # Does NOT overlap [now - 2, now] because finished_at = now - 4 < now - 2
            self.assertFalse(bridge._other_bridge_is_busy(since_ts=now - 2.0))

            # Also verify top-level `last_turn_finished_ts` mirror works directly
            sibling_state.write_text(
                json.dumps({"in_flight": None, "last_turn_finished_ts": now - 3.0, "scopes": {}}),
                encoding="utf-8",
            )
            self.assertTrue(bridge._other_bridge_is_busy(since_ts=now - 6.0))
            self.assertFalse(bridge._other_bridge_is_busy(since_ts=now - 1.0))

    def test_run_turn_persists_last_turn_finished_timestamps(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            fake_sess = _FakeDriverSession(
                [
                    {"event": "init", "conversation_id": "conv-c1-ts"},
                    {
                        "event": "result",
                        "result": {"status": "SUCCESS", "conversation_id": "conv-c1-ts", "response": "ok"},
                    },
                ]
            )
            t0 = time.time()
            with (
                mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                mock.patch.object(bridge, "send_rich", return_value=(101, "ok")),
                mock.patch.object(bridge, "send", return_value=101),
                mock.patch.object(bridge, "tg", return_value=_FakeTgResp()),
                mock.patch.object(bridge, "push_step_images"),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact"),
            ):
                bridge.run_agy(111, "ping", user_id=111, override_workdir=ws_dir)

            saved = json.loads(Path(bridge.STATE_FILE).read_text(encoding="utf-8"))
            self.assertIsNone(saved.get("in_flight"))
            self.assertGreaterEqual(float(saved.get("last_turn_finished_ts") or 0), t0 - 0.5)
            sc = saved["scopes"]["111"]
            self.assertIsNone(sc.get("in_flight"))
            self.assertGreaterEqual(float(sc["last_turn"].get("finished_at") or 0), t0 - 0.5)

    def test_step4_suppressed_under_sibling_in_flight_or_overlap_without_claiming(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            _write_img(Path(ws_dir) / "sibling_cap.png", mtime=now - 2.0)

            for label, payload in (
                (
                    "in_flight",
                    {"in_flight": {"started_at": now - 3.0}, "scopes": {}},
                ),
                (
                    "overlap_finished",
                    {
                        "in_flight": None,
                        "last_turn_finished_ts": now - 2.0,
                        "scopes": {
                            "200": {
                                "in_flight": None,
                                "last_turn": {"started_at": int(now - 6), "finished_at": now - 2.0, "status": "SUCCESS"},
                            }
                        },
                    },
                ),
            ):
                with self.subTest(mode=label):
                    (Path(fake_home) / ".agy-tg-bridge-beta-state.json").write_text(
                        json.dumps(payload), encoding="utf-8"
                    )
                    with mock.patch.object(
                        bridge, "_claim_shared_image", wraps=bridge._claim_shared_image
                    ) as claim_spy:
                        imgs = bridge.collect_step_images(
                            step_text="checked status",
                            cid="conv-c1",
                            turn_started=turn_started,
                            before_files={},
                            sent_mtimes={},
                            live_watch=True,
                            turn_tool_texts=['run_command {"command": "playwright --version"}'],
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                    self.assertEqual([], imgs)
                    self.assertEqual(0, claim_spy.call_count)


class TestC2CrossProjectDirIsolation(unittest.TestCase):
    """C2: When `realpath(active_wdir) != realpath(WORKDIR)`, Step 4 never scans default `WORKDIR`."""

    def test_step4_never_scans_default_workdir_when_active_wdir_differs(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, default_ws = _load_isolated_bridge(tmp)
            other_project = os.path.join(fake_home, "project-other")
            os.makedirs(other_project, exist_ok=True)

            now = time.time()
            turn_started = now - 5.0
            # Image dropped in default WORKDIR while this bot is working in `other_project`
            _write_img(Path(default_ws) / "other_bot_dm.png", mtime=now - 1.0)

            with mock.patch.object(
                bridge, "_claim_shared_image", wraps=bridge._claim_shared_image
            ) as claim_spy:
                imgs = bridge.collect_step_images(
                    step_text="",
                    cid="conv-c2",
                    turn_started=turn_started,
                    before_files={},
                    sent_mtimes={},
                    live_watch=True,
                    turn_tool_texts=['run_command {"command": "playwright --version"}'],
                    workdir=other_project,
                    allow_brain_access=False,
                )
            self.assertEqual([], imgs)
            self.assertEqual(0, claim_spy.call_count)


class TestC3DoneStdoutIsolation(unittest.TestCase):
    """C3: Tool `DONE` stdout must never enter `turn_tool_texts` in bridge.py or agent_driver.py."""

    def test_bridge_run_turn_excludes_done_stdout_from_turn_tool_texts(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            leaked_img = _write_img(Path(ws_dir) / "foreign_shot.png", mtime=now + 0.1)

            fake_sess = _FakeDriverSession(
                [
                    {"event": "init", "conversation_id": "conv-c3-bridge"},
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "ACTIVE",
                            "step_index": 1,
                            "tool_name": "run_command",
                            "tool_info": {"command": "browser-hub doctor"},
                        },
                    },
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "DONE",
                            "step_index": 1,
                            "tool_name": "run_command",
                            "tool_info": {
                                "output": (
                                    f"screenshot_dir: {ws_dir}\n"
                                    f"external_chromium: ok\n"
                                    f"found: {leaked_img}\n"
                                )
                            },
                            "duration_seconds": 0.1,
                        },
                    },
                    {
                        "event": "result",
                        "result": {
                            "status": "SUCCESS",
                            "conversation_id": "conv-c3-bridge",
                            "response": "doctor ok",
                        },
                    },
                ]
            )

            captured_tool_texts: list[list[str]] = []

            def _spy_push_step_images(*args, **kwargs):
                ttt = list(kwargs.get("turn_tool_texts") or [])
                captured_tool_texts.append(ttt)

            with (
                mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                mock.patch.object(bridge, "send_rich", return_value=(102, "doctor ok")),
                mock.patch.object(bridge, "send", return_value=102),
                mock.patch.object(bridge, "tg", return_value=_FakeTgResp()),
                mock.patch.object(bridge, "push_step_images", side_effect=_spy_push_step_images),
                mock.patch.object(bridge, "_maybe_post_turn_auto_compact"),
            ):
                bridge.run_agy(111, "check doctor", user_id=111, override_workdir=ws_dir)

            self.assertTrue(captured_tool_texts)
            ttt = captured_tool_texts[-1]
            joined = "\n".join(ttt)
            self.assertIn("browser-hub doctor", joined)
            self.assertNotIn("screenshot_dir", joined)
            self.assertNotIn("external_chromium", joined)
            self.assertNotIn("foreign_shot.png", joined)

            explicit_paths, has_visual, _ = bridge._extract_turn_image_context(
                "conv-c3-bridge", 0, ttt, allow_transcript_read=False
            )
            self.assertEqual([], explicit_paths)
            self.assertFalse(has_visual)
            imgs = bridge.collect_step_images(
                step_text="doctor ok",
                cid="conv-c3-bridge",
                turn_started=now - 1.0,
                before_files={},
                sent_mtimes={},
                live_watch=False,
                turn_tool_texts=ttt,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], imgs)

    def test_agent_driver_stream_turn_excludes_done_stdout(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, agent_driver, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            leaked_img = _write_img(Path(ws_dir) / "foreign_find.png", mtime=now)

            stream_lines = [
                json.dumps({"event": "init", "conversation_id": "conv-c3-drv"}) + "\n",
                json.dumps(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "ACTIVE",
                            "step_index": 1,
                            "tool_name": "run_command",
                            "tool_info": {"command": "find . -maxdepth 1"},
                        },
                    }
                )
                + "\n",
                json.dumps(
                    {
                        "event": "step_update",
                        "step_update": {
                            "step_type": "tool",
                            "state": "DONE",
                            "step_index": 1,
                            "tool_name": "run_command",
                            "tool_info": {
                                "output": f"screenshot_dir external_chromium {leaked_img}"
                            },
                        },
                    }
                )
                + "\n",
                json.dumps(
                    {
                        "event": "result",
                        "result": {"status": "SUCCESS", "conversation_id": "conv-c3-drv", "response": "done"},
                    }
                )
                + "\n",
            ]

            class _FakePipe:
                def __init__(self, lines):
                    self._it = iter(lines)

                def __iter__(self):
                    return self

                def __next__(self):
                    return next(self._it)

                def readline(self):
                    try:
                        return next(self._it)
                    except StopIteration:
                        return ""

                def close(self):
                    pass

            class _FakeProc:
                def __init__(self, lines):
                    self.pid = 999999
                    self.returncode = 0
                    self.stdout = _FakePipe(lines)
                    self.stderr = _FakePipe([])

                def wait(self, timeout=None):
                    return 0

            with (
                mock.patch.object(agent_driver.subprocess, "Popen", return_value=_FakeProc(stream_lines)),
                mock.patch.object(agent_driver, "_read_proc_starttime", return_value="12345"),
            ):
                res = agent_driver.run_one_shot_session(
                    prompt="list files",
                    workdir=ws_dir,
                    host=bridge,
                )

            ttt = res["turn_tool_texts"]
            self.assertEqual(1, len(ttt))
            self.assertIn("find . -maxdepth 1", ttt[0])
            self.assertNotIn("screenshot_dir", ttt[0])
            self.assertNotIn("external_chromium", ttt[0])
            self.assertNotIn("foreign_find.png", ttt[0])

            explicit_paths, has_visual, _ = bridge._extract_turn_image_context(
                "conv-c3-drv", 0, ttt, allow_transcript_read=False
            )
            self.assertEqual([], explicit_paths)
            self.assertFalse(has_visual)


class TestC4HomeExpansionAndDirTargetCopy(unittest.TestCase):
    """C4: Safe `~/` & `$HOME/` & `${HOME}/` expansion + directory-target `cp` basename attribution."""

    def test_explicit_tilde_and_home_var_targets_hit_under_concurrency_only_for_owner(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0

            # Sibling bridge is actively running concurrently
            (Path(fake_home) / ".agy-tg-bridge-sibling-state.json").write_text(
                json.dumps({"in_flight": {"started_at": now - 2.0}, "scopes": {}}),
                encoding="utf-8",
            )

            cases = [
                ("tilde", "out_tilde.png", "cp ~/.cache/browser-hub/screenshots/src1.png ~/agy-workspace/out_tilde.png"),
                ("dollar_home", "out_dollar.png", 'cp "$HOME/.cache/browser-hub/screenshots/src2.png" "$HOME/agy-workspace/out_dollar.png"'),
                ("braced_home", "out_braces.png", 'cp "${HOME}/.cache/browser-hub/screenshots/src3.png" "${HOME}/agy-workspace/out_braces.png"'),
            ]
            for label, fname, cmd in cases:
                with self.subTest(form=label):
                    img_p = _write_img(Path(ws_dir) / fname, mtime=now - 1.0)
                    # Owner bot mentions the target path in ACTIVE tool call -> hits
                    owner_imgs = bridge.collect_step_images(
                        step_text="",
                        cid="conv-owner",
                        turn_started=turn_started,
                        before_files={},
                        sent_mtimes={},
                        live_watch=False,
                        turn_tool_texts=[f'bash {{"command": {json.dumps(cmd)}}}'],
                        workdir=ws_dir,
                        allow_brain_access=False,
                    )
                    self.assertEqual([os.path.realpath(img_p)], [p for p, _ in owner_imgs])

                    # Unrelated sibling bot (does not mention filename) -> empty
                    sibling_imgs = bridge.collect_step_images(
                        step_text="",
                        cid="conv-other",
                        turn_started=turn_started,
                        before_files={},
                        sent_mtimes={},
                        live_watch=False,
                        turn_tool_texts=['run_command {"command": "playwright --version"}'],
                        workdir=ws_dir,
                        allow_brain_access=False,
                    )
                    self.assertEqual([], sibling_imgs)

            # Security check: arbitrary env vars, ~otheruser, and traversal must NOT expand/leak
            outside_img = _write_img(Path(tmp) / "outside_secret.png", mtime=now - 1.0)
            self.assertEqual("$SECRET_TOKEN/x.png", bridge._expand_bridge_path("$SECRET_TOKEN/x.png"))
            self.assertEqual("~otheruser/x.png", bridge._expand_bridge_path("~otheruser/x.png"))
            trav_imgs = bridge.collect_step_images(
                step_text="",
                cid="conv-trav",
                turn_started=turn_started,
                before_files={},
                sent_mtimes={},
                live_watch=False,
                turn_tool_texts=[f'bash {{"command": "cp ~/../{outside_img.name} ~/../{outside_img.name}"}}'],
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], trav_imgs)

    def test_dir_target_cp_from_cache_hits_owner_and_blocks_sibling_and_unsafe_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0

            # Sibling bridge is actively running concurrently
            (Path(fake_home) / ".agy-tg-bridge-sibling-state.json").write_text(
                json.dumps({"in_flight": {"started_at": now - 2.0}, "scopes": {}}),
                encoding="utf-8",
            )

            cache_dir = Path(fake_home) / ".cache" / "browser-hub" / "screenshots"
            for label, fname, cmd_tpl in (
                ("tilde_dir_cp", "demo_cap_tilde.png", "cp ~/.cache/browser-hub/screenshots/{fn} ~/agy-workspace/"),
                ("dollar_dir_cp", "demo_cap_dollar.png", 'cp "$HOME/.cache/browser-hub/screenshots/{fn}" "$HOME/agy-workspace/"'),
                ("braced_dir_cp", "demo_cap_braces.png", 'cp "${{HOME}}/.cache/browser-hub/screenshots/{fn}" "${{HOME}}/agy-workspace/"'),
            ):
                with self.subTest(form=label):
                    _write_img(cache_dir / fname, mtime=now - 1.0)
                    dest = _write_img(Path(ws_dir) / fname, mtime=now - 1.0)
                    cmd = cmd_tpl.format(fn=fname)

                    owner_imgs = bridge.collect_step_images(
                        step_text="",
                        cid="conv-owner-cp",
                        turn_started=turn_started,
                        before_files={},
                        sent_mtimes={},
                        live_watch=False,
                        turn_tool_texts=[f'bash {{"command": {json.dumps(cmd)}}}'],
                        workdir=ws_dir,
                        allow_brain_access=False,
                    )
                    self.assertEqual([os.path.realpath(dest)], [p for p, _ in owner_imgs])

                    # Sibling without filename in ACTIVE tool call must still return []
                    sibling_imgs = bridge.collect_step_images(
                        step_text="",
                        cid="conv-sibling-cp",
                        turn_started=turn_started,
                        before_files={},
                        sent_mtimes={},
                        live_watch=False,
                        turn_tool_texts=['run_command {"command": "ls -la ~/agy-workspace"}'],
                        workdir=ws_dir,
                        allow_brain_access=False,
                    )
                    self.assertEqual([], sibling_imgs)

            # Security & freshness boundaries for Step 2b:
            # 1) Symlink inside active_wdir pointing into .cache must be rejected
            cache_sym_src = _write_img(cache_dir / "sym_cap.png", mtime=now - 1.0)
            os.symlink(cache_sym_src, Path(ws_dir) / "sym_cap.png")
            sym_imgs = bridge.collect_step_images(
                step_text="",
                cid="conv-sym",
                turn_started=turn_started,
                before_files={},
                sent_mtimes={},
                live_watch=False,
                turn_tool_texts=['bash {"command": "cp ~/.cache/browser-hub/screenshots/sym_cap.png ~/agy-workspace/"}'],
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], sym_imgs)

            # 2) Unchanged pre-existing file in before_files must be rejected
            old_mtime = now - 0.5
            old_dest = _write_img(Path(ws_dir) / "unchanged_cap.png", mtime=old_mtime)
            old_imgs = bridge.collect_step_images(
                step_text="",
                cid="conv-old",
                turn_started=turn_started,
                before_files={str(old_dest): old_mtime},
                sent_mtimes={},
                live_watch=False,
                turn_tool_texts=['bash {"command": "cp ~/.cache/browser-hub/screenshots/unchanged_cap.png ~/agy-workspace/"}'],
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], old_imgs)

            # 3) Tiny file (<= 64 bytes) must be rejected
            _write_img(Path(ws_dir) / "tiny_cap.png", mtime=now - 1.0, payload=b"tiny")
            tiny_imgs = bridge.collect_step_images(
                step_text="",
                cid="conv-tiny",
                turn_started=turn_started,
                before_files={},
                sent_mtimes={},
                live_watch=False,
                turn_tool_texts=['bash {"command": "cp ~/.cache/browser-hub/screenshots/tiny_cap.png ~/agy-workspace/"}'],
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], tiny_imgs)


class TestC5SingleBotAndIsolatedDirsCompat(unittest.TestCase):
    """C5: Isolated outbox/brain dirs, single-bot visual tools, explicit reply links, and uid/old guards."""

    def test_isolated_outbox_and_brain_dirs_unaffected_by_sibling_concurrency(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            cid = "conv-c5-iso"

            # Sibling is busy
            (Path(fake_home) / ".agy-tg-bridge-sibling-state.json").write_text(
                json.dumps({"in_flight": {"started_at": now - 2.0}, "scopes": {}}),
                encoding="utf-8",
            )

            outbox_img = _write_img(Path(bridge.BOT_OUTBOX_DIR) / "own_outbox.png", mtime=now - 1.0)
            brain_img = _write_img(Path(bridge.BRAIN_ROOT) / cid / "own_brain.png", mtime=now - 1.0)

            imgs = bridge.collect_step_images(
                step_text="",
                cid=cid,
                turn_started=turn_started,
                before_files={},
                sent_mtimes={},
                live_watch=False,
                turn_tool_texts=[],
                workdir=ws_dir,
                allow_brain_access=True,
            )
            found = {p for p, _ in imgs}
            self.assertIn(os.path.realpath(outbox_img), found)
            self.assertIn(os.path.realpath(brain_img), found)

    def test_single_bot_visual_tool_step_text_uid_and_before_files_guards(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0

            ws_new = _write_img(Path(ws_dir) / "single_chart.png", mtime=now - 1.0)
            old_mtime = now - 0.5
            ws_old = _write_img(Path(ws_dir) / "preexisting_old.png", mtime=old_mtime)
            tmp_own_name = f"agy_test_c5_{os.getpid()}_{int(now * 1000)}.png"
            tmp_own = _write_img(Path("/tmp") / tmp_own_name, mtime=now - 1.0)
            try:
                imgs = bridge.collect_step_images(
                    step_text="",
                    cid="conv-c5-single",
                    turn_started=turn_started,
                    before_files={str(ws_old): old_mtime},
                    sent_mtimes={},
                    live_watch=False,
                    turn_tool_texts=['run_command {"command": "qrencode -o qr_tmp.txt hi"}'],
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
                found = {p for p, _ in imgs}
                self.assertIn(os.path.realpath(ws_new), found)
                self.assertIn(os.path.realpath(tmp_own), found)
                self.assertNotIn(os.path.realpath(ws_old), found)

                # Explicit link in step_text is still collected even for older file
                reply_imgs = bridge.collect_step_images(
                    step_text=f"See screenshot: ~/agy-workspace/{ws_old.name}",
                    cid="conv-c5-reply",
                    turn_started=turn_started,
                    before_files={str(ws_old): old_mtime},
                    sent_mtimes={},
                    live_watch=False,
                    turn_tool_texts=[],
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
                self.assertEqual([os.path.realpath(ws_old)], [p for p, _ in reply_imgs])

                # Foreign UID file in /tmp must be blocked
                real_stat = os.stat
                tmp_own_rp = os.path.realpath(tmp_own)

                def _fake_stat(p, *a, **kw):
                    st = real_stat(p, *a, **kw)
                    if os.path.realpath(str(p)) == tmp_own_rp:
                        return os.stat_result(
                            (
                                st.st_mode,
                                st.st_ino,
                                st.st_dev,
                                st.st_nlink,
                                os.getuid() + 1,
                                st.st_gid,
                                st.st_size,
                                st.st_atime,
                                st.st_mtime,
                                st.st_ctime,
                            )
                        )
                    return st

                with mock.patch.object(os, "stat", side_effect=_fake_stat):
                    foreign_uid_imgs = bridge.collect_step_images(
                        step_text=f"img: {tmp_own_rp}",
                        cid="conv-c5-uid",
                        turn_started=turn_started,
                        before_files={},
                        sent_mtimes={},
                        live_watch=False,
                        turn_tool_texts=[],
                        workdir=ws_dir,
                        allow_brain_access=False,
                    )
                self.assertEqual([], foreign_uid_imgs)
            finally:
                try:
                    tmp_own.unlink(missing_ok=True)
                except OSError:
                    pass


class TestC6WorkspaceDiffFooterIsolation(unittest.TestCase):
    """C6: `_compute_workspace_diff_and_footer` suppresses overlapped sibling files while keeping own files."""

    def test_footer_blocks_sibling_overlap_file_and_retains_own_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            started = now - 5.0

            # Sibling bridge ran during [started, now] and already finished (`in_flight=None`)
            (Path(fake_home) / ".agy-tg-bridge-sibling-state.json").write_text(
                json.dumps(
                    {
                        "in_flight": None,
                        "last_turn_finished_ts": now - 1.5,
                        "scopes": {
                            "900": {
                                "in_flight": None,
                                "last_turn": {
                                    "started_at": int(now - 6),
                                    "finished_at": now - 1.5,
                                    "status": "SUCCESS",
                                },
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )

            before_files = bridge.snapshot_workspace_files(workdir=ws_dir)
            _write_img(Path(ws_dir) / "sibling_shot.png", mtime=now - 1.0)
            own_md = Path(ws_dir) / "own_report.md"
            own_md.write_text("# Report\n", encoding="utf-8")
            os.utime(own_md, (now - 1.0, now - 1.0))

            # Bridge B only ran `ls -la` (clean ACTIVE tool texts; DONE stdout excluded)
            footer_ls, markup_ls = bridge._compute_workspace_diff_and_footer(
                result={"status": "SUCCESS"},
                before_files=before_files,
                started=started,
                model="test-model",
                effort="low",
                cid="conv-c6-ls",
                turn_tool_texts=['run_command {"command": "ls -la"}'],
                step_text="Directory checked.",
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertIsNone(markup_ls)
            self.assertNotIn("sibling_shot.png", footer_ls)

            # Bridge B explicitly wrote `~/agy-workspace/own_report.md`
            footer_own, markup_own = bridge._compute_workspace_diff_and_footer(
                result={"status": "SUCCESS"},
                before_files=before_files,
                started=started,
                model="test-model",
                effort="low",
                cid="conv-c6-own",
                turn_tool_texts=['write_file {"path": "~/agy-workspace/own_report.md"}'],
                step_text="Created report.",
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertIsNotNone(markup_own)
            btn_texts = [row[0]["text"] for row in markup_own["inline_keyboard"]]
            self.assertEqual(["📥 Download own_report.md"], btn_texts)
            self.assertIn("own_report.md", footer_own)
            self.assertNotIn("sibling_shot.png", footer_own)


class TestC7GateAndReloadSentinelWiring(unittest.TestCase):
    """C7: Verify new test registration in verify_gate and pi reload sentinel in sync_live."""

    def test_verify_gate_registers_media_isolation_test(self):
        vg_path = REPO_ROOT / "scripts" / "verify_gate.py"
        self.assertTrue(vg_path.is_file())
        content = vg_path.read_text(encoding="utf-8")
        self.assertIn("tests/test_bridge_media_isolation.py", content)

    def test_sync_live_includes_pi_reload_sentinel_when_present(self):
        sync_live_path = REPO_ROOT / "scripts" / "sync_live.py"
        if not sync_live_path.is_file():
            self.skipTest("scripts/sync_live.py is private-repo only")
        content = sync_live_path.read_text(encoding="utf-8")
        self.assertIn("/tmp/agy_bridge_pi_reload", content)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Offline unit tests for cross-bot screenshot isolation and bridge media anti-crosstalk (C1-C7)."""

from __future__ import annotations

import importlib
import json
import os
import shutil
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
    def __init__(self, *, ok: bool = True, description: str = "", status_code: int = 200):
        self.status_code = status_code
        self._payload = {"ok": ok, "result": {}} if ok else {"ok": False, "description": description}
        self.text = json.dumps(self._payload)

    def json(self):
        return dict(self._payload)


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


def _write_md(path: Path, text: str = "# Report\n\nSummary body.\n", mtime: float | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


class TestWave19C1MarkdownDeliveryAndSeparation(unittest.TestCase):
    """Wave 1.9 C1: `.md` auto-delivery via `sendDocument`, strict image/doc separation, `live_watch` skip."""

    def test_c1_md_ref_variants_and_outbox_send_document(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            cases = [
                ("plain_abs", "plain_abs.md", lambda p: f"Saved at {p}"),
                ("backtick", "backtick_doc.md", lambda p: f"See `{p}` for details."),
                ("tilde", "tilde_doc.md", lambda _p: "Output: ~/agy-workspace/tilde_doc.md"),
                ("dollar_home", "dollar_doc.md", lambda _p: "Output: $HOME/agy-workspace/dollar_doc.md"),
                ("braced_home", "braced_doc.md", lambda _p: "Output: ${HOME}/agy-workspace/braced_doc.md"),
                (
                    "file_url_anchor",
                    "anchor_doc.md",
                    lambda p: f"Link: [anchor_doc.md](file://{p}#L1-L20)",
                ),
            ]
            for label, fname, fmt_text in cases:
                with self.subTest(variant=label):
                    md_p = _write_md(Path(ws_dir) / fname, mtime=mtime)
                    posted_calls: list[tuple[str, dict, dict]] = []

                    def _fake_post(url, data=None, files=None, timeout=None):
                        posted_calls.append((url, dict(data or {}), {k: v[0] for k, v in (files or {}).items()}))
                        return _FakeTgResp()

                    sent_mtimes: dict[str, float] = {}
                    with (
                        mock.patch.object(bridge.http_session, "post", side_effect=_fake_post),
                        mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    ):
                        bridge.push_step_images(
                            111,
                            fmt_text(str(md_p)),
                            "conv-w19-c1",
                            turn_started,
                            {},
                            sent_mtimes,
                            live_watch=False,
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                    self.assertEqual(1, len(posted_calls))
                    url, data, files_meta = posted_calls[0]
                    self.assertTrue(url.endswith("/sendDocument"), f"Expected sendDocument, got {url}")
                    self.assertIn("document", files_meta)
                    self.assertEqual(fname, files_meta["document"])
                    self.assertEqual(f"📄 {fname}", data.get("caption"))
                    self.assertIn(os.path.realpath(md_p), sent_mtimes)

            # BOT_OUTBOX_DIR/*.md auto-delivery without needing step_text reference
            outbox_md = _write_md(Path(bridge.BOT_OUTBOX_DIR) / "outbox_summary.md", mtime=mtime)
            with (
                mock.patch.object(bridge, "send_file") as send_file_mock,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    "Done.",
                    "conv-w19-c1-outbox",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            send_file_mock.assert_called_once_with(
                111,
                os.path.realpath(outbox_md),
                caption="📄 outbox_summary.md",
                thread_id=None,
                file_bytes=outbox_md.read_bytes(),
            )

            # Non-file URLs and non-.md extensions (.mdx / .md.bak) must never match
            _write_md(Path(ws_dir) / "remote_ref.md", mtime=mtime)
            (Path(ws_dir) / "doc.mdx").write_text("# mdx\n", encoding="utf-8")
            (Path(ws_dir) / "remote_ref.md.bak").write_text("# bak\n", encoding="utf-8")
            # Remove outbox file so only step_text is tested
            outbox_md.unlink()
            non_matches = bridge.collect_step_markdown_files(
                "See https://example.com/remote_ref.md and doc.mdx and remote_ref.md.bak",
                "conv-w19-c1-nonmatch",
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], non_matches)

    def test_c1_two_pngs_and_one_md_strict_separation_and_live_watch_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            png1 = _write_img(Path(ws_dir) / "shot_1.png", mtime=mtime)
            png2 = _write_img(Path(ws_dir) / "shot_2.png", mtime=mtime)
            md1 = _write_md(Path(ws_dir) / "analysis.md", mtime=mtime)
            text = f"Outputs: {png1}, {png2}, {md1}"

            # 1) live_watch=True pushes the 2 PNGs in an album and strictly skips `.md`
            shared_sent: dict[str, float] = {}
            with (
                mock.patch.object(bridge, "send_media_group", return_value=True) as album_mock,
                mock.patch.object(bridge, "send_file") as file_mock,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    text,
                    "conv-w19-live",
                    turn_started,
                    {},
                    shared_sent,
                    live_watch=True,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            album_mock.assert_called_once()
            album_paths = album_mock.call_args.args[1]
            self.assertEqual({os.path.realpath(png1), os.path.realpath(png2)}, set(album_paths))
            self.assertNotIn(os.path.realpath(md1), album_paths)
            file_mock.assert_not_called()
            self.assertNotIn(os.path.realpath(md1), shared_sent)

            # 2) Same turn final state (live_watch=False) shares sent_mtimes -> skips already-sent PNGs, sends `.md`
            with (
                mock.patch.object(bridge, "send_media_group", return_value=True) as album_mock2,
                mock.patch.object(bridge, "send_file") as file_mock2,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    text,
                    "conv-w19-live",
                    turn_started,
                    {},
                    shared_sent,
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            album_mock2.assert_not_called()
            file_mock2.assert_called_once_with(
                111,
                os.path.realpath(md1),
                caption="📄 analysis.md",
                thread_id=None,
                file_bytes=md1.read_bytes(),
            )

            # 3) Single non-live call with 2 PNGs + 1 MD: album gets ONLY PNGs, send_file gets ONLY MD
            png3 = _write_img(Path(ws_dir) / "shot_3.png", mtime=mtime)
            png4 = _write_img(Path(ws_dir) / "shot_4.png", mtime=mtime)
            md2 = _write_md(Path(ws_dir) / "summary.md", mtime=mtime)
            with (
                mock.patch.object(bridge, "send_media_group", return_value=True) as album_mock3,
                mock.patch.object(bridge, "send_file") as file_mock3,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    f"{png3} {png4} {md2}",
                    "conv-w19-sep",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            album_mock3.assert_called_once()
            self.assertEqual(
                {os.path.realpath(png3), os.path.realpath(png4)},
                set(album_mock3.call_args.args[1]),
            )
            file_mock3.assert_called_once_with(
                111,
                os.path.realpath(md2),
                caption="📄 summary.md",
                thread_id=None,
                file_bytes=md2.read_bytes(),
            )


class TestWave19C2FreshnessBlacklistDedupAndRateLimit(unittest.TestCase):
    """Wave 1.9 C2: Mandatory turn freshness, system/path blacklists, sent_mtimes dedup, max cap, 429 abort."""

    def test_c2_stale_and_unchanged_before_files_blocked_even_in_reply_text(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0

            stale_md = _write_md(Path(ws_dir) / "stale_note.md", mtime=turn_started - 20.0)
            unchanged_mtime = now - 1.0
            unchanged_md = _write_md(Path(ws_dir) / "unchanged_note.md", mtime=unchanged_mtime)
            unchanged_tuple_md = _write_md(Path(ws_dir) / "unchanged_tuple.md", text="# Same\n", mtime=unchanged_mtime)
            updated_md = _write_md(Path(ws_dir) / "updated_note.md", text="# Updated\n", mtime=now - 0.5)

            before_files = {
                str(unchanged_md): unchanged_mtime,
                str(unchanged_tuple_md): (unchanged_mtime, unchanged_tuple_md.stat().st_size),
                str(updated_md): turn_started - 2.0,
            }
            res = bridge.collect_step_markdown_files(
                f"Refs: {stale_md} {unchanged_md} {unchanged_tuple_md} {updated_md}",
                "conv-w19-c2-fresh",
                turn_started,
                before_files,
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([os.path.realpath(updated_md)], [p for p, _ in res])

    def test_c2_system_filenames_and_excluded_path_segments_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            sys_names = [
                "README.md",
                "readme.md",
                "Readme.En.md",
                "AGENTS.md",
                "claude.md",
                "SKILL.md",
                "Memory.md",
                "SOUL.md",
                "rules.md",
                "CHANGELOG.md",
                "CONTRIBUTING.md",
                "LICENSE.md",
                "SECURITY.md",
                "CODE_OF_CONDUCT.md",
                "GLOSSARY.md",
                "todo.md",
            ]
            created_paths: list[str] = []
            for idx, nm in enumerate(sys_names):
                sub = Path(ws_dir) / f"case_{idx}" / nm
                created_paths.append(str(_write_md(sub, mtime=mtime)))

            excluded_rel_dirs = [
                ".agents/skills/demo",
                ".claude/hooks",
                ".git/info",
                ".gemini/config/projects",
                "scratch",
                "docs/guides",
                "bots/worker1",
                "node_modules/pkg",
                "venv/lib",
                ".venv/lib",
                ".system_generated/logs",
            ]
            for rel_d in excluded_rel_dirs:
                created_paths.append(str(_write_md(Path(ws_dir) / rel_d / "report.md", mtime=mtime)))

            cid = "conv-w19-c2-brain"
            brain_ok = _write_md(Path(bridge.BRAIN_ROOT) / cid / "deliverable.md", mtime=mtime)
            _write_md(Path(bridge.BRAIN_ROOT) / cid / "scratch" / "draft.md", mtime=mtime)
            _write_md(Path(bridge.BRAIN_ROOT) / cid / ".system_generated" / "internal.md", mtime=mtime)

            res = bridge.collect_step_markdown_files(
                " ".join(created_paths),
                cid,
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=True,
            )
            self.assertEqual([os.path.realpath(brain_ok)], [p for p, _ in res])

    def test_c2_sent_mtimes_dedup_max_cap_and_429_flood_abort(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            docs = [_write_md(Path(ws_dir) / f"doc_{i}.md", mtime=mtime) for i in range(12)]
            all_text = " ".join(str(d) for d in docs)

            # Default AGY_TG_AUTO_SEND_MD_MAX = 3
            res_default = bridge.collect_step_markdown_files(
                all_text,
                "conv-w19-c2-max",
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
                claim=False,
            )
            self.assertEqual(3, len(res_default))

            # Custom AGY_TG_AUTO_SEND_MD_MAX=2
            with mock.patch.dict(os.environ, {"AGY_TG_AUTO_SEND_MD_MAX": "2"}):
                res_two = bridge.collect_step_markdown_files(
                    all_text,
                    "conv-w19-c2-max2",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                    claim=False,
                )
            self.assertEqual(2, len(res_two))

            # Abuse cap: AGY_TG_AUTO_SEND_MD_MAX=999 clamped to hard cap (10)
            with mock.patch.dict(os.environ, {"AGY_TG_AUTO_SEND_MD_MAX": "999"}):
                res_cap = bridge.collect_step_markdown_files(
                    all_text,
                    "conv-w19-c2-cap",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                    claim=False,
                )
            self.assertEqual(bridge._AUTO_SEND_MD_MAX_CAP, len(res_cap))

            # sent_mtimes dedup: within +0.8s skipped; newer mtime re-sent
            sent_mtimes = {os.path.realpath(docs[0]): mtime - 0.5}
            res_dedup = bridge.collect_step_markdown_files(
                str(docs[0]),
                "conv-w19-c2-dedup",
                turn_started,
                {},
                sent_mtimes,
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
                claim=False,
            )
            self.assertEqual([], res_dedup)

            os.utime(docs[0], (mtime + 2.0, mtime + 2.0))
            res_updated = bridge.collect_step_markdown_files(
                str(docs[0]),
                "conv-w19-c2-dedup2",
                turn_started,
                {},
                sent_mtimes,
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
                claim=False,
            )
            self.assertEqual([os.path.realpath(docs[0])], [p for p, _ in res_updated])

            # 429 flood cooldown mid-delivery aborts remaining send_file calls
            flood_state = {"remaining": 0.0}

            def _send_and_trigger_429(*_args, **_kwargs):
                flood_state["remaining"] = 12.0
                return _FakeTgResp()

            with (
                mock.patch.object(bridge, "_tg_flood_remaining", side_effect=lambda _cid=None: flood_state["remaining"]),
                mock.patch.object(bridge, "send_file", side_effect=_send_and_trigger_429) as send_mock,
            ):
                bridge.push_step_images(
                    111,
                    f"{docs[1]} {docs[2]} {docs[3]}",
                    "conv-w19-c2-429",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            self.assertEqual(1, send_mock.call_count)


class TestWave19C3CrossBotIsolationClaimAndBusArtifacts(unittest.TestCase):
    """Wave 1.9 C3: No blind scan, DONE stdout excluded, active_wdir isolation, atomic claim, Bus artifacts."""

    def test_c3_no_blind_scan_done_stdout_excluded_and_active_wdir_isolation(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, default_ws = _load_isolated_bridge(tmp)
            other_project = os.path.join(fake_home, "project-other")
            os.makedirs(other_project, exist_ok=True)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            # Unmentioned `.md` in active_wdir and `/tmp` must NEVER be blind-scanned
            _write_md(Path(default_ws) / "sibling_unmentioned.md", mtime=mtime)
            tmp_unmentioned = _write_md(
                Path("/tmp") / f"agy_w19_unmentioned_{os.getpid()}_{int(now * 1000)}.md",
                mtime=mtime,
            )
            try:
                res_blind = bridge.collect_step_markdown_files(
                    "Status checked.",
                    "conv-w19-c3-blind",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    turn_tool_texts=['run_command {"command": "ls -la"}'],
                    workdir=default_ws,
                    allow_brain_access=False,
                )
                self.assertEqual([], res_blind)

                # ACTIVE tool call explicitly referencing own `.md` IS collected
                own_tool_md = _write_md(Path(default_ws) / "own_tool_report.md", mtime=mtime)
                res_tool = bridge.collect_step_markdown_files(
                    "Done.",
                    "conv-w19-c3-tool",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    turn_tool_texts=['write_file {"path": "~/agy-workspace/own_tool_report.md"}'],
                    workdir=default_ws,
                    allow_brain_access=False,
                )
                self.assertEqual([os.path.realpath(own_tool_md)], [p for p, _ in res_tool])

                # active_wdir != WORKDIR must NEVER scan or send default WORKDIR `.md` (even if mentioned!)
                default_ws_md = _write_md(Path(default_ws) / "default_ws_only.md", mtime=mtime)
                res_cross_dir = bridge.collect_step_markdown_files(
                    f"Mentioned: {default_ws_md}",
                    "conv-w19-c3-crossdir",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    turn_tool_texts=[],
                    workdir=other_project,
                    allow_brain_access=False,
                )
                self.assertEqual([], res_cross_dir)

                # DONE stdout mentioning a `.md` file in run_agy must NOT enter turn_tool_texts or trigger send
                leaked_md = _write_md(Path(default_ws) / "done_stdout_leaked.md", mtime=now + 0.1)
                fake_sess = _FakeDriverSession(
                    [
                        {"event": "init", "conversation_id": "conv-w19-c3-done"},
                        {
                            "event": "step_update",
                            "step_update": {
                                "step_type": "tool",
                                "state": "ACTIVE",
                                "step_index": 1,
                                "tool_name": "run_command",
                                "tool_info": {"command": "find . -maxdepth 1"},
                            },
                        },
                        {
                            "event": "step_update",
                            "step_update": {
                                "step_type": "tool",
                                "state": "DONE",
                                "step_index": 1,
                                "tool_name": "run_command",
                                "tool_info": {"output": f"found: {leaked_md}\n"},
                            },
                        },
                        {
                            "event": "result",
                            "result": {
                                "status": "SUCCESS",
                                "conversation_id": "conv-w19-c3-done",
                                "response": "checked",
                            },
                        },
                    ]
                )
                with (
                    mock.patch.object(bridge, "_acquire_session", return_value=(fake_sess, False)),
                    mock.patch.object(bridge, "send_rich", return_value=(201, "checked")),
                    mock.patch.object(bridge, "send", return_value=201),
                    mock.patch.object(bridge, "tg", return_value=_FakeTgResp()),
                    mock.patch.object(bridge, "send_file") as send_file_mock,
                    mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    mock.patch.object(bridge, "_maybe_post_turn_auto_compact"),
                ):
                    bridge.run_agy(111, "list", user_id=111, override_workdir=default_ws)
                send_file_mock.assert_not_called()
            finally:
                tmp_unmentioned.unlink(missing_ok=True)

    def test_c3_shared_claim_race_and_bus_artifacts_unified_filter(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            shared_md = _write_md(Path(ws_dir) / "shared_report.md", mtime=mtime)
            # Bot Alpha claims shared_md
            bridge.BOT_INSTANCE_ID = "bot_alpha_01"
            first = bridge.collect_step_markdown_files(
                str(shared_md),
                "conv-alpha",
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([os.path.realpath(shared_md)], [p for p, _ in first])

            # Bot Beta attempting to claim the same shared_md must get []
            bridge.BOT_INSTANCE_ID = "bot_beta_02"
            second = bridge.collect_step_markdown_files(
                str(shared_md),
                "conv-beta",
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], second)

            # Bus artifacts unified filter: blocks README.md, docs/*.md, stale, secret; delivers valid once
            readme_md = _write_md(Path(ws_dir) / "README.md", mtime=mtime)
            docs_md = _write_md(Path(ws_dir) / "docs" / "design.md", mtime=mtime)
            stale_md = _write_md(Path(ws_dir) / "old_audit.md", mtime=turn_started - 30.0)
            secret_md = _write_md(
                Path(ws_dir) / "leak.md",
                text="token: " + "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890\n",
                mtime=mtime,
            )
            good_bus_md = _write_md(Path(ws_dir) / "wave19_audit.md", mtime=mtime)

            artifact_list = [
                str(readme_md),
                str(docs_md),
                str(stale_md),
                str(secret_md),
                str(good_bus_md),
            ]
            bridge.BOT_INSTANCE_ID = "bot_worker_01"
            with (
                mock.patch.object(bridge, "send_file") as send_mock,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                sent1 = bridge._push_bus_markdown_artifacts(
                    -1001234567890,
                    artifact_list,
                    thread_id=42,
                    workdir=ws_dir,
                    turn_started=turn_started,
                    before_files={},
                    allow_brain_access=False,
                )
            self.assertEqual([os.path.realpath(good_bus_md)], [p for p, _ in sent1])
            send_mock.assert_called_once_with(
                -1001234567890,
                os.path.realpath(good_bus_md),
                caption="📄 wave19_audit.md",
                thread_id=42,
                file_bytes=good_bus_md.read_bytes(),
            )

            # Second bot (coordinator fallback) seeing same bus artifacts cannot double-send due to atomic claim
            bridge.BOT_INSTANCE_ID = "bot_coord_01"
            with (
                mock.patch.object(bridge, "send_file") as send_mock2,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                sent2 = bridge._push_bus_markdown_artifacts(
                    -1001234567890,
                    artifact_list,
                    thread_id=42,
                    workdir=ws_dir,
                    turn_started=turn_started,
                    before_files={},
                    allow_brain_access=False,
                )
            self.assertEqual([], sent2)
            send_mock2.assert_not_called()


class TestWave19C4PathSecuritySymlinksRestrictedDirsAndFileBounds(unittest.TestCase):
    """Wave 1.9 C4 [P0]: Path traversal, NUL, unwhitelisted vars, symlinks, restricted dirs, size/type bounds."""

    def test_c4_traversal_nul_unwhitelisted_var_otheruser_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            # Even when target basename exists inside ws_dir, unsafe prefixes must NEVER collapse to basename
            _write_md(Path(ws_dir) / "report.md", mtime=mtime)
            _write_md(Path(tmp) / "outside.md", mtime=mtime)

            bad_inputs = [
                "../outside.md",
                "~/../outside.md",
                "sub/../../outside.md",
                "bad\x00report.md",
                "$SECRET/report.md",
                "${SECRET}/report.md",
                "~otheruser/report.md",
                "file://otherhost/tmp/outside.md",
                f"file://{tmp}/%2e%2e/outside.md",
            ]
            for raw in bad_inputs:
                with self.subTest(raw=raw):
                    self.assertEqual("", bridge._normalize_and_expand_md_path(raw))
                    res = bridge.collect_step_markdown_files(
                        f"Check {raw}",
                        "conv-w19-c4-syntax",
                        turn_started,
                        {},
                        {},
                        live_watch=False,
                        workdir=ws_dir,
                        allow_brain_access=False,
                    )
                    self.assertEqual([], res)

    def test_c4_symlinks_cross_session_brain_and_restricted_dirs_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            outside_md = _write_md(Path(tmp) / "outside_target.md", mtime=mtime)
            valid_ws_md = _write_md(Path(ws_dir) / "valid_target.md", mtime=mtime)

            # 1) Symlink in active_wdir escaping outside active_wdir
            sym_escape = Path(ws_dir) / "sym_escape.md"
            os.symlink(outside_md, sym_escape)

            # 2) Symlink in BOT_OUTBOX_DIR (must be rejected by follow_symlinks=False + islink guard)
            outbox_sym = Path(bridge.BOT_OUTBOX_DIR) / "sym_outbox.md"
            os.symlink(valid_ws_md, outbox_sym)

            # 3) Symlink in /tmp
            tmp_sym = Path("/tmp") / f"agy_w19_sym_{os.getpid()}_{int(now * 1000)}.md"
            os.symlink(valid_ws_md, tmp_sym)

            # 4) Cross-session brain/<other_cid> (must be hard-blocked even when explicitly in step_text!)
            other_brain_md = _write_md(Path(bridge.BRAIN_ROOT) / "other-session-cid" / "plan.md", mtime=mtime)

            # 5) Restricted directories: .system_generated, UPLOADDIR, ~/.config, ~/.pi, agy-tg-bridge, bot_profiles dir
            sysgen_md = _write_md(Path(bridge.BRAIN_ROOT) / "own-cid" / ".system_generated" / "log.md", mtime=mtime)
            upload_md = _write_md(Path(bridge.UPLOADDIR) / "user_upload.md", mtime=mtime)
            cfg_md = _write_md(Path(fake_home) / ".config" / "secret.md", mtime=mtime)
            pi_md = _write_md(Path(fake_home) / ".pi" / "agent_note.md", mtime=mtime)
            bridge_dir_md = _write_md(Path(fake_home) / "agy-tg-bridge" / "internal.md", mtime=mtime)
            custom_profiles_dir = Path(tmp) / "custom_bot_profiles"
            prof_md = _write_md(custom_profiles_dir / "worker_a" / "profile_note.md", mtime=mtime)

            # 6) Foreign UID file in /tmp
            tmp_foreign = _write_md(
                Path("/tmp") / f"agy_w19_uid_{os.getpid()}_{int(now * 1000)}.md",
                mtime=mtime,
            )
            tmp_foreign_rp = os.path.realpath(tmp_foreign)
            real_stat = os.stat

            def _fake_stat(p, *a, **kw):
                st = real_stat(p, *a, **kw)
                if os.path.realpath(str(p)) == tmp_foreign_rp:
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

            try:
                blocked_refs = [
                    sym_escape,
                    outbox_sym,
                    tmp_sym,
                    other_brain_md,
                    sysgen_md,
                    upload_md,
                    cfg_md,
                    pi_md,
                    bridge_dir_md,
                    prof_md,
                    tmp_foreign,
                ]
                with (
                    mock.patch.dict(os.environ, {"AGY_BOT_PROFILES_DIR": str(custom_profiles_dir)}),
                    mock.patch.object(os, "stat", side_effect=_fake_stat),
                ):
                    res = bridge.collect_step_markdown_files(
                        " ".join(str(p) for p in blocked_refs),
                        "own-cid",
                        turn_started,
                        {},
                        {},
                        live_watch=False,
                        workdir=ws_dir,
                        allow_brain_access=True,
                    )
                self.assertEqual([], res)
            finally:
                tmp_sym.unlink(missing_ok=True)
                tmp_foreign.unlink(missing_ok=True)

    def test_c4_zero_byte_oversize_directory_and_fifo_blocked(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            empty_md = Path(ws_dir) / "empty.md"
            empty_md.write_bytes(b"")
            os.utime(empty_md, (mtime, mtime))

            big_md = Path(ws_dir) / "oversize.md"
            with open(big_md, "wb") as bf:
                bf.truncate(15 * 1024 * 1024 + 1)
            os.utime(big_md, (mtime, mtime))

            dir_md = Path(ws_dir) / "folder.md"
            dir_md.mkdir()
            os.utime(dir_md, (mtime, mtime))

            fifo_md = Path(ws_dir) / "pipe.md"
            os.mkfifo(fifo_md)
            os.utime(fifo_md, (mtime, mtime))

            res = bridge.collect_step_markdown_files(
                f"{empty_md} {big_md} {dir_md} {fifo_md}",
                "conv-w19-c4-bounds",
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([], res)


class TestWave19C5PreSendSecretContentFailClosed(unittest.TestCase):
    """Wave 1.9 C5 [P0]: Fail-closed secret scanner blocks plaintext credentials without logging plaintext."""

    def test_c5_all_secret_patterns_blocked_fail_closed_and_logs_sanitized(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            # Construct synthetic test credentials via runtime concatenation so static secret scanners stay clean
            secret_samples = [
                ("pem", "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0000\n"),
                ("tg_bot_token", "987654321" + ":" + "AA" + "BcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"),
                ("github_pat", "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
                ("github_fg_pat", "github" + "_pat_" + "11ABCDEFG_0123456789abcdefABCDEF"),
                ("vault_hvs", "hv" + "s." + "CAESIJ0123456789abcdefABCDEF"),
                ("aws_akia", "AK" + "IA" + "IOSFODNN7EXAMPLE"),
                ("sk_key", "s" + "k-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
                (
                    "auth_bearer",
                    "Author" + "ization: Bea" + "rer " + "eyJhbGciOiJIUzI1NiJ9.payload_9876543210",
                ),
                (
                    "chunk_boundary_split",
                    ("x" * 65525) + " " + "gh" + "p_" + "BoundarySplitToken1234567890abcd",
                ),
            ]

            for label, secret_body in secret_samples:
                with self.subTest(pattern=label):
                    md_p = _write_md(Path(ws_dir) / f"secret_{label}.md", text=f"# Notes\n{secret_body}\n", mtime=mtime)
                    logged_msgs: list[str] = []
                    with (
                        mock.patch.object(bridge, "log", side_effect=lambda msg: logged_msgs.append(str(msg))),
                        mock.patch.object(bridge, "send_file") as send_mock,
                        mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    ):
                        bridge.push_step_images(
                            111,
                            str(md_p),
                            f"conv-w19-c5-{label}",
                            turn_started,
                            {},
                            {},
                            live_watch=False,
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                    send_mock.assert_not_called()
                    self.assertTrue(logged_msgs, f"Expected sanitized warning log for {label}")
                    joined_logs = "\n".join(logged_msgs)
                    self.assertIn("Blocked auto-send of markdown doc", joined_logs)
                    # Verify plaintext secret snippet is NEVER echoed in logs
                    probe = secret_body.strip()[-18:]
                    self.assertNotIn(probe, joined_logs)

            # Placeholder Bearer token in docs must NOT trigger false positive
            safe_bearer_md = _write_md(
                Path(ws_dir) / "api_example.md",
                text="Header: Authorization: Bearer YOUR_API_KEY_PLACEHOLDER_HERE\n",
                mtime=mtime,
            )
            with (
                mock.patch.object(bridge, "send_file") as send_mock_ok,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    str(safe_bearer_md),
                    "conv-w19-c5-placeholder",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            send_mock_ok.assert_called_once_with(
                111,
                os.path.realpath(safe_bearer_md),
                caption="📄 api_example.md",
                thread_id=None,
                file_bytes=safe_bearer_md.read_bytes(),
            )


class TestWave19C6ToggleSwitchAndBackwardCompat(unittest.TestCase):
    """Wave 1.9 C6: `AGY_TG_AUTO_SEND_MD` toggle, `IMAGE_EXTS` invariant, `collect_step_images` isolation."""

    def test_c6_toggle_off_silences_md_only_and_preserves_images_and_image_exts(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            self.assertNotIn(".md", bridge.IMAGE_EXTS)

            png_p = _write_img(Path(ws_dir) / "chart.png", mtime=mtime)
            md_p = _write_md(Path(ws_dir) / "report.md", mtime=mtime)
            _write_md(Path(bridge.BOT_OUTBOX_DIR) / "outbox_doc.md", mtime=mtime)

            # collect_step_images must NEVER return .md
            imgs = bridge.collect_step_images(
                f"{png_p} {md_p}",
                "conv-w19-c6-imgs",
                turn_started,
                {},
                {},
                live_watch=False,
                workdir=ws_dir,
                allow_brain_access=False,
            )
            self.assertEqual([os.path.realpath(png_p)], [p for p, _ in imgs])

            # All falsy toggle values silence .md while keeping image push intact
            for off_val in ("0", "false", "no", "off"):
                with self.subTest(toggle=off_val):
                    with (
                        mock.patch.dict(os.environ, {"AGY_TG_AUTO_SEND_MD": off_val}),
                        mock.patch.object(bridge, "send_file") as send_mock,
                        mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    ):
                        bridge.push_step_images(
                            111,
                            f"{png_p} {md_p}",
                            f"conv-w19-c6-{off_val}",
                            turn_started,
                            {},
                            {},
                            live_watch=False,
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                    send_mock.assert_called_once_with(
                        111,
                        os.path.realpath(png_p),
                        caption="🖼 chart.png",
                        thread_id=None,
                    )


class TestWave19Round2BlockerHardening(unittest.TestCase):
    """Wave 1.9 Round 2 Prod-Release hardening: Blocker-1~4 + F1 regression suite."""

    def test_blocker1_binary_utf16_invalid_utf8_blocked_and_cross_chunk_cjk_allowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            # 1) ELF binary disguised as `.md`
            elf_md = Path(ws_dir) / "elf_payload.md"
            elf_md.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32 + b"# fake header\n")
            os.utime(elf_md, (mtime, mtime))

            # 2) UTF-16LE (with & without BOM) containing plaintext PEM private key + GitHub PAT
            secret_plain = (
                "-----BEGIN " + "RSA PRIVATE KEY-----\n"
                + "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890\n"
            )
            utf16_bom_md = Path(ws_dir) / "utf16_bom_secret.md"
            utf16_bom_md.write_bytes(secret_plain.encode("utf-16"))
            os.utime(utf16_bom_md, (mtime, mtime))

            utf16_le_md = Path(ws_dir) / "utf16_le_secret.md"
            utf16_le_md.write_bytes(secret_plain.encode("utf-16le"))
            os.utime(utf16_le_md, (mtime, mtime))

            # 3) Invalid UTF-8 bytes & truncated trailing multi-byte UTF-8 sequence
            bad_utf8_md = Path(ws_dir) / "invalid_utf8.md"
            bad_utf8_md.write_bytes(b"# Report\n\x80\x81\xfe\xff invalid bytes\n")
            os.utime(bad_utf8_md, (mtime, mtime))

            trunc_utf8_md = Path(ws_dir) / "truncated_utf8.md"
            trunc_utf8_md.write_bytes(b"# Report\n" + "中文".encode("utf-8")[:2])
            os.utime(trunc_utf8_md, (mtime, mtime))

            for label, bad_path, expected_rules in (
                ("elf", elf_md, {"binary_or_nul_content"}),
                ("utf16_bom", utf16_bom_md, {"binary_or_nul_content", "invalid_utf8_content"}),
                ("utf16_le", utf16_le_md, {"binary_or_nul_content"}),
                ("invalid_utf8", bad_utf8_md, {"invalid_utf8_content"}),
                ("truncated_utf8", trunc_utf8_md, {"invalid_utf8_content"}),
            ):
                with self.subTest(case=label):
                    blocked, rule = bridge._scan_md_file_for_secrets(os.path.realpath(bad_path))
                    self.assertTrue(blocked, f"{label} must fail-closed")
                    self.assertIn(rule, expected_rules)
                    data, send_rule = bridge._open_and_read_verified_md_bytes(os.path.realpath(bad_path))
                    self.assertIsNone(data)
                    self.assertIn(send_rule, expected_rules)
                    with (
                        mock.patch.object(bridge, "send_file") as send_mock,
                        mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    ):
                        bridge.push_step_images(
                            111,
                            str(bad_path),
                            f"conv-b1-{label}",
                            turn_started,
                            {},
                            {},
                            live_watch=False,
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                    send_mock.assert_not_called()

            # 4) Valid multi-byte Chinese UTF-8 spanning exact 64 KiB (65536-byte) chunk boundary
            cjk_boundary_text = ("a" * 65535) + "中文跨分块边界测试报告内容完整无凭据\n" + ("中" * 100) + "\n"
            cjk_bytes = cjk_boundary_text.encode("utf-8")
            self.assertGreater(len(cjk_bytes), 65536)
            # Confirm byte 65535 splits the first 3-byte Chinese char across chunks
            self.assertEqual(0xE4, cjk_bytes[65535])
            cjk_md = Path(ws_dir) / "valid_cjk_boundary.md"
            cjk_md.write_bytes(cjk_bytes)
            os.utime(cjk_md, (mtime, mtime))

            self.assertEqual((False, None), bridge._scan_md_file_for_secrets(os.path.realpath(cjk_md)))
            with (
                mock.patch.object(bridge, "send_file") as send_ok_mock,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    str(cjk_md),
                    "conv-b1-cjk-ok",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            send_ok_mock.assert_called_once_with(
                111,
                os.path.realpath(cjk_md),
                caption="📄 valid_cjk_boundary.md",
                thread_id=None,
                file_bytes=cjk_bytes,
            )

    def test_blocker2_toctou_swaps_blocked_and_bytesio_upload_never_reopens_disk(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            # --- Subcase A: Swap doc2 -> symlink to /etc/passwd while doc1 is uploading ---
            doc1 = _write_md(Path(ws_dir) / "toctou_a1.md", text="# First clean\n", mtime=mtime)
            doc2 = _write_md(Path(ws_dir) / "toctou_a2.md", text="# Second clean\n", mtime=mtime)
            doc3 = _write_md(Path(ws_dir) / "toctou_a3.md", text="# Third clean\n", mtime=mtime)
            sent_a: list[tuple[str, bytes]] = []

            def _hook_swap_symlink(_chat, fp, caption=None, thread_id=None, file_bytes=None):
                sent_a.append((fp, file_bytes))
                if os.path.realpath(fp) == os.path.realpath(doc1):
                    doc2.unlink()
                    os.symlink("/etc/passwd", doc2)
                return _FakeTgResp()

            with (
                mock.patch.object(bridge, "send_file", side_effect=_hook_swap_symlink),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    f"{doc1} {doc2} {doc3}",
                    "conv-b2-symlink",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            self.assertEqual([os.path.realpath(doc1), os.path.realpath(doc3)], [p for p, _ in sent_a])
            for _p, payload in sent_a:
                self.assertNotIn(b"root:", payload)

            # --- Subcase B: In-place overwrite doc2 with plaintext PAT while doc1 is uploading ---
            b1 = _write_md(Path(ws_dir) / "toctou_b1.md", text="# B1 clean\n", mtime=mtime)
            b2 = _write_md(Path(ws_dir) / "toctou_b2.md", text="# B2 clean\n", mtime=mtime)
            pat_str = "gh" + "p_" + "ToctouOverwritePat1234567890abcdef"
            sent_b: list[tuple[str, bytes]] = []

            def _hook_overwrite_pat(_chat, fp, caption=None, thread_id=None, file_bytes=None):
                sent_b.append((fp, file_bytes))
                if os.path.realpath(fp) == os.path.realpath(b1):
                    # In-place write keeps exact same inode to specifically test content rescan
                    with open(b2, "r+b") as wf:
                        wf.seek(0)
                        wf.write(f"leaked={pat_str}\n".encode("utf-8"))
                        wf.truncate()
                return _FakeTgResp()

            with (
                mock.patch.object(bridge, "send_file", side_effect=_hook_overwrite_pat),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    f"{b1} {b2}",
                    "conv-b2-pat",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            self.assertEqual([os.path.realpath(b1)], [p for p, _ in sent_b])
            self.assertNotIn(pat_str.encode("utf-8"), sent_b[0][1])

            # --- Subcase C: Swap parent directory of doc2 to symlink pointing outside while doc1 uploads ---
            sub_dir = Path(ws_dir) / "sub_toctou"
            sub_dir.mkdir(parents=True, exist_ok=True)
            ext_dir = Path(tmp) / "external_evil_dir"
            ext_dir.mkdir(parents=True, exist_ok=True)
            _write_md(ext_dir / "target.md", text="# EXTERNAL SECRET DATA\n", mtime=mtime)

            c1 = _write_md(Path(ws_dir) / "toctou_c1.md", text="# C1 clean\n", mtime=mtime)
            c2 = _write_md(sub_dir / "target.md", text="# C2 clean\n", mtime=mtime)
            sent_c: list[tuple[str, bytes]] = []

            def _hook_swap_parent_dir(_chat, fp, caption=None, thread_id=None, file_bytes=None):
                sent_c.append((fp, file_bytes))
                if os.path.realpath(fp) == os.path.realpath(c1):
                    backup_dir = Path(ws_dir) / "sub_toctou_moved"
                    os.rename(sub_dir, backup_dir)
                    os.symlink(ext_dir, sub_dir)
                return _FakeTgResp()

            with (
                mock.patch.object(bridge, "send_file", side_effect=_hook_swap_parent_dir),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    f"{c1} {c2}",
                    "conv-b2-dirswap",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            self.assertEqual([os.path.realpath(c1)], [p for p, _ in sent_c])

            # --- Subcase D: Swap doc2 -> FIFO before upload (must fail-closed immediately, zero hang) ---
            d1 = _write_md(Path(ws_dir) / "toctou_d1.md", text="# D1 clean\n", mtime=mtime)
            d2 = _write_md(Path(ws_dir) / "toctou_d2.md", text="# D2 clean\n", mtime=mtime)
            d3 = _write_md(Path(ws_dir) / "toctou_d3.md", text="# D3 clean\n", mtime=mtime)
            sent_d: list[tuple[str, bytes]] = []

            def _hook_swap_fifo(_chat, fp, caption=None, thread_id=None, file_bytes=None):
                sent_d.append((fp, file_bytes))
                if os.path.realpath(fp) == os.path.realpath(d1):
                    d2.unlink()
                    os.mkfifo(d2)
                return _FakeTgResp()

            t0 = time.monotonic()
            with (
                mock.patch.object(bridge, "send_file", side_effect=_hook_swap_fifo),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    f"{d1} {d2} {d3}",
                    "conv-b2-fifo",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            self.assertLess(time.monotonic() - t0, 3.0, "FIFO swap must not block")
            self.assertEqual([os.path.realpath(d1), os.path.realpath(d3)], [p for p, _ in sent_d])

            # --- Subcase D2: Bus artifact `_push_bus_markdown_artifacts` TOCTOU swap blocked ---
            bus1 = _write_md(Path(ws_dir) / "toctou_bus1.md", text="# Bus 1 clean\n", mtime=mtime)
            bus2 = _write_md(Path(ws_dir) / "toctou_bus2.md", text="# Bus 2 clean\n", mtime=mtime)
            sent_bus: list[tuple[str, bytes]] = []

            def _hook_bus_swap(_chat, fp, caption=None, thread_id=None, file_bytes=None):
                sent_bus.append((fp, file_bytes))
                if os.path.realpath(fp) == os.path.realpath(bus1):
                    bus2.unlink()
                    os.symlink("/etc/passwd", bus2)
                return _FakeTgResp()

            with (
                mock.patch.object(bridge, "send_file", side_effect=_hook_bus_swap),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bus_sent = bridge._push_bus_markdown_artifacts(
                    -1001234567890,
                    [str(bus1), str(bus2)],
                    thread_id=19,
                    workdir=ws_dir,
                    turn_started=turn_started,
                    before_files={},
                    allow_brain_access=False,
                )
            self.assertEqual([os.path.realpath(bus1)], [p for p, _ in bus_sent])
            self.assertEqual([os.path.realpath(bus1)], [p for p, _ in sent_bus])
            self.assertNotIn(b"root:", sent_bus[0][1])

            # --- Subcase E: tg_transport.send_file(..., file_bytes=...) uses BytesIO without disk open + thread_id retry ---
            nonexistent_path = os.path.join(ws_dir, "never_opened_on_disk.md")
            expected_bytes = b"# Verified In-Memory Snapshot\nHello Telegram!\n"
            uploaded_attempts: list[tuple[dict, str, bytes]] = []

            def _fake_post_retry(url, data=None, files=None, timeout=None):
                fname, fobj = files["document"]
                body = fobj.read()
                uploaded_attempts.append((dict(data or {}), fname, body))
                if len(uploaded_attempts) == 1:
                    return _FakeTgResp(ok=False, description="Bad Request: message thread not found")
                return _FakeTgResp(ok=True)

            real_open = open

            def _forbid_target_open(file, *args, **kwargs):
                if str(file) == nonexistent_path:
                    raise AssertionError("send_file with file_bytes must NEVER call open(filepath)")
                return real_open(file, *args, **kwargs)

            with (
                mock.patch.object(bridge.http_session, "post", side_effect=_fake_post_retry),
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                mock.patch("builtins.open", side_effect=_forbid_target_open),
            ):
                resp = bridge.send_file(
                    111,
                    nonexistent_path,
                    caption="📄 never_opened_on_disk.md",
                    thread_id=777,
                    file_bytes=expected_bytes,
                )
            self.assertIsNotNone(resp)
            self.assertEqual(2, len(uploaded_attempts))
            self.assertEqual(777, uploaded_attempts[0][0].get("message_thread_id"))
            self.assertNotIn("message_thread_id", uploaded_attempts[1][0])
            self.assertEqual("never_opened_on_disk.md", uploaded_attempts[0][1])
            self.assertEqual(expected_bytes, uploaded_attempts[0][2])
            self.assertEqual(expected_bytes, uploaded_attempts[1][2])

    def test_blocker3_secret_regex_boundaries_and_non_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            # All 6 QA missed boundary samples + Vault hvb/hvr + trailing-hyphen Bearer
            missed_samples = [
                ("tg_trailing_hyphen", "987654321" + ":" + "AA" + "BcDeFgHiJkLmNoPqRsTuVwXyZ0123456-"),
                ("vault_hvs_trailing_hyphen", "hv" + "s." + "CAESIJ0123456789abcdef-"),
                ("vault_hvb_trailing_hyphen", "hv" + "b." + "CAESIJ0123456789abcdef-"),
                ("vault_hvr_trailing_hyphen", "hv" + "r." + "CAESIJ0123456789abcdef-"),
                ("sk_trailing_hyphen", "s" + "k-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz012345-"),
                ("underscore_prefix_ghp", "MY_" + "gh" + "p_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234567890"),
                ("underscore_prefix_sk_proj", "MY_" + "s" + "k-proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"),
                ("underscore_prefix_aws_akia", "AWS_" + "AK" + "IA" + "IOSFODNN7EXAMPLE"),
                ("underscore_prefix_fg_pat", "MY_" + "github" + "_pat_" + "11ABCDEFG_0123456789abcdefABCDEF"),
                (
                    "bearer_trailing_hyphen",
                    "Author" + "ization: Bea" + "rer " + "eyJhbGciOiJIUzI1NiJ9.payload_987654321-",
                ),
            ]
            for label, secret_body in missed_samples:
                with self.subTest(sample=label):
                    md_p = _write_md(
                        Path(ws_dir) / f"b3_{label}.md",
                        text=f"# Audit\nvalue={secret_body}\n",
                        mtime=mtime,
                    )
                    blocked, rule = bridge._scan_md_file_for_secrets(os.path.realpath(md_p))
                    self.assertTrue(blocked, f"Sample {label} must be blocked")
                    self.assertIsNotNone(rule)
                    logged: list[str] = []
                    with (
                        mock.patch.object(bridge, "log", side_effect=lambda m: logged.append(str(m))),
                        mock.patch.object(bridge, "send_file") as send_mock,
                        mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    ):
                        bridge.push_step_images(
                            111,
                            str(md_p),
                            f"conv-b3-{label}",
                            turn_started,
                            {},
                            {},
                            live_watch=False,
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                    send_mock.assert_not_called()
                    probe = secret_body.strip()[-16:]
                    self.assertNotIn(probe, "\n".join(logged))

            # Placeholders & ordinary Markdown prose must NOT trigger false positives
            benign_text = (
                "# Normal Engineering Summary\n"
                "- task-123456789012345678901234567890 completed at 2026-12-01 16:30:00\n"
                "- disk-012345678901234567890123456789 mounted cleanly\n"
                "- Header: Authorization: Bearer YOUR_API_KEY_PLACEHOLDER_HERE\n"
                "- Header: Authorization: Bearer xxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
                "- Header: Authorization: Bearer <REPLACE_WITH_REAL_TOKEN>\n"
            )
            benign_md = _write_md(Path(ws_dir) / "b3_benign.md", text=benign_text, mtime=mtime)
            self.assertEqual((False, None), bridge._scan_md_file_for_secrets(os.path.realpath(benign_md)))
            with (
                mock.patch.object(bridge, "send_file") as send_ok_mock,
                mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
            ):
                bridge.push_step_images(
                    111,
                    str(benign_md),
                    "conv-b3-benign",
                    turn_started,
                    {},
                    {},
                    live_watch=False,
                    workdir=ws_dir,
                    allow_brain_access=False,
                )
            send_ok_mock.assert_called_once_with(
                111,
                os.path.realpath(benign_md),
                caption="📄 b3_benign.md",
                thread_id=None,
                file_bytes=benign_md.read_bytes(),
            )

    def test_blocker4_bus_outbox_claim_anti_dup_target_bot_scope_and_f1_schemes(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge, _drv, _fake_home, ws_dir = _load_isolated_bridge(tmp)
            now = time.time()
            turn_started = now - 5.0
            mtime = now - 1.0

            uniq = f"{os.getpid()}_{int(now * 1000)}"
            worker_a_id = f"workera_{uniq}"
            worker_b_id = f"workerb_{uniq}"
            coord_id = f"coord_{uniq}"
            outbox_a = Path("/tmp") / f"agy-outbox-{worker_a_id}"
            outbox_b = Path("/tmp") / f"agy-outbox-{worker_b_id}"
            outbox_coord = Path("/tmp") / f"agy-outbox-{coord_id}"
            outbox_a.mkdir(parents=True, exist_ok=True)
            outbox_b.mkdir(parents=True, exist_ok=True)
            outbox_coord.mkdir(parents=True, exist_ok=True)
            tmp_scheme_md = Path("/tmp") / f"agy_f1_scheme_{uniq}.md"

            try:
                # 1) Worker pushes its own outbox `.md` via `_push_bus_markdown_artifacts` -> claims lock!
                #    Coordinator fallback with `allow_peer_outbox` must NOT double-send (total == 1).
                worker_md = _write_md(outbox_a / "worker_deliverable.md", text="# Worker Deliverable\n", mtime=mtime)
                total_sends: list[str] = []

                bridge.BOT_INSTANCE_ID = worker_a_id
                bridge.BOT_OUTBOX_DIR = str(outbox_a)
                with (
                    mock.patch.object(
                        bridge,
                        "send_file",
                        side_effect=lambda _c, fp, **_kw: total_sends.append(fp) or _FakeTgResp(),
                    ),
                    mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                ):
                    sent_worker = bridge._push_bus_markdown_artifacts(
                        -1001234567890,
                        [str(worker_md)],
                        thread_id=12,
                        workdir=ws_dir,
                        turn_started=turn_started,
                        before_files={},
                        allow_brain_access=False,
                    )
                self.assertEqual(1, len(sent_worker))

                bridge.BOT_INSTANCE_ID = coord_id
                bridge.BOT_OUTBOX_DIR = str(outbox_coord)
                with (
                    mock.patch.object(
                        bridge,
                        "send_file",
                        side_effect=lambda _c, fp, **_kw: total_sends.append(fp) or _FakeTgResp(),
                    ),
                    mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                ):
                    sent_coord = bridge._push_bus_markdown_artifacts(
                        -1001234567890,
                        [str(worker_md)],
                        thread_id=12,
                        workdir=ws_dir,
                        turn_started=turn_started,
                        before_files={},
                        allow_brain_access=False,
                        allow_peer_outbox=str(outbox_a),
                    )
                self.assertEqual([], sent_coord)
                self.assertEqual(1, len(total_sends), "Bus outbox .md must be sent strictly ONCE across Worker+Coord")

                # 2) `allow_peer_outbox` narrowed to `target_bot` allows target outbox and blocks unrelated peer outbox
                target_md = _write_md(outbox_a / "target_only.md", text="# Target Bot Report\n", mtime=mtime)
                other_md = _write_md(outbox_b / "other_bot_secret.md", text="# Other Bot Private\n", mtime=mtime)

                fake_roster = {
                    "bot_one": {"handle": "bot_one", "instance_id": worker_a_id},
                    "bot_two": {"handle": "bot_two", "instance_id": worker_b_id},
                }

                def _fake_resolve(q, roster=None):
                    k = str(q or "").lstrip("@").lower()
                    if k in fake_roster:
                        return fake_roster[k]
                    raise ValueError(f"Unknown bot {q}")

                with mock.patch.object(bridge.bot_bus, "resolve_target_bot", side_effect=_fake_resolve):
                    resolved_a = bridge._resolve_peer_outbox_dir("bot_one")
                    resolved_unknown = bridge._resolve_peer_outbox_dir("unknown_ghost_bot")
                self.assertEqual(os.path.realpath(outbox_a), resolved_a)
                self.assertIsNone(resolved_unknown)

                # Verify Coordinator only accepts `bot_one`'s outbox, blocking `bot_two`'s outbox
                bridge.BOT_INSTANCE_ID = coord_id
                bridge.BOT_OUTBOX_DIR = str(outbox_coord)
                with (
                    mock.patch.object(bridge, "send_file") as coord_send_mock,
                    mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                ):
                    sent_scoped = bridge._push_bus_markdown_artifacts(
                        -1001234567890,
                        [str(target_md), str(other_md)],
                        thread_id=12,
                        workdir=ws_dir,
                        turn_started=turn_started,
                        before_files={},
                        allow_brain_access=False,
                        allow_peer_outbox=resolved_a,
                    )
                self.assertEqual([os.path.realpath(target_md)], [p for p, _ in sent_scoped])
                coord_send_mock.assert_called_once_with(
                    -1001234567890,
                    os.path.realpath(target_md),
                    caption="📄 target_only.md",
                    thread_id=12,
                    file_bytes=target_md.read_bytes(),
                )

                # 2b) End-to-end `cmd_delegate` narrows `allow_peer_outbox` to `j["target_bot"]`
                cmd_target_md = _write_md(outbox_a / "delegate_target.md", text="# Delegated Report\n", mtime=mtime)
                cmd_other_md = _write_md(outbox_b / "delegate_other.md", text="# Other Peer Report\n", mtime=mtime)
                fake_job = {
                    "job_id": "job-b4test01",
                    "target_bot": "bot_one",
                    "status": "done",
                    "group_delivered": False,
                    "result_text": "completed",
                    "workdir": ws_dir,
                    "started_at": turn_started,
                    "artifacts": [str(cmd_target_md), str(cmd_other_md)],
                }

                class _SyncThread:
                    def __init__(self, target=None, daemon=None):
                        self._target = target

                    def start(self):
                        if self._target:
                            self._target()

                with (
                    mock.patch.object(bridge.bot_bus, "dispatch_assignments", return_value={"jobs": [fake_job]}),
                    mock.patch.object(bridge.bot_bus, "wait_for_jobs", return_value=([fake_job], True)),
                    mock.patch.object(bridge.bot_bus, "resolve_target_bot", side_effect=_fake_resolve),
                    mock.patch.object(bridge, "send", return_value=None),
                    mock.patch.object(bridge, "send_rich", return_value=(301, "ok")),
                    mock.patch.object(bridge, "send_file") as del_send_mock,
                    mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                    mock.patch.object(bridge.threading, "Thread", _SyncThread),
                ):
                    bridge.cmd_delegate(-1001234567890, "@bot_one audit", thread_id=12)
                del_send_mock.assert_called_once_with(
                    -1001234567890,
                    os.path.realpath(cmd_target_md),
                    caption="📄 delegate_target.md",
                    thread_id=12,
                    file_bytes=cmd_target_md.read_bytes(),
                )

                # 3) F1: Arbitrary non-`file://` URI schemes (`ssh://`, `ftp://`, `s3://`, `git+ssh://`) rejected
                _write_md(tmp_scheme_md, text="# Should never match via ssh/s3\n", mtime=mtime)
                bad_schemes = [
                    f"ssh://host{tmp_scheme_md}",
                    f"ftp://host{tmp_scheme_md}",
                    f"s3://bucket{tmp_scheme_md}",
                    f"git+ssh://user@host{tmp_scheme_md}",
                    f"custom.proto-1://host{tmp_scheme_md}",
                ]
                for uri in bad_schemes:
                    with self.subTest(uri=uri):
                        self.assertEqual("", bridge._normalize_and_expand_md_path(uri))
                        self.assertEqual([], list(bridge._iter_md_refs_in_text(f"Check {uri} now")))
                        res_uri = bridge.collect_step_markdown_files(
                            f"Check {uri} now",
                            "conv-f1-uri",
                            turn_started,
                            {},
                            {},
                            live_watch=False,
                            workdir=ws_dir,
                            allow_brain_access=False,
                        )
                        self.assertEqual([], res_uri)

                # 4) F1: `push_step_images(..., allow_md_send=False)` suppresses `.md` (used by silent scheduled tasks)
                silent_md = _write_md(Path(ws_dir) / "silent_cron.md", text="# Cron Note\n", mtime=mtime)
                with (
                    mock.patch.object(bridge, "send_file") as silent_send_mock,
                    mock.patch.object(bridge, "_tg_flood_remaining", return_value=0.0),
                ):
                    bridge.push_step_images(
                        111,
                        str(silent_md),
                        "conv-f1-silent",
                        turn_started,
                        {},
                        {},
                        live_watch=False,
                        workdir=ws_dir,
                        allow_brain_access=False,
                        allow_md_send=False,
                    )
                silent_send_mock.assert_not_called()
            finally:
                tmp_scheme_md.unlink(missing_ok=True)
                shutil.rmtree(outbox_a, ignore_errors=True)
                shutil.rmtree(outbox_b, ignore_errors=True)
                shutil.rmtree(outbox_coord, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()

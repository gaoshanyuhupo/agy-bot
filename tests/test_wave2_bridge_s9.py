#!/usr/bin/env python3
"""Wave 2 Bridge Regression Tests (S1/S2/S3/S9):
- S9.1: team_roster / list_roster / op_roster model visibility (`model`, `configured_model`, `effective_model`)
- S9.2: Worker AGENT_EXEC_ERROR error formatting includes actual model/driver attribution & redacts secrets
- S1/S2/S3: Trusted `session_origins.json` atomic registration & BBW group default project for brand-new sessions
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parent.parent
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))
if str(_REPO_ROOT / "bridge") not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT / "bridge"))

import bot_bus  # noqa: E402
import bot_bus_mcp  # noqa: E402
import bot_profiles  # noqa: E402
import federation_hub  # noqa: E402
import federation_registry  # noqa: E402

BBW_CHAT_ID = -int("100" + "11111111")
MIRROR_CHAT_ID = -int("100" + "22222222")
DEMO_PROJ_ID = "proj-agy-dev"


class TestWave2BridgeS9AndOrigins(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="w2_bridge_s9_")
        self.root = Path(self._td.name)
        self.bus_dir = self.root / "bus"
        self.bus_dir.mkdir(parents=True)

    def tearDown(self) -> None:
        self._td.cleanup()

    def test_s9_1_team_roster_exposes_custom_configured_model_not_null(self) -> None:
        """S9.1: list_roster, _handle_team_roster, and op_roster expose custom model instead of null."""
        team_cfg = {
            "bots": {
                "demo_coord": {
                    "role": "coordinator",
                    "model_mode": "custom",
                    "default_model": "gemini-4-neon-high",
                },
                "demo_worker": {
                    "role": "worker",
                    "model_mode": "custom",
                    "default_model": "xingchi/gpt-6.3-astra",
                    "default_effort": "high",
                },
                "offline_worker": {
                    "role": "worker",
                    "model_mode": "custom",
                    "configured_model": "xingchi/gpt-6.3-astra",
                },
            },
            "mirror": {"chat_id": MIRROR_CHAT_ID},
        }
        (self.bus_dir / "team_config.json").write_text(json.dumps(team_cfg), encoding="utf-8")
        (self.bus_dir / "roster.json").write_text(
            json.dumps({
                "version": 1,
                "bots": {
                    "demo_worker": {
                        "handle": "demo_worker",
                        "pid": os.getpid(),
                        "last_seen": 9999999999.0,
                        "role": "worker",
                        "active_model": "gemini-4-hydrogen-xhigh",
                        "dm_model": "gemini-4-hydrogen-xhigh",
                    }
                },
            }),
            encoding="utf-8",
        )

        scrub_keys = {
            "AGY_UNTRUSTED_SESSION",
            "AGY_MEMORY_READONLY",
            "AGY_TRUST_LEVEL",
            "AGY_MAX_RUNTIME_MODE",
            "AGY_RBAC_ROLE",
            "AGY_BOT_TEAM_ID",
            "AGY_AGENT_ORIGIN",
            "AGY_BOT_BUS_ROLE",
            "AGY_BOT_ROLE",
            "AGY_BOT_CHAIN",
            "AGY_BOT_CHAIN_ID",
            "AGY_BOT_SCOPE_KEY",
            "AGY_BOT_CHAT_ID",
            "AGY_BOT_THREAD_ID",
            "AGY_BOT_ORIGIN_MSG_ID",
            "AGY_BOT_MENTION_HOP",
            "AGY_FEDERATION_TOKEN",
        }
        clean_env = {k: v for k, v in os.environ.items() if k not in scrub_keys}
        clean_env.update({
            "AGY_BOT_BUS_DIR": str(self.bus_dir),
            "AGY_BOT_HANDLE": "demo_coord",
            "AGY_BOT_ROLE": "coordinator",
            "AGY_BOT_BUS_ROLE": "coordinator",
            "AGY_TRUST_LEVEL": "local_admin",
            "AGY_AGENT_ORIGIN": "local_bus",
            "AGY_RBAC_ROLE": "admin",
        })
        with mock.patch.dict(os.environ, clean_env, clear=True):
            with mock.patch.object(bot_bus, "_effective_bus_dir", return_value=str(self.bus_dir)):
                roster = {b["handle"]: b for b in bot_bus.list_roster(include_offline=True)}
                self.assertEqual(roster["demo_worker"]["model"], "xingchi/gpt-6.3-astra")
                self.assertEqual(roster["demo_worker"]["configured_model"], "xingchi/gpt-6.3-astra")
                self.assertEqual(roster["demo_worker"]["effective_model"], "xingchi/gpt-6.3-astra")
                self.assertEqual(roster["offline_worker"]["model"], "xingchi/gpt-6.3-astra")

                mcp_res = bot_bus_mcp._handle_team_roster({"include_offline": True})
                mcp_data = json.loads(mcp_res["content"][0]["text"])
                mcp_by_h = {b["handle"]: b for b in mcp_data["roster"]}
                self.assertEqual(mcp_by_h["demo_worker"]["model"], "xingchi/gpt-6.3-astra")
                self.assertEqual(mcp_by_h["demo_worker"]["configured_model"], "xingchi/gpt-6.3-astra")
                self.assertEqual(mcp_by_h["offline_worker"]["model"], "xingchi/gpt-6.3-astra")

                owner_auth = federation_registry.make_owner_auth("owner_user")
                federation_registry.register_agent(
                    "demo_coord",
                    kind="agy_local",
                    owner_auth=owner_auth,
                    driver="agy",
                    transport="local_cli",
                    trust_level="local_admin",
                    capabilities={"coordinator_peer": True, "can_dispatch": True},
                    bus_dir=str(self.bus_dir),
                )
                federation_registry.register_agent(
                    "demo_worker",
                    kind="agy_local",
                    owner_auth=owner_auth,
                    driver="agy",
                    transport="local_cli",
                    trust_level="local_worker",
                    capabilities={"can_receive": True},
                    bus_dir=str(self.bus_dir),
                )
                hub = federation_hub.FederationHubServer(port=0, bus_dir=str(self.bus_dir))
                try:
                    hub_res = hub.op_roster({"actor_id": "demo_coord", "is_coordinator_peer": True}, include_offline=True)
                    hub_by_h = {b["handle"]: b for b in hub_res["roster"]}
                    self.assertEqual(hub_by_h["demo_worker"]["model"], "xingchi/gpt-6.3-astra")
                    self.assertEqual(hub_by_h["demo_worker"]["effective_model"], "xingchi/gpt-6.3-astra")
                finally:
                    hub.server_close()

    def test_s9_2_bridge_exec_error_includes_model_driver_and_redacts_secrets(self) -> None:
        """S9.2: _format_exec_error_with_model includes model/driver prefix and scrubs keys/headers."""
        tmp_state = self.root / "bridge-test-state.json"
        with mock.patch.dict(
            os.environ,
            {
                "AGY_TG_STATE_FILE": str(tmp_state),
                "AGY_BOT_BUS_DIR": str(self.bus_dir),
                "AGY_BOT_PROFILES_DIR": str(self.root / "bot_profiles"),
                "AGY_TG_WORKDIR": str(self.root),
                "AGY_TG_LOCK_DIR": str(self.root / "locks"),
                "AGY_TG_ALLOWED_CHATS": str(BBW_CHAT_ID),
                "AGY_TG_ALLOWED_USERS": "111111111",
                "AGY_TG_BOT_TOKEN": "111111111:EXAMPLE_" + "0000000000",
                "AGY_TG_ENV_FILE": str(self.root / "nonexistent.env"),
            },
        ):
            import importlib
            if "bridge" in sys.modules and hasattr(sys.modules["bridge"], "_format_exec_error_with_model"):
                br = sys.modules["bridge"]
            else:
                br = importlib.import_module("bridge")
                importlib.reload(br)

            syn_sk = "sk-" + "proj-" + "AbCdEfGhIjKlMnOpQrStUvWxYz123456"
            raw_err = (
                f"Service temporarily unavailable; Authorization: Bearer {syn_sk} "
                f"x-api-key=SecretHeader999"
            )
            formatted = br._format_exec_error_with_model(
                raw_err,
                exec_model="xingchi/gpt-6.3-astra",
                exec_plan={"kind": "gateway", "gateway_id": "xingchi", "upstream_model": "gpt-6.3-astra"},
                active_driver="agy",
            )
            self.assertIn("[model=xingchi/gpt-6.3-astra]", formatted)
            self.assertIn("[driver=agy]", formatted)
            self.assertIn("Service temporarily unavailable", formatted)
            self.assertNotIn(syn_sk, formatted)
            self.assertNotIn("SecretHeader999", formatted)

            formatted_pi = br._format_exec_error_with_model(
                "HTTP 503 upstream timeout",
                exec_model="daxiyang/gpt-5.6-terra-codex",
                exec_plan={"kind": "pi", "upstream_model": "gpt-5.6-terra-codex"},
                active_driver="pi",
            )
            self.assertIn("[model=daxiyang/gpt-5.6-terra-codex]", formatted_pi)
            self.assertIn("[driver=pi]", formatted_pi)

    def test_s1_s2_s3_register_session_origin_idempotent_and_safe(self) -> None:
        """Session origin registration is atomic, idempotent, and preserves explicit project bindings."""
        ok1 = bot_profiles.register_session_origin(
            "conv-bbw-test-001",
            bot_handle="demo_coord",
            scope_key=str(BBW_CHAT_ID),
            chat_id=BBW_CHAT_ID,
            source="tg",
            session_kind="interactive",
            explicit_project_id=DEMO_PROJ_ID,
            bus_dir=self.bus_dir,
        )
        self.assertTrue(ok1)
        ok2 = bot_profiles.register_session_origin(
            "conv-bbw-test-001",
            bot_handle="demo_coord",
            scope_key=str(BBW_CHAT_ID),
            chat_id=BBW_CHAT_ID,
            source="tg",
            session_kind="interactive",
            explicit_project_id="",
            bus_dir=self.bus_dir,
        )
        self.assertTrue(ok2)
        origins = bot_profiles.list_session_origins(bus_dir=self.bus_dir)
        ent = origins["conv-bbw-test-001"]
        self.assertEqual(ent["chat_id"], BBW_CHAT_ID)
        self.assertEqual(ent["explicit_project_id"], DEMO_PROJ_ID)

        self.assertTrue(
            bot_profiles.register_session_origin(
                "conv-fast-001",
                bot_handle="demo_coord",
                scope_key=str(BBW_CHAT_ID),
                chat_id=BBW_CHAT_ID,
                source="tg",
                session_kind="fast_group_reply",
                bus_dir=self.bus_dir,
            )
        )
        self.assertEqual(
            bot_profiles.list_session_origins(bus_dir=self.bus_dir)["conv-fast-001"]["session_kind"],
            "fast_group_reply",
        )


if __name__ == "__main__":
    unittest.main()

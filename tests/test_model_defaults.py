from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
MEM_HUB_DIR = REPO_ROOT / "mem-hub"
for _path in (BRIDGE_DIR, MEM_HUB_DIR):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

import formatting  # noqa: E402


class _FakeWriter:
    def __init__(self) -> None:
        self.data = bytearray()
        self.closed = False

    def write(self, data: bytes) -> None:
        self.data.extend(data)

    async def drain(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        return None


class TestHydrogenModelDefaults(unittest.TestCase):
    def test_usage_footer_default_model_is_hydrogen_high(self) -> None:
        footer = formatting.format_usage_suffix(None, None)
        self.assertIn("🤖 gemini-4-hydrogen-high", footer)
        self.assertIn("🧠 high", footer)

    def test_shim_default_and_models_endpoint_advertise_only_declared_models(self) -> None:
        with tempfile.TemporaryDirectory(prefix="agy-shim-models-") as tmp:
            with mock.patch.dict(
                os.environ,
                {"AGY_MEM_HUB_DIR": tmp, "AGY_SHIM_MODEL": "gemini-4-hydrogen-low"},
                clear=False,
            ):
                spec = importlib.util.spec_from_file_location(
                    "agy_llm_shim_model_defaults", MEM_HUB_DIR / "agy_llm_shim.py"
                )
                self.assertIsNotNone(spec)
                self.assertIsNotNone(spec.loader)
                shim = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(shim)

            self.assertEqual("gemini-4-hydrogen-low", shim.DEFAULT_MODEL)

            async def request_models() -> dict[str, object]:
                reader = asyncio.StreamReader()
                reader.feed_data(b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n")
                reader.feed_eof()
                writer = _FakeWriter()
                await shim.handle_client(reader, writer)
                body = bytes(writer.data).split(b"\r\n\r\n", 1)[1]
                return json.loads(body.decode("utf-8"))

            response = asyncio.run(request_models())
            model_ids = [entry["id"] for entry in response["data"]]
            self.assertEqual(
                ["gemini-4-hydrogen-low", "gemini-4-hydrogen-high"],
                model_ids,
            )
            self.assertFalse(any("gemini-3.8-flash" in model for model in model_ids))

            with mock.patch.dict(
                os.environ,
                {"AGY_MEM_HUB_DIR": tmp, "AGY_SHIM_MODEL": "gateway/example-model"},
                clear=False,
            ):
                override_spec = importlib.util.spec_from_file_location(
                    "agy_llm_shim_model_override", MEM_HUB_DIR / "agy_llm_shim.py"
                )
                self.assertIsNotNone(override_spec)
                self.assertIsNotNone(override_spec.loader)
                override_shim = importlib.util.module_from_spec(override_spec)
                override_spec.loader.exec_module(override_shim)

            self.assertEqual("gateway/example-model", override_shim.DEFAULT_MODEL)

            async def request_override_models() -> dict[str, object]:
                reader = asyncio.StreamReader()
                reader.feed_data(b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\n\r\n")
                reader.feed_eof()
                writer = _FakeWriter()
                await override_shim.handle_client(reader, writer)
                body = bytes(writer.data).split(b"\r\n\r\n", 1)[1]
                return json.loads(body.decode("utf-8"))

            override_response = asyncio.run(request_override_models())
            override_ids = [entry["id"] for entry in override_response["data"]]
            self.assertEqual(
                ["gateway/example-model", "gemini-4-hydrogen-low", "gemini-4-hydrogen-high"],
                override_ids,
            )

    def test_service_model_defaults_and_instinct_daemon_default_are_hydrogen_low(self) -> None:
        for service_name in ("agy-llm-shim.service", "agy-instinct-daemon.service"):
            with self.subTest(service=service_name):
                candidates = [
                    REPO_ROOT / "systemd" / service_name,
                    REPO_ROOT / "systemd" / "examples" / f"{service_name}.example",
                ]
                existing = [path for path in candidates if path.is_file()]
                self.assertTrue(
                    existing,
                    f"Expected at least one systemd unit or example for {service_name}: {candidates}",
                )
                for unit_path in existing:
                    content = unit_path.read_text(encoding="utf-8")
                    self.assertIn("Environment=AGY_SHIM_MODEL=gemini-4-hydrogen-low", content)
                    self.assertNotIn("gemini-3.8-flash", content)

        daemon_source = (MEM_HUB_DIR / "agy_instinct_daemon.py").read_text(encoding="utf-8")
        self.assertIn('SHIM_MODEL = os.environ.get("AGY_SHIM_MODEL", "gemini-4-hydrogen-low")', daemon_source)


if __name__ == "__main__":
    unittest.main()

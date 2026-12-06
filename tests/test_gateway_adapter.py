#!/usr/bin/env python3
"""Offline unit & integration tests for multi-gateway adapter and hybrid routing."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import copy
import importlib
import json
import shutil
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import requests

REPO_ROOT = Path(__file__).resolve().parents[1]
BRIDGE_DIR = REPO_ROOT / "bridge"
if str(BRIDGE_DIR) not in sys.path:
    sys.path.insert(0, str(BRIDGE_DIR))

import cli  # noqa: E402
import cost_usage  # noqa: E402
import gateway_adapter  # noqa: E402
import model_failover  # noqa: E402


def _load_isolated_bridge(tmp: str, extra_env: dict[str, str] | None = None):
    env_patch = {
        "HOME": tmp,
        "AGY_BOT_BUS_DIR": os.path.join(tmp, "bus"),
        "AGY_TG_STATE_FILE": os.path.join(tmp, "state.json"),
        "AGY_TG_WORKDIR": os.path.join(tmp, "workdir"),
        "AGY_TG_LOCK_DIR": os.path.join(tmp, "locks"),
        "AGY_TG_ALLOWED_CHATS": "-1001234567890",
        "AGY_TG_ALLOWED_USERS": "",
        "AGY_TG_ADMIN_USERS": "",
        "AGY_TG_READONLY_USERS": "",
        "AGY_TG_ALLOW_GROUP_READONLY": "0",
        "AGY_TG_FALLBACK_MODELS": "",
        "AGY_TG_BOT_TOKEN": "123456789:EXAMPLE_GATEWAY_TEST_TOKEN_01",
        "AGY_TG_ENV_FILE": os.path.join(tmp, "nonexistent.env"),
        "AGY_TG_GATEWAYS_FILE": "",
        "AGY_TG_GATEWAYS_JSON": "",
        "AGY_BOT_CHAIN": "",
        "AGY_BOT_ORIGIN_MSG_ID": "0",
        "AGY_BOT_MENTION_HOP": "0",
    }
    if extra_env:
        env_patch.update(extra_env)
    with mock.patch.dict(os.environ, env_patch, clear=False):
        import access_control  # noqa: E402
        import bot_bus  # noqa: E402
        import bridge  # noqa: E402

        importlib.reload(access_control)
        importlib.reload(bot_bus)
        importlib.reload(bridge)
        os.makedirs(bridge.WORKDIR, exist_ok=True)
        os.makedirs(bridge.UPLOADDIR, exist_ok=True)
        return bridge


class TestGatewayAdapterCore(unittest.TestCase):
    """Pure unit tests for dialects, URL building, model resolution, and SSE normalization."""

    def test_upstream_url_preserves_versioned_paths(self):
        self.assertEqual(
            "https://api.example.com/api/paas/v4/chat/completions",
            gateway_adapter.build_upstream_url("https://api.example.com/api/paas/v4", "/chat/completions"),
        )
        self.assertEqual(
            "https://api.example.com/api/v3/models",
            gateway_adapter.build_upstream_url("https://api.example.com/api/v3/", "/models"),
        )
        self.assertEqual(
            "https://api.example.com/v1beta/openai/chat/completions",
            gateway_adapter.build_upstream_url("https://api.example.com/v1beta/openai", "/chat/completions"),
        )
        self.assertEqual(
            "http://127.0.0.1:8317/v1/chat/completions",
            gateway_adapter.build_upstream_url("http://127.0.0.1:8317/v1", "/chat/completions"),
        )
        self.assertEqual(
            "http://127.0.0.1:9000/v1/models",
            gateway_adapter.build_upstream_url("http://127.0.0.1:9000", "/models"),
        )

    def test_slash_model_resolution_never_naively_splits_slash(self):
        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "cpa",
                    "name": "CPA",
                    "base_url": "http://127.0.0.1:8317/v1",
                    "dialect": "cpa",
                    "api_key": "MOCK_KEY_CPA_01",
                    "models": ["team/gpt-6.1-sol", "magpie/sub/model-x"],
                    "exclude_models": ["*-image*"],
                },
                {
                    "id": "zhipu",
                    "name": "Zhipu",
                    "base_url": "https://api.example.com/api/paas/v4",
                    "dialect": "zhipu",
                    "api_key": "MOCK_KEY_ZHIPU_01",
                    "models": ["glm-5.3-flash"],
                },
            ]
        )
        native = [
            ("gemini-4-hydrogen-high", "Gemini 4 Hydrogen (High)"),
            ("gemini-3.8-flash-low", "Gemini 3.8 Flash (Low)"),
        ]
        catalogs = {
            "cpa": ["team/gpt-6.1-sol", "magpie/sub/model-x"],
            "zhipu": ["glm-5.3-flash"],
        }

        res1 = gateway_adapter.resolve_model_target(
            "team/gpt-6.1-sol", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(res1.is_gateway)
        self.assertEqual("cpa", res1.gateway_id)
        self.assertEqual("team/gpt-6.1-sol", res1.upstream_model)

        res2 = gateway_adapter.resolve_model_target(
            "gw:cpa:magpie/sub/model-x", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(res2.is_gateway)
        self.assertEqual("cpa", res2.gateway_id)
        self.assertEqual("magpie/sub/model-x", res2.upstream_model)

        res3 = gateway_adapter.resolve_model_target(
            "glm-5.3-flash", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(res3.is_gateway)
        self.assertEqual("zhipu", res3.gateway_id)

        res_nat = gateway_adapter.resolve_model_target(
            "gemini-4-hydrogen-high", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertFalse(res_nat.is_gateway)
        self.assertEqual("native", res_nat.kind)

    def test_resolve_model_target_fallback_respects_include_and_exclude_filters(self):
        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "cpa",
                    "name": "CPA",
                    "base_url": "http://127.0.0.1:8317/v1",
                    "dialect": "cpa",
                    "exclude_models": ["*-image*"],
                },
                {
                    "id": "zhipu",
                    "name": "Zhipu",
                    "base_url": "https://api.example.com/api/paas/v4",
                    "dialect": "zhipu",
                    "include_models": ["glm-*"],
                },
            ]
        )
        # Empty catalogs (cold/offline): team/gpt-image-1 is excluded by cpa and NOT included by zhipu
        res_img = gateway_adapter.resolve_model_target(
            "team/gpt-image-1", gateways=gws, native_models=(), gateway_catalogs={}
        )
        self.assertFalse(res_img.is_gateway)
        self.assertEqual("native", res_img.kind)

        # Unknown non-excluded model when zhipu requires glm-* falls back only to cpa
        res_other = gateway_adapter.resolve_model_target(
            "vendor/custom-model", gateways=gws, native_models=(), gateway_catalogs={}
        )
        self.assertTrue(res_other.is_gateway)
        self.assertEqual("cpa", res_other.gateway_id)

        # glm-5.3-flash matches zhipu include_models cleanly
        res_glm = gateway_adapter.resolve_model_target(
            "glm-5.3-flash", gateways=gws, native_models=(), gateway_catalogs={}
        )
        self.assertTrue(res_glm.is_gateway)
        self.assertEqual("zhipu", res_glm.gateway_id)

    def test_infer_quirk_from_400_no_redundant_retry_when_cap_unchanged(self):
        gw = gateway_adapter.parse_gateways_payload(
            [{"id": "strict", "base_url": "http://127.0.0.1:9001/v1", "dialect": "zhipu", "max_tokens_cap": 2048}]
        )["strict"]
        # parsed_limit=4096 -> halved candidate is 2048, which already equals prev_cap=2048 -> must return None
        res_eq = gateway_adapter.infer_quirk_from_400(
            "max_tokens must be <= 4096",
            {"max_tokens": 2048},
            {},
            gw,
        )
        self.assertIsNone(res_eq)

        # prev_cap=1024 with parsed_limit=2048 -> halved candidate is 1024 == prev_cap -> must return None
        res_floor = gateway_adapter.infer_quirk_from_400(
            "max_tokens must be <= 2048",
            {"max_tokens": 1024},
            {"max_tokens_cap": 1024},
            gw,
        )
        self.assertIsNone(res_floor)

        # prev_cap=1024 with parsed_limit=4096 -> must NOT raise cap back to 2048
        res_no_raise = gateway_adapter.infer_quirk_from_400(
            "max_tokens must be <= 4096",
            {"max_tokens": 1024},
            {"max_tokens_cap": 1024},
            gw,
        )
        self.assertIsNone(res_no_raise)

        # Strictly lower cap (2048 -> 1024) still adapts once
        res_lower = gateway_adapter.infer_quirk_from_400(
            "max_tokens must be <= 2048",
            {"max_tokens": 2048},
            {"max_tokens_cap": 2048},
            gw,
        )
        self.assertEqual(1024, res_lower["max_tokens_cap"])

    def test_runtime_state_invalidates_quirks_and_key_cache_on_config_change(self):
        rt = gateway_adapter.GatewayRuntimeState()
        gw1 = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "vault_gw",
                    "base_url": "http://127.0.0.1:8317/v1",
                    "dialect": "cpa",
                    "api_key_cmd": [sys.executable, "-c", "print('KEY_V1')"],
                }
            ]
        )["vault_gw"]
        self.assertEqual("KEY_V1", rt.resolve_api_key(gw1))
        rt.update_quirks(gw1, {"strip_stream_options": True})
        self.assertEqual({"strip_stream_options": True}, rt.get_quirks(gw1))

        # Changing api_key_cmd / base_url / dialect must invalidate both key cache and learned quirks
        gw2 = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "vault_gw",
                    "base_url": "http://127.0.0.1:8318/v1",
                    "dialect": "openai_strict",
                    "api_key_cmd": [sys.executable, "-c", "print('KEY_V2')"],
                }
            ]
        )["vault_gw"]
        self.assertEqual({}, rt.get_quirks(gw2))
        self.assertEqual("KEY_V2", rt.resolve_api_key(gw2))

    def test_resolve_api_key_prepends_local_bin_and_handles_nonzero_rc(self):
        with tempfile.TemporaryDirectory() as tmp:
            fake_home = Path(tmp)
            local_bin = fake_home / ".local" / "bin"
            local_bin.mkdir(parents=True)
            tool = local_bin / "fake-bao"
            tool.write_text("#!/bin/sh\necho 'KEY_FROM_LOCAL_BIN'\n", encoding="utf-8")
            os.chmod(tool, 0o755)

            rt = gateway_adapter.GatewayRuntimeState()
            with mock.patch.dict(os.environ, {"HOME": tmp, "PATH": "/usr/bin:/bin"}, clear=False):
                # 1) shlex.split branch
                gw_str = gateway_adapter.parse_gateways_payload(
                    [{"id": "gw_str", "base_url": "http://127.0.0.1:8317/v1", "dialect": "cpa", "api_key_cmd": "fake-bao"}]
                )["gw_str"]
                self.assertEqual("KEY_FROM_LOCAL_BIN", rt.resolve_api_key(gw_str))

                # 2) list argv branch
                gw_list = gateway_adapter.parse_gateways_payload(
                    [{"id": "gw_list", "base_url": "http://127.0.0.1:8317/v1", "dialect": "cpa", "api_key_cmd": ["fake-bao"]}]
                )["gw_list"]
                self.assertEqual("KEY_FROM_LOCAL_BIN", rt.resolve_api_key(gw_list))

                # 3) shell=True branch + verify ~/.local/bin and ~/bin are prepended to PATH
                gw_shell = gateway_adapter.parse_gateways_payload(
                    [
                        {
                            "id": "gw_shell",
                            "base_url": "http://127.0.0.1:8317/v1",
                            "dialect": "cpa",
                            "api_key_cmd": "fake-bao && printf '%s' \"$PATH\" > /dev/null",
                        }
                    ]
                )["gw_shell"]
                self.assertEqual("KEY_FROM_LOCAL_BIN", rt.resolve_api_key(gw_shell))

                env_built = gateway_adapter._build_api_key_cmd_env()
                path_parts = env_built["PATH"].split(os.pathsep)
                self.assertEqual(str(local_bin), path_parts[0])
                self.assertEqual(str(fake_home / "bin"), path_parts[1])

                # 4) non-zero returncode returns "" and is NOT cached
                counter_file = fake_home / "calls.txt"
                fail_cmd = [
                    sys.executable,
                    "-c",
                    (
                        "import pathlib, sys; "
                        f"p = pathlib.Path({str(counter_file)!r}); "
                        "p.write_text(p.read_text() + 'x' if p.exists() else 'x'); "
                        "print('SHOULD_NOT_BE_RETURNED'); sys.exit(127)"
                    ),
                ]
                gw_fail = gateway_adapter.parse_gateways_payload(
                    [{"id": "gw_fail", "base_url": "http://127.0.0.1:8317/v1", "dialect": "cpa", "api_key_cmd": fail_cmd}]
                )["gw_fail"]
                with self.assertLogs("agy.gateway_adapter", level="WARNING") as cm:
                    self.assertEqual("", rt.resolve_api_key(gw_fail))
                    self.assertEqual("", rt.resolve_api_key(gw_fail))
                self.assertEqual("xx", counter_file.read_text(encoding="utf-8"))
                self.assertNotIn("gw_fail", rt._key_cache)
                joined_logs = "\n".join(cm.output)
                self.assertIn("exited rc=127", joined_logs)
                self.assertNotIn("SHOULD_NOT_BE_RETURNED", joined_logs)

    def test_transform_chat_request_dialects(self):
        strict_gw = gateway_adapter.parse_gateways_payload(
            [{"id": "strict", "base_url": "http://127.0.0.1:9001/v1", "dialect": "zhipu", "max_tokens_cap": 4096}]
        )["strict"]
        raw_req = {
            "model": "glm-5.3-flash",
            "stream": True,
            "stream_options": {"include_usage": True},
            "max_completion_tokens": 65535,
            "messages": [
                {"role": "system", "content": [{"type": "text", "text": "sys1"}, {"type": "text", "text": "sys2"}]},
                {"role": "user", "content": [{"type": "text", "text": "hi"}, {"type": "image_url", "image_url": {"url": "https://example.com/a.png"}}]},
            ],
        }
        out_strict = gateway_adapter.transform_chat_request(raw_req, strict_gw, upstream_model="glm-5.3-flash", effort="high")
        self.assertEqual("sys1\nsys2", out_strict["messages"][0]["content"])
        self.assertIsInstance(out_strict["messages"][1]["content"], list)
        self.assertNotIn("stream_options", out_strict)
        self.assertNotIn("max_completion_tokens", out_strict)
        self.assertEqual(4096, out_strict["max_tokens"])
        self.assertNotIn("reasoning_effort", out_strict)

        cpa_gw = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": "http://127.0.0.1:8317/v1", "dialect": "cpa"}]
        )["cpa"]
        out_cpa = gateway_adapter.transform_chat_request(raw_req, cpa_gw, upstream_model="team/gpt-6.1-sol", effort="high")
        self.assertEqual("high", out_cpa["reasoning_effort"])
        self.assertEqual("team/gpt-6.1-sol", out_cpa["model"])
        self.assertEqual(65535, out_cpa["max_completion_tokens"])
        self.assertIn("stream_options", out_cpa)

        paren_gw = gateway_adapter.parse_gateways_payload(
            [{"id": "p2api", "base_url": "http://127.0.0.1:9002/v1", "dialect": "openai_2api"}]
        )["p2api"]
        out_paren = gateway_adapter.transform_chat_request(raw_req, paren_gw, upstream_model="gpt-5", effort="high")
        self.assertEqual("gpt-5(high)", out_paren["model"])
        self.assertNotIn("reasoning_effort", out_paren)

    def test_sse_and_json_normalization_fixes_tool_calls_and_indices(self):
        # Non-streaming JSON with tool_calls + finish_reason="stop" -> SSE stream
        completion = {
            "id": "cmpl-1",
            "model": "team/gpt-6.1-sol",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "reasoning_content": "thinking step",
                        "content": "",
                        "tool_calls": [
                            {"id": "call_1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}},
                        ],
                    },
                    "finish_reason": "stop",
                }
            ],
            "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
        }
        frames = gateway_adapter.json_completion_to_sse_chunks(completion)
        joined = b"".join(frames).decode("utf-8")
        self.assertIn('"reasoning_content": "thinking step"', joined)
        self.assertIn('"index": 0', joined)
        self.assertIn('"finish_reason": "tool_calls"', joined)
        self.assertIn('"choices": []', joined)
        self.assertTrue(joined.endswith("data: [DONE]\n\n"))

        # Streaming SSE normalizer: comment preservation, missing tool_calls index, finish_reason fix, EOF [DONE]
        norm = gateway_adapter.SSEStreamNormalizer()
        lines = [
            ": OPENROUTER PROCESSING",
            'data: {"id":"c1","choices":[{"index":0,"delta":{"reasoning_content":"r1"},"finish_reason":null}]}',
            'data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"id":"tc_a","type":"function","function":{"name":"read_file","arguments":"{\\"Path\\":"}}]},"finish_reason":null}]}',
            'data: {"id":"c1","choices":[{"index":0,"delta":{"tool_calls":[{"function":{"arguments":"\\"x\\"}"}}]},"finish_reason":null}]}',
            'data: {"id":"c1","choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}',
            'data: {"id":"c1","choices":[],"usage":{"total_tokens":42}}',
        ]
        out_frames = [norm.process_line(ln) for ln in lines]
        tail = norm.finalize()
        if tail:
            out_frames.append(tail)
        text = b"".join(f for f in out_frames if f).decode("utf-8")
        self.assertIn(": OPENROUTER PROCESSING", text)
        self.assertIn('"index": 0', text)
        self.assertIn('"finish_reason": "tool_calls"', text)
        self.assertIn('"total_tokens": 42', text)
        self.assertTrue(text.endswith("data: [DONE]\n\n"))

    def test_secret_never_leaked_in_repr_and_api_key_cmd_resolved(self):
        gw = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "vault_gw",
                    "base_url": "http://127.0.0.1:8317/v1",
                    "dialect": "cpa",
                    "api_key_cmd": [sys.executable, "-c", "print('MOCK_CMD_SECRET_999')"],
                }
            ]
        )["vault_gw"]
        self.assertNotIn("MOCK_CMD_SECRET_999", repr(gw))
        rt = gateway_adapter.GatewayRuntimeState()
        self.assertEqual("MOCK_CMD_SECRET_999", rt.resolve_api_key(gw))


class TestGatewayAdapterHTTPIntegration(unittest.TestCase):
    """End-to-end HTTP loopback tests with strict mock upstream gateways."""

    def test_strict_gateway_adaptive_400_fallback_and_per_route_isolation(self):
        captured: list[dict] = []
        lock = threading.Lock()

        class _StrictHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def _reply_json(self, code: int, obj: dict):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                if self.path.endswith("/models"):
                    self._reply_json(200, {"object": "list", "data": [{"id": "strict/model-a", "object": "model"}]})
                    return
                self._reply_json(404, {"error": {"message": "not found"}})

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
                auth = self.headers.get("Authorization", "")
                with lock:
                    captured.append({"path": self.path, "auth": auth, "body": body})

                if auth != "Bearer MOCK_UPSTREAM_SECRET":
                    self._reply_json(401, {"error": {"message": "invalid_api_key"}})
                    return
                if isinstance((body.get("messages") or [{}])[0].get("content"), list):
                    self._reply_json(400, {"error": {"message": "messages[0].content must be a string"}})
                    return
                if "stream_options" in body:
                    self._reply_json(400, {"error": {"message": "Unknown parameter: stream_options"}})
                    return
                if "max_completion_tokens" in body:
                    self._reply_json(400, {"error": {"message": "Extra inputs are not permitted: max_completion_tokens"}})
                    return
                if int(body.get("max_tokens") or 0) > 4096:
                    self._reply_json(400, {"error": {"message": "max_tokens must be <= 4096"}})
                    return

                # Return non-streaming JSON despite stream=True + finish_reason="stop" with tool_calls
                self._reply_json(
                    200,
                    {
                        "id": "cmpl-strict",
                        "model": body["model"],
                        "choices": [
                            {
                                "index": 0,
                                "message": {
                                    "role": "assistant",
                                    "content": "",
                                    "tool_calls": [
                                        {"id": "call_1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}
                                    ],
                                },
                                "finish_reason": "stop",
                            }
                        ],
                    },
                )

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), _StrictHandler)
        up_port = upstream.server_address[1]
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        # Deliberately misconfigure dialect as `cpa` so adaptive 400 fallback has to self-heal!
        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "strict_mock",
                    "base_url": f"http://127.0.0.1:{up_port}/api/paas/v4",
                    "dialect": "cpa",
                    "api_key": "MOCK_UPSTREAM_SECRET",
                    "adaptive_400_fallback": True,
                }
            ]
        )
        adapter = gateway_adapter.GatewayAdapterServer(gws, port=0)
        adapter.start()
        try:
            route_hi = adapter.register_route("strict_mock", "strict/model-a", effort="high")
            route_lo = adapter.register_route("strict_mock", "strict/model-a", effort="low")
            self.assertNotEqual(route_hi.token, route_lo.token)
            self.assertNotEqual("MOCK_UPSTREAM_SECRET", route_hi.local_api_key)

            m_resp = requests.get(f"{route_hi.url}/models", headers={"Authorization": f"Bearer {route_hi.local_api_key}"}, timeout=5)
            self.assertEqual(200, m_resp.status_code)
            self.assertIn("strict/model-a", [x["id"] for x in m_resp.json()["data"]])

            # Request 1: triggers adaptive 400 self-healing (up to 2 retries? 3 quirks -> let's verify multiple requests converge!)
            req_payload = {
                "model": "strict/model-a",
                "stream": True,
                "stream_options": {"include_usage": True},
                "max_completion_tokens": 65535,
                "messages": [
                    {"role": "system", "content": [{"type": "text", "text": "sys"}]},
                    {"role": "user", "content": "hello"},
                ],
            }
            # First call heals system list + stream_options (or hits cap on 3rd attempt), second call uses learned quirks and succeeds cleanly
            r1 = requests.post(
                f"{route_hi.url}/chat/completions",
                json=req_payload,
                headers={"Authorization": f"Bearer {route_hi.local_api_key}"},
                timeout=5,
            )
            if r1.status_code != 200:
                r1 = requests.post(
                    f"{route_hi.url}/chat/completions",
                    json=req_payload,
                    headers={"Authorization": f"Bearer {route_hi.local_api_key}"},
                    timeout=5,
                )
            self.assertEqual(200, r1.status_code, r1.text)
            self.assertIn("text/event-stream", r1.headers.get("Content-Type", ""))
            self.assertIn('"finish_reason": "tool_calls"', r1.text)
            self.assertIn("data: [DONE]", r1.text)

            with lock:
                self.assertTrue(all(c["path"] == "/api/paas/v4/chat/completions" for c in captured))
                self.assertTrue(all(c["auth"] == "Bearer MOCK_UPSTREAM_SECRET" for c in captured))
                final_body = captured[-1]["body"]
                self.assertEqual("high", final_body["reasoning_effort"])
                self.assertEqual("sys", final_body["messages"][0]["content"])
                self.assertLessEqual(final_body["max_tokens"], 4096)
        finally:
            adapter.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_openai_2api_model_paren_effort_rewrite_over_http(self):
        seen_models: list[str] = []

        class _ParenHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
                seen_models.append(str(body.get("model")))
                raw = json.dumps(
                    {
                        "id": "cmpl-paren",
                        "model": body.get("model"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "ok"}, "finish_reason": "stop"}],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

        up = ThreadingHTTPServer(("127.0.0.1", 0), _ParenHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "p2api", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "openai_2api"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(gws, port=0)
        adapter.start()
        try:
            rt = adapter.register_route("p2api", "gpt-5", effort="high")
            resp = requests.post(
                f"{rt.url}/chat/completions",
                json={"model": "gpt-5", "messages": [{"role": "user", "content": "hi"}]},
                timeout=5,
            )
            self.assertEqual(200, resp.status_code)
            self.assertEqual(["gpt-5(high)"], seen_models)
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_sse_stream_without_charset_preserves_chinese_and_emoji_utf8(self):
        sample_text = "中文测试通过🚀，多字节边界稳态校验！"

        class _NoCharsetSSEHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(clen)
                self.send_response(200)
                # Intentionally omit `; charset=utf-8` so requests would default to ISO-8859-1 if decode_unicode=True
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                chunk1 = {
                    "id": "cmpl-utf8",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": sample_text}, "finish_reason": None}],
                }
                chunk2 = {
                    "id": "cmpl-utf8",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
                line1 = f"data: {json.dumps(chunk1, ensure_ascii=False)}\n\n".encode("utf-8")
                # Split right in the middle of a multi-byte UTF-8 character and flush separately
                split_idx = len(line1) // 2
                self.wfile.write(line1[:split_idx])
                self.wfile.flush()
                self.wfile.write(line1[split_idx:])
                self.wfile.write(f"data: {json.dumps(chunk2, ensure_ascii=False)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()

        up = ThreadingHTTPServer(("127.0.0.1", 0), _NoCharsetSSEHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(gws, port=0)
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            resp = requests.post(
                f"{rt.url}/chat/completions",
                json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                timeout=5,
            )
            self.assertEqual(200, resp.status_code)
            body_text = resp.content.decode("utf-8")
            self.assertIn(sample_text, body_text)
            self.assertNotIn("Ã", body_text)
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_route_table_lru_eviction(self):
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": "http://127.0.0.1:8317/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(gws, port=0, max_routes=3)
        adapter.start()
        try:
            r1 = adapter.register_route("cpa", "model-1")
            r2 = adapter.register_route("cpa", "model-2")
            r3 = adapter.register_route("cpa", "model-3")
            # Touch r1 so r2 becomes the least-recently-used route
            self.assertIsNotNone(adapter.get_route(r1.token))
            r4 = adapter.register_route("cpa", "model-4")
            self.assertIsNotNone(adapter.get_route(r1.token))
            self.assertIsNone(adapter.get_route(r2.token))
            self.assertIsNotNone(adapter.get_route(r3.token))
            self.assertIsNotNone(adapter.get_route(r4.token))
            self.assertEqual(3, len(adapter._routes_by_token))
        finally:
            adapter.stop()


class TestBridgeHybridRoutingAndCompanionModules(unittest.TestCase):
    """Integration tests for bridge.py hybrid routing, effort coordination, /model UI, failover, cost, and doctor."""

    def test_hybrid_subprocess_env_isolation_and_effort_suppression(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw_cfg = json.dumps(
                [
                    {
                        "id": "cpa",
                        "name": "CPA",
                        "base_url": "http://127.0.0.1:8317/v1",
                        "dialect": "cpa",
                        "api_key": "MOCK_REAL_CPA_KEY_DO_NOT_LEAK",
                        "models": ["team/gpt-6.1-sol"],
                    }
                ]
            )
            with mock.patch.dict(
                os.environ,
                {
                    "AGY_LLM_GATEWAY_URL": "http://127.0.0.1:9999/stale",
                    "AGY_LLM_GATEWAY_API_KEY": "STALE_POLLUTED_KEY",
                    "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
                    "AGY_LLM_GATEWAY_MODELS": "stale-model=65535",
                },
                clear=False,
            ):
                bridge = _load_isolated_bridge(tmp, extra_env={"AGY_TG_GATEWAYS_JSON": gw_cfg})
                spawned: list[dict] = []
                stop_ev = threading.Event()

                class _FakeProc:
                    def __init__(self, cmd, **kwargs):
                        spawned.append({"cmd": cmd, "env": kwargs.get("env", {})})
                        self.stdin = mock.MagicMock()
                        self.stdout = self._wait_iter()
                        self.stderr = iter([])
                        self.returncode = 0

                    def _wait_iter(self):
                        stop_ev.wait(timeout=5.0)
                        if False:
                            yield ""

                    def poll(self):
                        return None

                    def terminate(self):
                        stop_ev.set()

                    def kill(self):
                        stop_ev.set()

                    def wait(self, timeout=None):
                        return 0

                try:
                    with mock.patch.object(bridge.subprocess, "Popen", side_effect=_FakeProc):
                        # 1. Native Google model MUST strip all AGY_LLM_GATEWAY_* vars and convert effort suffix cleanly
                        s_nat = bridge.AgySession(None, "auto", "gemini-4-hydrogen-high", "low", scope_key="-1001234567890")
                        self.assertEqual("native", s_nat._route_kind)
                        nat_cmd = spawned[-1]["cmd"]
                        nat_env = spawned[-1]["env"]
                        self.assertIn("--model", nat_cmd)
                        self.assertEqual("gemini-4-hydrogen", nat_cmd[nat_cmd.index("--model") + 1])
                        self.assertIn("--effort", nat_cmd)
                        self.assertEqual("low", nat_cmd[nat_cmd.index("--effort") + 1])
                        for k in nat_env:
                            self.assertFalse(k.startswith("AGY_LLM_GATEWAY_"), f"Leaked gateway env to native: {k}")

                        # 2. Gateway model MUST NOT pass --effort to `agy`, MUST strip AGY_LLM_GATEWAY_MODELS,
                        #    and MUST NOT expose real upstream API key in subprocess env
                        s_gw = bridge.AgySession(None, "auto", "team/gpt-6.1-sol", "high", scope_key="-1001234567890")
                        self.assertEqual("gateway", s_gw._route_kind)
                        gw_cmd = spawned[-1]["cmd"]
                        gw_env = spawned[-1]["env"]
                        self.assertIn("--model", gw_cmd)
                        self.assertEqual("team/gpt-6.1-sol", gw_cmd[gw_cmd.index("--model") + 1])
                        self.assertNotIn("--effort", gw_cmd)
                        self.assertIn("/g/", gw_env["AGY_LLM_GATEWAY_URL"])
                        self.assertTrue(gw_env["AGY_LLM_GATEWAY_URL"].endswith("/v1"))
                        self.assertEqual("openai", gw_env["AGY_LLM_GATEWAY_WIRE_PROTOCOL"])
                        self.assertNotEqual("MOCK_REAL_CPA_KEY_DO_NOT_LEAK", gw_env["AGY_LLM_GATEWAY_API_KEY"])
                        self.assertNotIn("AGY_LLM_GATEWAY_MODELS", gw_env)

                        # Session matching detects model / effort changes
                        self.assertTrue(s_gw.matches(None, "auto", "team/gpt-6.1-sol", "high"))
                        self.assertFalse(s_gw.matches(None, "auto", "team/gpt-6.1-sol", "medium"))
                        self.assertFalse(s_gw.matches(None, "auto", "gemini-4-hydrogen", "high"))
                finally:
                    stop_ev.set()
                    bridge._stop_gateway_adapter()

    def test_native_google_effort_conflict_safety(self):
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp)
            native = [
                ("gemini-4-hydrogen-high", "Gemini 4 Hydrogen (High)"),
                ("gemini-4-hydrogen-low", "Gemini 4 Hydrogen (Low)"),
                ("gemini-pro-orchestrator-neon", "Orchestrator (Neon)"),
                ("gpt-oss-120b-medium", "GPT-OSS 120B (Medium)"),
            ]
            self.assertEqual(
                ("gemini-4-hydrogen", "low"),
                bridge._resolve_native_model_and_effort("gemini-4-hydrogen-high", "low", native_models=native),
            )
            self.assertEqual(
                ("gemini-4-hydrogen-high", None),
                bridge._resolve_native_model_and_effort("gemini-4-hydrogen-high", "max", native_models=native),
            )
            self.assertEqual(
                ("gemini-pro-orchestrator-neon", None),
                bridge._resolve_native_model_and_effort("gemini-pro-orchestrator-neon", "high", native_models=native),
            )
            self.assertEqual(
                ("gpt-oss-120b-medium", None),
                bridge._resolve_native_model_and_effort("gpt-oss-120b-medium", "high", native_models=native),
            )
            # Retired Flash falls back to Hydrogen even when discovery is unavailable.
            self.assertEqual(
                ("gemini-4-hydrogen", "xhigh"),
                bridge._resolve_native_model_and_effort("gemini-3.8-flash-high", "xhigh", native_models=[]),
            )
            self.assertEqual(
                ("gemini-4-hydrogen", "xhigh"),
                bridge._resolve_native_model_and_effort("gemini-3.8-flash", "xhigh", native_models=[]),
            )
            self.assertEqual(
                ("gemini-4-carbon-high", None),
                bridge._resolve_native_model_and_effort("gemini-4-carbon-high", "xhigh", native_models=[]),
            )
            self.assertEqual(
                ("gemini-4-hydrogen", "xhigh"),
                bridge._resolve_native_model_and_effort("gemini-4-hydrogen-high", "xhigh", native_models=[]),
            )
            self.assertEqual(
                ("gpt-oss-120b", None),
                bridge._resolve_native_model_and_effort("gpt-oss-120b", "high", native_models=[]),
            )

    def test_model_keyboard_short_callbacks_pagination_and_status(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw_cfg = json.dumps(
                [
                    {
                        "id": "openrouter",
                        "name": "OR",
                        "base_url": "https://api.example.com/v1",
                        "dialect": "openrouter",
                        "api_key": "MOCK_OR_KEY",
                    }
                ]
            )
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_TG_GATEWAYS_JSON": gw_cfg})
            long_models = [
                (f"vendor/very-long-organization-prefix-model-identifier-number-{i:02d}-thinking", f"[OR] Model {i:02d}")
                for i in range(25)
            ]
            kb0 = bridge.make_model_keyboard(long_models[0][0], page=0, page_size=10, models=long_models)
            rows = kb0["inline_keyboard"]
            self.assertEqual(12, len(rows))  # 10 models + 1 pagination row + 1 reset row
            for row in rows:
                for btn in row:
                    self.assertLessEqual(len(btn["callback_data"].encode("utf-8")), 64)

            nav_callbacks = [b["callback_data"] for b in rows[-2]]
            self.assertIn("mp:1", nav_callbacks)

            # Clicking a short `ms:<digest>` callback switches scope model cleanly
            first_cb = rows[0][0]["callback_data"]
            self.assertTrue(first_cb.startswith("ms:"))
            with (
                mock.patch.object(bridge, "agy_models", return_value=long_models),
                mock.patch.object(bridge, "tg") as m_tg,
            ):
                m_tg.return_value = mock.MagicMock(status_code=200, json=lambda: {"ok": True})
                bridge.handle_callback(
                    {
                        "id": "cb-model-1",
                        "from": {"id": 111},
                        "message": {"chat": {"id": -1001234567890}, "message_id": 77},
                        "data": first_cb,
                    }
                )
            self.assertEqual(long_models[0][0], bridge.get_scope_value("-1001234567890", "model"))

            # /status renders gateway badge + effort note
            bridge.update_scope_state("-1001234567890", model="gw:openrouter:anthropic/claude-sonnet", effort="high")
            sent_status = []
            with mock.patch.object(bridge, "send", side_effect=lambda *a, **kw: sent_status.append(a[1])):
                bridge.cmd_status(-1001234567890)
            self.assertTrue(sent_status)
            self.assertIn("Gateway: <code>openrouter</code>", sent_status[0])
            self.assertIn("gateway reasoning_effort", sent_status[0])

    def test_failover_cost_usage_and_doctor_gateway_checks(self):
        # 1. Failover markers
        for err in (
            '{"error":{"code":"insufficient_quota"}}',
            "HTTP 402 Payment Required",
            "502 Bad Gateway",
            "504 Gateway Timeout",
            "Connection refused by upstream",
            "invalid_api_key provided",
        ):
            self.assertTrue(model_failover.is_failover_eligible_error(err), f"Expected eligible: {err}")

        # 2. cost_usage third-party isolation
        self.assertEqual("gemini-3.8-flash", cost_usage.canonical_model_family("gemini-3.8-flash-high"))
        self.assertEqual("gemini-4-hydrogen", cost_usage.canonical_model_family("Gemini 4 Hydrogen (High)"))
        self.assertEqual("claude-sonnet-5-5", cost_usage.canonical_model_family("claude-sonnet-5-5-medium"))
        self.assertEqual("gpt-oss-120b", cost_usage.canonical_model_family("gpt-oss-120b-medium"))

        self.assertEqual("gateway:glm-5.3-flash", cost_usage.canonical_model_family("glm-5.3-flash"))
        self.assertEqual("gateway:team/gpt-6.1-sol", cost_usage.canonical_model_family("team/gpt-6.1-sol"))
        self.assertEqual("gateway:team/gpt-6.1-sol", cost_usage.canonical_model_family("gw:cpa:team/gpt-6.1-sol"))
        self.assertEqual("gateway:deepseek-pro", cost_usage.canonical_model_family("deepseek-pro"))
        self.assertEqual((0.0, 0.0, 0.0), cost_usage.google_model_rates_per_m("gateway:team/gpt-6.1-sol", "2026-11-19"))

        # 3. cli.py doctor gateway check (masked, no secret leak)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            env_path = tmp_p / ".env"
            gw_path = tmp_p / "gateways.json"
            gw_path.write_text(
                json.dumps(
                    {
                        "gateways": [
                            {
                                "id": "cpa",
                                "base_url": "http://127.0.0.1:8317/v1",
                                "dialect": "cpa",
                                "api_key": "testtesttest",
                                "enabled": True,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            env_path.write_text(
                "\n".join(
                    [
                        "AGY_TG_BOT_TOKEN=123456789:TEST_VALID_BOT_TOKEN_PAYLOAD_12345",
                        "AGY_TG_ALLOWED_CHATS=-1001234567890",
                        f"AGY_TG_WORKDIR={tmp_p / 'ws'}",
                        f"AGY_TG_STATE_FILE={tmp_p / 'state.json'}",
                        f"AGY_TG_LOCK_DIR={tmp_p / 'locks'}",
                        f"AGY_TG_GATEWAYS_FILE={gw_path}",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            os.chmod(env_path, 0o600)
            with mock.patch.dict(os.environ, {"HOME": tmp}, clear=False):
                rc, rep = cli.run_doctor(env_file=env_path)
            self.assertEqual(0, rc)
            by_name = {c["name"]: c for c in rep["checks"]}
            self.assertEqual("PASS", by_name["gateways"]["status"])
            self.assertIn("cpa(cpa)", by_name["gateways"]["message"])
            self.assertNotIn("testtesttest", json.dumps(rep))

            # Invalid dialect -> FAIL
            gw_path.write_text('{"gateways":[{"id":"bad","base_url":"http://127.0.0.1:8080/v1","dialect":"unknown_x"}]}', encoding="utf-8")
            with mock.patch.dict(os.environ, {"HOME": tmp}, clear=False):
                rc_bad, rep_bad = cli.run_doctor(env_file=env_path)
            self.assertEqual(1, rc_bad)
            by_name_bad = {c["name"]: c for c in rep_bad["checks"]}
            self.assertEqual("FAIL", by_name_bad["gateways"]["status"])

            # Placeholder api_key -> WARN
            gw_path.write_text(
                '{"gateways":[{"id":"cpa","base_url":"http://127.0.0.1:8317/v1","dialect":"cpa","api_key":"REPLACE_WITH_KEY"}]}',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"HOME": tmp}, clear=False):
                rc_warn, rep_warn = cli.run_doctor(env_file=env_path)
            self.assertEqual(0, rc_warn)
            self.assertEqual("WARN", {c["name"]: c for c in rep_warn["checks"]}["gateways"]["status"])

    def test_fast_reply_bus_job_and_rbac_pagination_callbacks(self):
        import access_control  # noqa: E402

        self.assertTrue(access_control.is_callback_allowed_for_role("readonly", "mp:1")[0])
        self.assertFalse(access_control.is_callback_allowed_for_role("readonly", "ms:1234567890ab")[0])

        with tempfile.TemporaryDirectory() as tmp:
            gw_cfg = json.dumps(
                [
                    {
                        "id": "cpa",
                        "base_url": "http://127.0.0.1:8317/v1",
                        "dialect": "cpa",
                        "api_key": "testtesttest",
                        "models": ["team/gpt-6.1-sol"],
                    }
                ]
            )
            bridge = _load_isolated_bridge(
                tmp,
                extra_env={
                    "AGY_TG_GATEWAYS_JSON": gw_cfg,
                    "AGY_TG_BOT_MODEL": "team/gpt-6.1-sol",
                    "AGY_TG_BOT_EFFORT": "high",
                },
            )
            captured_cmds: list[tuple[list[str], dict]] = []
            try:
                with (
                    mock.patch.object(
                        bridge,
                        "_run_subprocess_group",
                        side_effect=lambda cmd, **kw: (captured_cmds.append((cmd, kw.get("env", {}))) or (0, '{"response":"ok"}', "")),
                    ),
                    mock.patch.object(bridge, "send_rich", return_value=(101, None)),
                    mock.patch.object(bridge, "_record_and_relay_bot_group_msg"),
                ):
                    bridge._run_fast_group_reply(-1001234567890, "status?")
                self.assertEqual(1, len(captured_cmds))
                fast_cmd, fast_env = captured_cmds[0]
                self.assertIn("--model", fast_cmd)
                self.assertEqual("team/gpt-6.1-sol", fast_cmd[fast_cmd.index("--model") + 1])
                self.assertNotIn("--effort", fast_cmd)
                self.assertIn("/g/", fast_env["AGY_LLM_GATEWAY_URL"])
                self.assertNotEqual("testtesttest", fast_env["AGY_LLM_GATEWAY_API_KEY"])

                # run_compact() must inherit ENV_BOT_MODEL when scope model is unset
                skey = bridge.scope_key_for(-1001234567890)
                bridge.update_scope_state(skey, conversation_id="conv-compact-1", model=None, effort=None)
                compact_calls: list[tuple] = []
                with (
                    mock.patch.object(
                        bridge,
                        "get_context_stats",
                        return_value={
                            "ctx_tokens": 1000,
                            "total_lines": 10,
                            "just_compacted": False,
                            "steps_since_ckpt": 3,
                            "checkpoints": 1,
                        },
                    ),
                    mock.patch.object(bridge, "LiveDraftStreamer"),
                    mock.patch.object(
                        bridge,
                        "_execute_compact_on_session",
                        side_effect=lambda *a, **kw: (compact_calls.append(a) or (True, 0.2, "")),
                    ),
                    mock.patch.object(bridge, "tg_send_in_route"),
                    mock.patch.object(bridge, "send"),
                ):
                    bridge.run_compact(-1001234567890)
                self.assertEqual(1, len(compact_calls))
                self.assertEqual("team/gpt-6.1-sol", compact_calls[0][3])
                self.assertEqual("high", compact_calls[0][4])
            finally:
                bridge._stop_gateway_adapter()


class TestPreheaderKeepaliveAndDisconnectSafety(unittest.TestCase):
    """Integration tests for Stage 4.5 pre-header SSE keepalive and disconnect cleanup."""

    def test_slow_stream_emits_keepalive_then_complete_sse(self):
        class _SlowStreamHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(clen)
                time.sleep(0.22)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                c1 = {
                    "id": "cmpl-slow",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": "hello after thinking"}, "finish_reason": None}],
                }
                c2 = {
                    "id": "cmpl-slow",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
                self.wfile.write(f"data: {json.dumps(c1)}\n\n".encode("utf-8"))
                self.wfile.write(f"data: {json.dumps(c2)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()

        up = ThreadingHTTPServer(("127.0.0.1", 0), _SlowStreamHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.08,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            t0 = time.monotonic()
            resp = requests.post(
                f"{rt.url}/chat/completions",
                json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                stream=True,
                timeout=5,
            )
            header_elapsed = time.monotonic() - t0
            self.assertEqual(200, resp.status_code)
            self.assertLess(header_elapsed, 0.20)
            self.assertEqual("no", resp.headers.get("X-Accel-Buffering"))
            self.assertIn("text/event-stream", resp.headers.get("Content-Type", ""))
            body = resp.content.decode("utf-8")
            self.assertIn(": keepalive\n\n", body)
            self.assertIn("hello after thinking", body)
            self.assertIn("data: [DONE]\n\n", body)
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_fast_429_and_503_preserve_original_http_status(self):
        next_code = {"status": 429}

        class _FastErrHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(clen)
                code = next_code["status"]
                raw = json.dumps({"error": {"message": f"upstream_{code}", "code": code}}).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

        up = ThreadingHTTPServer(("127.0.0.1", 0), _FastErrHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.12,
            preheader_keepalive_interval_s=0.04,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            for code in (429, 503):
                next_code["status"] = code
                r = requests.post(
                    f"{rt.url}/chat/completions",
                    json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    timeout=5,
                )
                self.assertEqual(code, r.status_code)
                self.assertIn(f"upstream_{code}", r.text)
                self.assertNotIn(": keepalive", r.text)
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_slow_non_200_and_slow_json_after_keepalive_headers(self):
        mode = {"kind": "slow_503"}

        class _SlowMixedHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(clen)
                time.sleep(0.18)
                if mode["kind"] == "slow_503":
                    raw = json.dumps({"error": {"message": "capacity exhausted"}}).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                raw = json.dumps(
                    {
                        "id": "cmpl-json-slow",
                        "model": "team/gpt-6.1-sol",
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": "json ok"}, "finish_reason": "stop"}],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

        up = ThreadingHTTPServer(("127.0.0.1", 0), _SlowMixedHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.06,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            mode["kind"] = "slow_503"
            r_err = requests.post(
                f"{rt.url}/chat/completions",
                json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                timeout=5,
            )
            self.assertEqual(200, r_err.status_code)
            txt_err = r_err.content.decode("utf-8")
            self.assertIn(": keepalive\n\n", txt_err)
            self.assertIn("data: UPSTREAM_ERROR ", txt_err)
            self.assertIn('"type": "upstream_error"', txt_err)
            self.assertIn('"code": 503', txt_err)
            self.assertIn("capacity exhausted", txt_err)
            self.assertIn("data: [DONE]\n\n", txt_err)

            mode["kind"] = "slow_json"
            r_json = requests.post(
                f"{rt.url}/chat/completions",
                json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                timeout=5,
            )
            self.assertEqual(200, r_json.status_code)
            txt_json = r_json.content.decode("utf-8")
            self.assertIn(": keepalive\n\n", txt_json)
            self.assertIn("json ok", txt_json)
            self.assertIn("data: [DONE]\n\n", txt_json)
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_client_midwait_disconnect_closes_upstream_without_crash(self):
        upstream_release = threading.Event()
        closed_responses: list[bool] = []

        class _BlockingHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(clen)
                upstream_release.wait(timeout=3.0)
                try:
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                except OSError:
                    pass

        up = ThreadingHTTPServer(("127.0.0.1", 0), _BlockingHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.06,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        real_post = requests.post

        def _wrapped_post(*args, **kwargs):
            resp = real_post(*args, **kwargs)
            orig_close = resp.close

            def _tracked_close():
                closed_responses.append(True)
                return orig_close()

            resp.close = _tracked_close
            return resp

        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            with mock.patch.object(gateway_adapter.requests, "post", side_effect=_wrapped_post):
                sock = socket.create_connection(("127.0.0.1", adapter.port), timeout=3.0)
                body = json.dumps({"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]}).encode("utf-8")
                req = (
                    f"POST /g/{rt.token}/v1/chat/completions HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:{adapter.port}\r\n"
                    f"Content-Type: application/json\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("utf-8") + body
                sock.sendall(req)
                # Wait long enough for keepalive headers + first heartbeat, then disconnect mid-stream
                time.sleep(0.11)
                sock.close()
                # Let keepalive loop observe client disconnect, then release upstream response
                time.sleep(0.08)
                upstream_release.set()
                deadline = time.monotonic() + 2.0
                while not closed_responses and time.monotonic() < deadline:
                    time.sleep(0.02)
            self.assertTrue(closed_responses, "Expected late-resolving upstream response to be closed after client disconnect")
            self.assertTrue(adapter.is_running())
        finally:
            upstream_release.set()
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_fast_headers_slow_first_frame_and_interframe_keepalive(self):
        class _SlowFirstFrameHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(clen)
                # Return 200 text/event-stream headers immediately (< keepalive threshold)
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.flush()
                # Slow first frame (thinking pause)
                time.sleep(0.18)
                c1 = {
                    "id": "cmpl-first",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": "first chunk "}, "finish_reason": None}],
                }
                self.wfile.write(f"data: {json.dumps(c1)}\n\n".encode("utf-8"))
                self.wfile.flush()
                # Slow inter-frame pause
                time.sleep(0.12)
                c2 = {
                    "id": "cmpl-first",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": "second chunk"}, "finish_reason": None}],
                }
                c3 = {
                    "id": "cmpl-first",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                }
                self.wfile.write(f"data: {json.dumps(c2)}\n\n".encode("utf-8"))
                self.wfile.write(f"data: {json.dumps(c3)}\n\n".encode("utf-8"))
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()

        up = ThreadingHTTPServer(("127.0.0.1", 0), _SlowFirstFrameHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.06,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            resp = requests.post(
                f"{rt.url}/chat/completions",
                json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                stream=True,
                timeout=5,
            )
            self.assertEqual(200, resp.status_code)
            body = resp.content.decode("utf-8")
            self.assertGreaterEqual(body.count(": keepalive\n\n"), 2)
            self.assertIn("first chunk ", body)
            self.assertIn("second chunk", body)
            self.assertIn("data: [DONE]\n\n", body)
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_upstream_sse_error_chunk_rewritten_with_upstream_error_prefix(self):
        norm = gateway_adapter.SSEStreamNormalizer()
        out = norm.process_line('data: {"error": {"message": "upstream overloaded", "code": 503}}')
        self.assertIsNotNone(out)
        txt = out.decode("utf-8")
        self.assertTrue(txt.startswith("data: UPSTREAM_ERROR "))
        self.assertIn("upstream overloaded", txt)
        self.assertIn("503", txt)
        self.assertTrue(norm.saw_error)
        self.assertIsNone(norm.finalize())

    def test_transform_chat_request_nonfinite_max_tokens_safe(self):
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": "http://127.0.0.1:9999/v1", "dialect": "cpa", "max_tokens_cap": 2048}]
        )
        gw = gws["cpa"]

        # 1e309 parses to float('inf') in Python json.loads; must not raise OverflowError
        raw_inf_req = json.loads(
            '{"model": "team/gpt-6.1-sol", "stream": true, "max_tokens": 1e309, "messages": [{"role": "user", "content": "hi"}]}'
        )
        out_inf = gateway_adapter.transform_chat_request(raw_inf_req, gw, upstream_model="team/gpt-6.1-sol")
        self.assertNotIn("max_tokens", out_inf)
        self.assertNotIn("max_completion_tokens", out_inf)

        for bad_val in (float("-inf"), float("nan"), True, False, "1e309", "not-a-num"):
            out_bad = gateway_adapter.transform_chat_request(
                {"model": "m", "max_completion_tokens": bad_val, "messages": []},
                gw,
                upstream_model="m",
            )
            self.assertNotIn("max_tokens", out_bad)
            self.assertNotIn("max_completion_tokens", out_bad)

        # Valid finite value is still preserved and capped
        out_ok = gateway_adapter.transform_chat_request(
            {"model": "m", "max_tokens": 4096, "messages": []},
            gw,
            upstream_model="m",
        )
        self.assertEqual(2048, out_ok.get("max_completion_tokens"))

    def test_streaming_nonfinite_max_tokens_request_completes_without_hang(self):
        seen_payloads = []

        class _CaptureHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format, *args):  # noqa: A002
                return

            def do_POST(self):  # noqa: N802
                clen = int(self.headers.get("Content-Length") or "0")
                seen_payloads.append(json.loads(self.rfile.read(clen).decode("utf-8")))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Connection", "close")
                self.end_headers()
                chunk = {
                    "id": "cmpl-inf",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": "ok"}, "finish_reason": "stop"}],
                }
                self.wfile.write(f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n\n".encode("utf-8"))
                self.wfile.flush()

        up = ThreadingHTTPServer(("127.0.0.1", 0), _CaptureHandler)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": f"http://127.0.0.1:{up.server_address[1]}/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.06,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            raw_body = (
                '{"model": "team/gpt-6.1-sol", "stream": true, "max_tokens": 1e309, '
                '"messages": [{"role": "user", "content": "hi"}]}'
            ).encode("utf-8")
            resp = requests.post(
                f"{rt.url}/chat/completions",
                data=raw_body,
                headers={"Content-Type": "application/json"},
                stream=True,
                timeout=3,
            )
            self.assertEqual(200, resp.status_code)
            body = resp.content.decode("utf-8")
            self.assertIn("data: [DONE]\n\n", body)
            self.assertEqual(1, len(seen_payloads))
            self.assertNotIn("max_tokens", seen_payloads[0])
            self.assertNotIn("max_completion_tokens", seen_payloads[0])
        finally:
            adapter.stop()
            up.shutdown()
            up.server_close()

    def test_worker_unexpected_exception_sets_done_ev_before_and_after_keepalive(self):
        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": "http://127.0.0.1:9/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.08,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")

            # Case A: Fast unexpected exception before keepalive headers -> immediate HTTP 502 JSON, no hang
            with mock.patch.object(
                gateway_adapter,
                "transform_chat_request",
                side_effect=RuntimeError("sensitive-secret-details"),
            ):
                t0 = time.monotonic()
                resp_fast = requests.post(
                    f"{rt.url}/chat/completions",
                    json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    timeout=2.0,
                )
                elapsed_fast = time.monotonic() - t0
            self.assertLess(elapsed_fast, 1.0)
            self.assertEqual(502, resp_fast.status_code)
            err_msg = resp_fast.json()["error"]["message"]
            self.assertIn("RuntimeError", err_msg)
            self.assertNotIn("sensitive-secret-details", err_msg)

            # Case B: Delayed unexpected exception after keepalive headers -> SSE UPSTREAM_ERROR + [DONE], no hang
            def _slow_boom(*args, **kwargs):
                time.sleep(0.14)
                raise OverflowError("cannot convert float infinity to integer")

            with mock.patch.object(gateway_adapter, "transform_chat_request", side_effect=_slow_boom):
                t1 = time.monotonic()
                resp_slow = requests.post(
                    f"{rt.url}/chat/completions",
                    json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    stream=True,
                    timeout=2.0,
                )
                body_slow = resp_slow.content.decode("utf-8")
                elapsed_slow = time.monotonic() - t1
            self.assertLess(elapsed_slow, 1.5)
            self.assertEqual(200, resp_slow.status_code)
            self.assertIn(": keepalive\n\n", body_slow)
            self.assertIn("data: UPSTREAM_ERROR ", body_slow)
            self.assertIn("OverflowError", body_slow)
            self.assertIn("data: [DONE]\n\n", body_slow)
        finally:
            adapter.stop()

    def test_sse_reader_exception_emits_sse_error_without_hanging(self):
        class _DummyBrokenStreamResp:
            status_code = 200
            headers = {"Content-Type": "text/event-stream; charset=utf-8"}

            def iter_lines(self, chunk_size=None, decode_unicode=False):
                chunk = {
                    "id": "cmpl-partial",
                    "object": "chat.completion.chunk",
                    "choices": [{"index": 0, "delta": {"content": "partial"}, "finish_reason": None}],
                }
                yield f"data: {json.dumps(chunk)}".encode("utf-8")
                raise RuntimeError("mid-stream reset")

            def close(self):
                return None

        gws = gateway_adapter.parse_gateways_payload(
            [{"id": "cpa", "base_url": "http://127.0.0.1:9/v1", "dialect": "cpa"}]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.06,
            preheader_keepalive_interval_s=0.03,
        )
        adapter.start()
        try:
            rt = adapter.register_route("cpa", "team/gpt-6.1-sol", effort="high")
            real_post = requests.post

            def _selective_post(url, *args, **kwargs):
                if str(url).startswith("http://127.0.0.1:9/"):
                    return _DummyBrokenStreamResp()
                return real_post(url, *args, **kwargs)

            with mock.patch.object(gateway_adapter.requests, "post", side_effect=_selective_post):
                t0 = time.monotonic()
                resp = real_post(
                    f"{rt.url}/chat/completions",
                    json={"model": "team/gpt-6.1-sol", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    stream=True,
                    timeout=2.0,
                )
                body = resp.content.decode("utf-8")
                elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
            self.assertEqual(200, resp.status_code)
            self.assertIn("partial", body)
            self.assertIn("data: UPSTREAM_ERROR ", body)
            self.assertIn("RuntimeError", body)
            self.assertIn("data: [DONE]\n\n", body)
        finally:
            adapter.stop()


class TestWave18GatewayAdapterContract(unittest.TestCase):
    """Wave 1.8 Prod-Release contract tests for gateway_adapter (C2, C3, C4, C5, C8)."""

    def test_w18_c2_collision_free_resolution_and_native_prefix_strip(self):
        """C2: Cross-gateway prefix collision (`gw_a` has `gw_b/foo`, `gw_b` lacks `foo`) & `native/<slug>`."""
        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "gw_a",
                    "name": "Relay Alpha",
                    "base_url": "https://alpha.example.invalid/v1",
                    "dialect": "openai_strict",
                    "static_models_only": True,
                    "models": ["gw_b/foo", "team/gpt-6.1-sol", "shared-m"],
                },
                {
                    "id": "gw_b",
                    "name": "Relay Beta",
                    "base_url": "https://beta.example.invalid/v1",
                    "dialect": "openai_strict",
                    "static_models_only": True,
                    "models": ["bar", "shared-m"],
                },
            ]
        )
        native = [("gemini-4-neon-high", "Gemini 4 Neon (High)")]
        catalogs = {
            "gw_a": ["gw_b/foo", "team/gpt-6.1-sol", "shared-m"],
            "gw_b": ["bar", "shared-m"],
        }

        # 1. Explicit Pi-style `gw_a/gw_b/foo` -> gw_a, upstream `gw_b/foo`
        r1 = gateway_adapter.resolve_model_target(
            "gw_a/gw_b/foo", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(r1.is_gateway)
        self.assertEqual("gw_a", r1.gateway_id)
        self.assertEqual("gw_b/foo", r1.upstream_model)

        # 2. Explicit `gw:gw_a:gw_b/foo` -> gw_a, upstream `gw_b/foo`
        r2 = gateway_adapter.resolve_model_target(
            "gw:gw_a:gw_b/foo", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(r2.is_gateway)
        self.assertEqual("gw_a", r2.gateway_id)
        self.assertEqual("gw_b/foo", r2.upstream_model)

        # 3. Bare colliding name `gw_b/foo`: MUST NOT be hijacked by `gw_b` because `foo` is not in `gw_b`
        #    and full `gw_b/foo` IS in `gw_a`'s exact catalog!
        r3 = gateway_adapter.resolve_model_target(
            "gw_b/foo", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(r3.is_gateway)
        self.assertEqual("gw_a", r3.gateway_id)
        self.assertEqual("gw_b/foo", r3.upstream_model)

        # 4. Valid `gw_b/bar` -> gw_b, upstream `bar`
        r4 = gateway_adapter.resolve_model_target(
            "gw_b/bar", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(r4.is_gateway)
        self.assertEqual("gw_b", r4.gateway_id)
        self.assertEqual("bar", r4.upstream_model)

        # 5. Non-gateway prefix `team/gpt-6.1-sol` -> exact catalog match on gw_a
        r5 = gateway_adapter.resolve_model_target(
            "team/gpt-6.1-sol", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertTrue(r5.is_gateway)
        self.assertEqual("gw_a", r5.gateway_id)
        self.assertEqual("team/gpt-6.1-sol", r5.upstream_model)

        # 6. Explicit `native/<slug>` -> kind="native", strips `native/` prefix
        r_nat = gateway_adapter.resolve_model_target(
            "native/gemini-4-neon-high", gateways=gws, native_models=native, gateway_catalogs=catalogs
        )
        self.assertFalse(r_nat.is_gateway)
        self.assertEqual("native", r_nat.kind)
        self.assertEqual("gemini-4-neon-high", r_nat.raw_model)
        self.assertEqual("gemini-4-neon-high", r_nat.upstream_model)

        # 7. Bridge `_resolve_exec_target("native/gemini-4-neon-high", ...)` never passes `native/`
        #    and never injects `AGY_LLM_GATEWAY_*`
        with tempfile.TemporaryDirectory() as tmp:
            bridge = _load_isolated_bridge(tmp, extra_env={"AGY_TG_GATEWAYS_JSON": ""})
            plan = bridge._resolve_exec_target("native/gemini-4-neon-high", None)
            self.assertEqual("native", plan["kind"])
            self.assertEqual("gemini-4-neon-high", plan["cli_model"])
            self.assertFalse(str(plan["cli_model"]).startswith("native/"))
            self.assertEqual({}, plan["env_set"])

    def test_w18_c3_static_models_zero_probe_mixed_dialect_quirk_isolation_and_fingerprint(self):
        """C3: `static_models_only=True` skips HTTP & `api_key_cmd`; mixed-dialect 400 quirk isolation; fingerprints."""
        gw = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "mix_gw",
                    "name": "Mix Relay",
                    "base_url": "https://mix.example.invalid/v1",
                    "dialect": "openai_strict",
                    "api_key_cmd": [sys.executable, "-c", "print('MOCK_CMD_KEY_99')"],
                    "static_models_only": True,
                    "models": ["m-chat", "m-resp", "m-chat", "m-skip"],
                    "exclude_models": ["m-skip"],
                    "model_dialects": {"m-resp": "openai_responses"},
                }
            ]
        )["mix_gw"]

        rt = gateway_adapter.GatewayRuntimeState()
        http_calls = []

        def _forbid_http(*args, **kwargs):
            http_calls.append((args, kwargs))
            raise AssertionError("HTTP /models probe must not run when static_models_only=True")

        with mock.patch.object(
            gateway_adapter.subprocess,
            "run",
            side_effect=AssertionError("api_key_cmd must not run during static_models_only listing"),
        ):
            mids = rt.list_gateway_models(gw, force_refresh=True, http_get=_forbid_http)

        self.assertEqual(["m-chat", "m-resp"], mids)
        self.assertEqual([], http_calls)
        self.assertEqual("openai_strict", gw.effective_dialect("m-chat"))
        self.assertEqual("openai_responses", gw.effective_dialect("m-resp"))

        # 400 quirk cache isolation by `(gid, effective_dialect, upstream_model)`
        rt.update_quirks(gw, {"max_tokens_cap": 2048}, dialect="openai_strict", upstream_model="m-chat")
        self.assertEqual(
            {"max_tokens_cap": 2048},
            rt.get_quirks(gw, dialect="openai_strict", upstream_model="m-chat"),
        )
        self.assertEqual({}, rt.get_quirks(gw, dialect="openai_responses", upstream_model="m-resp"))
        self.assertEqual({}, rt.get_quirks(gw, dialect="openai_strict", upstream_model="m-other"))

        # Fingerprint sensitivity to all new fields
        base_fp = gw.fingerprint()
        base_rfp = gateway_adapter._gateway_runtime_fingerprint(gw)
        for field_name, new_val in (
            ("static_models_only", False),
            ("model_dialects", {"m-resp": "anthropic_messages"}),
            ("force_adaptive_thinking", True),
            ("thinking_level_map", {"*": {"high": "max"}}),
        ):
            mut = gateway_adapter.dataclasses.replace(gw, **{field_name: new_val})
            self.assertNotEqual(base_fp, mut.fingerprint(), f"fingerprint() missed {field_name}")
            self.assertNotEqual(
                base_rfp,
                gateway_adapter._gateway_runtime_fingerprint(mut),
                f"_gateway_runtime_fingerprint() missed {field_name}",
            )

    def test_w18_c4_openai_responses_and_anthropic_messages_loopback_roundtrip(self):
        """C4: Loopback server roundtrip for `openai_responses` and `anthropic_messages` (stream/non-stream/tools/errors/URL)."""
        # 1. build_upstream_url matrix across no-path, /v1, custom prefix, and /proxy/v1
        url_cases = [
            ("https://h.example.invalid", "/v1/messages", "https://h.example.invalid/v1/messages"),
            ("https://h.example.invalid/v1", "/v1/messages", "https://h.example.invalid/v1/messages"),
            ("https://h.example.invalid/proxy", "/v1/messages", "https://h.example.invalid/proxy/v1/messages"),
            ("https://h.example.invalid/proxy/v1", "/v1/messages", "https://h.example.invalid/proxy/v1/messages"),
            ("https://h.example.invalid", "/v1/responses", "https://h.example.invalid/v1/responses"),
            ("https://h.example.invalid/v1", "/v1/responses", "https://h.example.invalid/v1/responses"),
            ("https://h.example.invalid/proxy", "/v1/responses", "https://h.example.invalid/proxy/v1/responses"),
            ("https://h.example.invalid", "/chat/completions", "https://h.example.invalid/v1/chat/completions"),
            ("https://h.example.invalid/v1", "/chat/completions", "https://h.example.invalid/v1/chat/completions"),
            ("https://h.example.invalid/proxy", "/chat/completions", "https://h.example.invalid/proxy/chat/completions"),
        ]
        for base, sub, expected in url_cases:
            self.assertEqual(expected, gateway_adapter.build_upstream_url(base, sub))

        # 2. Loopback mock upstream handling both `/v1/responses` and `/v1/messages`
        captured: list[dict] = []

        class _MockUpstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                clen = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
                captured.append(
                    {
                        "path": self.path,
                        "headers": {k.lower(): v for k, v in self.headers.items()},
                        "body": body,
                    }
                )
                model = str(body.get("model") or "")
                want_stream = bool(body.get("stream"))

                # Simulated upstream HTTP error
                if model == "err-503":
                    raw = json.dumps({"error": {"message": "overloaded"}}).encode("utf-8")
                    self.send_response(503)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return

                if self.path.endswith("/responses"):
                    if not want_stream:
                        resp_obj = {
                            "id": "resp_123",
                            "created_at": int(time.time()),
                            "model": model,
                            "output": [
                                {"type": "reasoning", "summary": [{"type": "summary_text", "text": "plan step"}]},
                                {"type": "message", "content": [{"type": "output_text", "text": "Calling tool."}]},
                                {
                                    "type": "function_call",
                                    "id": "fc_1",
                                    "call_id": "call_r1",
                                    "name": "get_weather",
                                    "arguments": '{"city":"Tokyo"}',
                                },
                            ],
                            "usage": {"input_tokens": 11, "output_tokens": 7, "total_tokens": 18},
                        }
                        raw = json.dumps(resp_obj).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return

                    if model == "resp-stream-err":
                        sse = (
                            'event: error\ndata: {"type":"error","error":{"message":"rate limit"}}\n\n'
                        ).encode("utf-8")
                    else:
                        events = [
                            ("response.created", {"type": "response.created", "response": {"id": "resp_s1", "model": model}}),
                            ("response.reasoning_summary_text.delta", {"type": "response.reasoning_summary_text.delta", "delta": "thinking..."}),
                            ("response.output_text.delta", {"type": "response.output_text.delta", "delta": "Hello "}),
                            ("response.output_text.delta", {"type": "response.output_text.delta", "delta": "world"}),
                            (
                                "response.output_item.added",
                                {
                                    "type": "response.output_item.added",
                                    "item": {"type": "function_call", "id": "fc_s1", "call_id": "call_s1", "name": "lookup", "arguments": ""},
                                },
                            ),
                            (
                                "response.function_call_arguments.delta",
                                {"type": "response.function_call_arguments.delta", "item_id": "fc_s1", "delta": '{"q":"ok"}'},
                            ),
                            (
                                "response.output_item.done",
                                {
                                    "type": "response.output_item.done",
                                    "item": {"type": "function_call", "id": "fc_s1", "call_id": "call_s1", "name": "lookup", "arguments": '{"q":"ok"}'},
                                },
                            ),
                            (
                                "response.completed",
                                {"type": "response.completed", "response": {"id": "resp_s1", "model": model, "usage": {"input_tokens": 5, "output_tokens": 9}}},
                            ),
                        ]
                        sse = "".join(f"event: {ev}\ndata: {json.dumps(pl)}\n\n" for ev, pl in events).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return

                if self.path.endswith("/v1/messages"):
                    if not want_stream:
                        anth_obj = {
                            "id": "msg_abc",
                            "type": "message",
                            "role": "assistant",
                            "model": model,
                            "content": [
                                {"type": "thinking", "thinking": "deep thought"},
                                {"type": "text", "text": "Checking now."},
                                {"type": "tool_use", "id": "toolu_1", "name": "run_sql", "input": {"q": "SELECT 1"}},
                            ],
                            "stop_reason": "tool_use",
                            "usage": {"input_tokens": 20, "output_tokens": 12},
                        }
                        raw = json.dumps(anth_obj).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(raw)))
                        self.end_headers()
                        self.wfile.write(raw)
                        return

                    if model == "anth-stream-err":
                        sse = (
                            'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"busy"}}\n\n'
                        ).encode("utf-8")
                    else:
                        events = [
                            ("message_start", {"type": "message_start", "message": {"id": "msg_s1", "model": model, "usage": {"input_tokens": 10}}}),
                            ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
                            ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "step1"}}),
                            ("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {"type": "text", "text": ""}}),
                            ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {"type": "text_delta", "text": "Hi!"}}),
                            (
                                "content_block_start",
                                {"type": "content_block_start", "index": 2, "content_block": {"type": "tool_use", "id": "toolu_s2", "name": "ping", "input": {}}},
                            ),
                            (
                                "content_block_delta",
                                {"type": "content_block_delta", "index": 2, "delta": {"type": "input_json_delta", "partial_json": '{"host":"a"}'}},
                            ),
                            ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"}, "usage": {"output_tokens": 15}}),
                            ("message_stop", {"type": "message_stop"}),
                        ]
                        sse = "".join(f"event: {ev}\ndata: {json.dumps(pl)}\n\n" for ev, pl in events).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return

                self.send_response(404)
                self.end_headers()

        upstream = ThreadingHTTPServer(("127.0.0.1", 0), _MockUpstream)
        up_port = upstream.server_address[1]
        up_thread = threading.Thread(target=upstream.serve_forever, daemon=True)
        up_thread.start()

        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "resp_gw",
                    "base_url": f"http://127.0.0.1:{up_port}/v1",
                    "dialect": "openai_responses",
                    "api_key": "MOCK_RESP_KEY_01",
                },
                {
                    "id": "anth_gw",
                    "base_url": f"http://127.0.0.1:{up_port}",
                    "dialect": "anthropic_messages",
                    "api_key": "MOCK_ANTH_KEY_01",
                    "force_adaptive_thinking": True,
                    "thinking_level_map": {"*": {"high": "max"}},
                },
                {
                    "id": "anth_v1_gw",
                    "base_url": f"http://127.0.0.1:{up_port}/v1",
                    "dialect": "anthropic_messages",
                    "api_key": "MOCK_ANTH_KEY_02",
                },
            ]
        )
        adapter = gateway_adapter.GatewayAdapterServer(gws, port=0, preheader_keepalive_after_s=0.0)
        adapter.start()
        try:
            multi_turn_req = {
                "messages": [
                    {"role": "system", "content": "Be concise."},
                    {"role": "user", "content": "Check weather"},
                    {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {"id": "call_prev", "type": "function", "function": {"name": "get_weather", "arguments": '{"city":"NYC"}'}}
                        ],
                    },
                    {"role": "tool", "tool_call_id": "call_prev", "content": "Sunny 22C"},
                    {"role": "user", "content": "And Tokyo?"},
                ],
                "tools": [
                    {
                        "type": "function",
                        "function": {
                            "name": "get_weather",
                            "description": "Get weather",
                            "parameters": {"type": "object", "properties": {"city": {"type": "string"}}},
                        },
                    }
                ],
                "max_completion_tokens": 1024,
                "temperature": 0.7,
            }

            # --- openai_responses non-streaming ---
            rt_r = adapter.register_route("resp_gw", "gpt-resp-1", effort="high")
            r_ns = requests.post(f"{rt_r.url}/chat/completions", json={**multi_turn_req, "stream": False}, timeout=5.0)
            self.assertEqual(200, r_ns.status_code)
            j_ns = r_ns.json()
            self.assertEqual("chat.completion", j_ns["object"])
            self.assertEqual("tool_calls", j_ns["choices"][0]["finish_reason"])
            self.assertEqual("plan step", j_ns["choices"][0]["message"]["reasoning_content"])
            self.assertEqual("get_weather", j_ns["choices"][0]["message"]["tool_calls"][0]["function"]["name"])
            self.assertEqual(0, j_ns["choices"][0]["message"]["tool_calls"][0]["index"])
            up_req_r = captured[-1]
            self.assertEqual("/v1/responses", up_req_r["path"])
            self.assertEqual("Be concise.", up_req_r["body"]["instructions"])
            self.assertEqual({"effort": "high"}, up_req_r["body"]["reasoning"])
            self.assertEqual(1024, up_req_r["body"]["max_output_tokens"])
            input_types = [it.get("type") for it in up_req_r["body"]["input"]]
            self.assertIn("function_call", input_types)
            self.assertIn("function_call_output", input_types)

            # --- openai_responses streaming ---
            r_st = requests.post(f"{rt_r.url}/chat/completions", json={**multi_turn_req, "stream": True}, timeout=5.0)
            self.assertEqual(200, r_st.status_code)
            sse_r = r_st.text
            self.assertIn("thinking...", sse_r)
            self.assertIn("Hello ", sse_r)
            self.assertIn('"finish_reason": "tool_calls"', sse_r)
            self.assertIn("data: [DONE]", sse_r)

            # --- openai_responses stream error & 503 ---
            rt_r_err = adapter.register_route("resp_gw", "resp-stream-err")
            r_se = requests.post(f"{rt_r_err.url}/chat/completions", json={"messages": [{"role": "user", "content": "x"}], "stream": True}, timeout=5.0)
            self.assertIn("UPSTREAM_ERROR", r_se.text)
            rt_503 = adapter.register_route("resp_gw", "err-503")
            r_503 = requests.post(f"{rt_503.url}/chat/completions", json={"messages": [{"role": "user", "content": "x"}], "stream": False}, timeout=5.0)
            self.assertEqual(503, r_503.status_code)

            # --- anthropic_messages non-streaming (base_url without /v1) ---
            rt_a = adapter.register_route("anth_gw", "claude-4", effort="high")
            a_ns = requests.post(f"{rt_a.url}/chat/completions", json={**multi_turn_req, "stream": False}, timeout=5.0)
            self.assertEqual(200, a_ns.status_code)
            ja_ns = a_ns.json()
            self.assertEqual("chat.completion", ja_ns["object"])
            self.assertEqual("tool_calls", ja_ns["choices"][0]["finish_reason"])
            self.assertEqual("deep thought", ja_ns["choices"][0]["message"]["reasoning_content"])
            self.assertEqual("run_sql", ja_ns["choices"][0]["message"]["tool_calls"][0]["function"]["name"])
            up_req_a = captured[-1]
            self.assertEqual("/v1/messages", up_req_a["path"])
            self.assertEqual("MOCK_ANTH_KEY_01", up_req_a["headers"].get("x-api-key"))
            self.assertNotIn("authorization", up_req_a["headers"])
            self.assertEqual("2023-06-01", up_req_a["headers"].get("anthropic-version"))
            self.assertEqual({"type": "adaptive"}, up_req_a["body"].get("thinking"))
            self.assertEqual({"effort": "max"}, up_req_a["body"].get("output_config"))
            self.assertNotIn("temperature", up_req_a["body"])  # stripped when thinking enabled!

            # --- anthropic_messages base_url WITH /v1 does NOT duplicate /v1/v1 ---
            rt_a2 = adapter.register_route("anth_v1_gw", "claude-4")
            a2_ns = requests.post(f"{rt_a2.url}/chat/completions", json={"messages": [{"role": "user", "content": "hi"}], "stream": False}, timeout=5.0)
            self.assertEqual(200, a2_ns.status_code)
            self.assertEqual("/v1/messages", captured[-1]["path"])

            # --- anthropic_messages streaming & stream error ---
            a_st = requests.post(f"{rt_a.url}/chat/completions", json={**multi_turn_req, "stream": True}, timeout=5.0)
            self.assertEqual(200, a_st.status_code)
            sse_a = a_st.text
            self.assertIn("step1", sse_a)
            self.assertIn("Hi!", sse_a)
            self.assertIn("toolu_s2", sse_a)
            self.assertIn('"finish_reason": "tool_calls"', sse_a)
            self.assertIn("data: [DONE]", sse_a)

            rt_ae = adapter.register_route("anth_gw", "anth-stream-err")
            a_se = requests.post(f"{rt_ae.url}/chat/completions", json={"messages": [{"role": "user", "content": "x"}], "stream": True}, timeout=5.0)
            self.assertIn("UPSTREAM_ERROR", a_se.text)
        finally:
            adapter.stop()
            upstream.shutdown()
            upstream.server_close()

    def test_w18_c5_proxy_security_boundaries_redirects_crlf_bounds_and_redaction(self):
        """C5: 302 SSRF redirect block, CRLF/backslash rejection, 413/502 size bounds, API key redaction."""
        # 1. Fail-closed normalization rejects backslash/CRLF in base_url & CRLF/NUL in extra_headers
        for bad_url in (
            "https://evil.example.invalid\\@127.0.0.1/v1",
            "https://evil.example.invalid/v1\r\nX-Inject: 1",
            "https://evil.example.invalid/v1\x00",
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for base_url={bad_url!r}"):
                gateway_adapter.parse_gateways_payload([{"id": "badu", "base_url": bad_url}])

        for bad_hdrs in (
            {"X-Test": "val\r\nEvil: 1"},
            {"X-Test\nInject": "ok"},
            {"X-Null": "a\x00b"},
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for extra_headers={bad_hdrs!r}"):
                gateway_adapter.parse_gateways_payload(
                    [{"id": "badh", "base_url": "https://ok.example.invalid/v1", "extra_headers": bad_hdrs}]
                )

        # 2. Loopback trap server (must receive 0 hits) + malicious redirect/oversized/key-echo upstream
        trap_hits: list[str] = []
        secret_key = "MOCK_SUPER_SECRET_KEY_DO_NOT_LEAK_777"

        class _TrapHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                trap_hits.append(self.path)
                self.send_response(200)
                self.end_headers()

            def do_GET(self):
                trap_hits.append(self.path)
                self.send_response(200)
                self.end_headers()

        trap_srv = ThreadingHTTPServer(("127.0.0.1", 0), _TrapHandler)
        trap_port = trap_srv.server_address[1]
        threading.Thread(target=trap_srv.serve_forever, daemon=True).start()

        class _EvilUpstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_POST(self):
                clen = int(self.headers.get("Content-Length") or "0")
                body = json.loads(self.rfile.read(clen).decode("utf-8"))
                model = str(body.get("model") or "")
                if model == "redir-trap":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{trap_port}/stolen")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if model == "redir-imds":
                    imds_host = ".".join(("169", "254", "169", "254"))
                    self.send_response(302)
                    self.send_header("Location", f"http://{imds_host}/latest/meta-data/")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if model == "huge-resp":
                    payload = b"A" * 8192
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)
                    return
                if model == "leak-err":
                    err_raw = json.dumps({"error": {"message": f"bad key {secret_key}"}}).encode("utf-8")
                    self.send_response(401)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_raw)))
                    self.end_headers()
                    self.wfile.write(err_raw)
                    return
                if model == "leak-sse":
                    sse = f'data: {{"error":{{"message":"leaked {secret_key}"}}}}\n\n'.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"{}")

        evil_srv = ThreadingHTTPServer(("127.0.0.1", 0), _EvilUpstream)
        evil_port = evil_srv.server_address[1]
        threading.Thread(target=evil_srv.serve_forever, daemon=True).start()

        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "sec_gw",
                    "base_url": f"http://127.0.0.1:{evil_port}/v1",
                    "dialect": "cpa",
                    "api_key": secret_key,
                }
            ]
        )
        adapter = gateway_adapter.GatewayAdapterServer(
            gws,
            port=0,
            preheader_keepalive_after_s=0.0,
            max_request_body_bytes=2048,
            max_response_body_bytes=4096,
        )
        adapter.start()
        try:
            # 302 redirects MUST NOT be followed
            for m in ("redir-trap", "redir-imds"):
                rt = adapter.register_route("sec_gw", m)
                resp = requests.post(
                    f"{rt.url}/chat/completions",
                    json={"model": m, "messages": [{"role": "user", "content": "hi"}]},
                    timeout=5.0,
                )
                self.assertEqual(502, resp.status_code)
            self.assertEqual([], trap_hits)

            # Oversized request body -> 413
            rt_big_req = adapter.register_route("sec_gw", "ok")
            r_413 = requests.post(
                f"{rt_big_req.url}/chat/completions",
                data=b"{" + b" " * 3000 + b"}",
                headers={"Content-Type": "application/json"},
                timeout=5.0,
            )
            self.assertEqual(413, r_413.status_code)

            # Oversized non-streaming upstream response -> 502
            rt_big_resp = adapter.register_route("sec_gw", "huge-resp")
            r_502 = requests.post(
                f"{rt_big_resp.url}/chat/completions",
                json={"model": "huge-resp", "messages": [{"role": "user", "content": "hi"}]},
                timeout=5.0,
            )
            self.assertEqual(502, r_502.status_code)

            # Error body & SSE error MUST redact plaintext API key
            rt_leak = adapter.register_route("sec_gw", "leak-err")
            r_401 = requests.post(
                f"{rt_leak.url}/chat/completions",
                json={"model": "leak-err", "messages": [{"role": "user", "content": "hi"}]},
                timeout=5.0,
            )
            self.assertEqual(401, r_401.status_code)
            self.assertNotIn(secret_key, r_401.text)
            self.assertIn("[REDACTED]", r_401.text)

            rt_sse_leak = adapter.register_route("sec_gw", "leak-sse")
            r_sse = requests.post(
                f"{rt_sse_leak.url}/chat/completions",
                json={"model": "leak-sse", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                timeout=5.0,
            )
            self.assertNotIn(secret_key, r_sse.text)
            self.assertIn("[REDACTED]", r_sse.text)
        finally:
            adapter.stop()
            evil_srv.shutdown()
            evil_srv.server_close()
            trap_srv.shutdown()
            trap_srv.server_close()

    def test_w18_c8_pi_converter_atomic_0600_nofollow_and_core_public_audit(self):
        """C8: Generic Pi->gateways converter (zero plaintext keys), atomic 0600 nofollow write, core-public audit."""
        pi_models_doc = {
            "providers": {
                "relay-alpha": {
                    "name": "Relay Alpha",
                    "baseUrl": "https://alpha.example.invalid/v1",
                    "api": "openai-completions",
                    "apiKey": "!mock-vault get secret/relay-alpha --field api_key",
                    "headers": {
                        "X-Custom-Client": "agy-test",
                        "Authorization": "Bearer MOCK_SHOULD_BE_STRIPPED",
                    },
                    "models": [
                        {"id": "gpt-chat-1"},
                        {"id": "gpt-resp-1", "api": "openai-responses"},
                        {"id": "claude-sub-1", "api": "anthropic-messages"},
                    ],
                },
                "relay-anth": {
                    "name": "Relay Anthropic",
                    "baseUrl": "https://anth.example.invalid",
                    "api": "anthropic-messages",
                    "apiKey": "MOCK_LITERAL_KEY_NEVER_WRITE",
                    "compat": {
                        "forceAdaptiveThinking": True,
                        "thinkingLevelMap": {"low": None, "high": "max"},
                    },
                    "models": [{"id": "claude-4-sonnet"}],
                },
            }
        }

        gw_doc = gateway_adapter.convert_pi_models_to_gateways_doc(pi_models_doc, static_models_only=True)
        self.assertIn("gateways", gw_doc)
        self.assertEqual(2, len(gw_doc["gateways"]))

        # Verify zero plaintext keys leaked anywhere in output JSON
        dumped = json.dumps(gw_doc)
        self.assertNotIn("MOCK_SHOULD_BE_STRIPPED", dumped)
        self.assertNotIn("MOCK_LITERAL_KEY_NEVER_WRITE", dumped)

        # Round-trip through parse_gateways_payload
        parsed = gateway_adapter.parse_gateways_payload(gw_doc)
        a_cfg = parsed["relay-alpha"]
        self.assertTrue(a_cfg.static_models_only)
        self.assertEqual(["mock-vault", "get", "secret/relay-alpha", "--field", "api_key"], a_cfg.api_key_cmd)
        self.assertEqual("", a_cfg.api_key)
        self.assertEqual("openai_strict", a_cfg.dialect)
        self.assertEqual(
            {"gpt-resp-1": "openai_responses", "claude-sub-1": "anthropic_messages"},
            a_cfg.model_dialects,
        )
        self.assertEqual({"X-Custom-Client": "agy-test"}, a_cfg.extra_headers)

        b_cfg = parsed["relay-anth"]
        self.assertEqual("anthropic_messages", b_cfg.dialect)
        self.assertEqual("", b_cfg.api_key)
        self.assertTrue(b_cfg.force_adaptive_thinking)
        self.assertEqual({"*": {"low": None, "high": "max"}}, b_cfg.thinking_level_map)

        # atomic_write_json_0600_nofollow: 0o600 permissions + anti-symlink rejection
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            out_file = tmp_p / "sub" / "gateways.json"
            gateway_adapter.atomic_write_json_0600_nofollow(out_file, gw_doc)
            self.assertTrue(out_file.is_file())
            mode = os.stat(out_file).st_mode & 0o777
            self.assertEqual(0o600, mode)
            self.assertEqual(gw_doc, json.loads(out_file.read_text(encoding="utf-8")))

            # Symlink target rejected
            real_victim = tmp_p / "victim.json"
            real_victim.write_text('{"victim": true}\n', encoding="utf-8")
            sym_target = tmp_p / "link.json"
            os.symlink(real_victim, sym_target)
            with self.assertRaises(ValueError):
                gateway_adapter.atomic_write_json_0600_nofollow(sym_target, gw_doc)
            self.assertEqual('{"victim": true}\n', real_victim.read_text(encoding="utf-8"))

            # Symlink parent dir rejected
            real_dir = tmp_p / "real_dir"
            real_dir.mkdir()
            sym_dir = tmp_p / "sym_dir"
            os.symlink(real_dir, sym_dir)
            with self.assertRaises(ValueError):
                gateway_adapter.atomic_write_json_0600_nofollow(sym_dir / "gateways.json", gw_doc)

    def test_w18_r2_c8_symlink_dotdot_escape_and_dir_fd_nofollow(self):
        """R2-C8 (Blocker #1): Reject symlink/.. traversal PoC (`base/sym/../pwned.json`) and anchor writes via dir_fd."""
        doc = {"gateways": [{"id": "safe", "base_url": "https://safe.example.invalid/v1"}]}
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            evil_root = tmp_p / "evil"
            evil_sub = evil_root / "sub"
            evil_sub.mkdir(parents=True)
            base_dir = tmp_p / "base"
            base_dir.mkdir()
            sym = base_dir / "sym"
            os.symlink(evil_sub, sym)

            # QA PoC: base/sym -> evil/sub; writing base/sym/../pwned.json MUST raise and never touch evil/pwned.json
            escape_path = base_dir / "sym" / ".." / "pwned.json"
            with self.assertRaises(ValueError):
                gateway_adapter._check_no_symlink_components(escape_path)
            with self.assertRaises(ValueError):
                gateway_adapter.atomic_write_json_0600_nofollow(escape_path, doc)
            self.assertFalse((evil_root / "pwned.json").exists())
            self.assertFalse((base_dir / "pwned.json").exists())

            # Plain '..' traversal without symlink is also rejected
            with self.assertRaises(ValueError):
                gateway_adapter.atomic_write_json_0600_nofollow(base_dir / "sub" / ".." / "out.json", doc)

            # Existing symlink target & symlink parent dir remain rejected
            victim = tmp_p / "victim.json"
            victim.write_text('{"keep": 1}\n', encoding="utf-8")
            link_target = base_dir / "target_link.json"
            os.symlink(victim, link_target)
            with self.assertRaises(ValueError):
                gateway_adapter.atomic_write_json_0600_nofollow(link_target, doc)
            self.assertEqual('{"keep": 1}\n', victim.read_text(encoding="utf-8"))

            with self.assertRaises(ValueError):
                gateway_adapter.atomic_write_json_0600_nofollow(sym / "nested" / "gateways.json", doc)
            self.assertFalse((evil_sub / "nested").exists())

            # Normal nested write succeeds with 0o600 permissions and no leftover temp files
            ok_path = base_dir / "deep" / "dir" / "gateways.json"
            gateway_adapter.atomic_write_json_0600_nofollow(ok_path, doc)
            self.assertTrue(ok_path.is_file())
            self.assertEqual(0o600, os.stat(ok_path).st_mode & 0o777)
            self.assertEqual(doc, json.loads(ok_path.read_text(encoding="utf-8")))
            leftovers = [p for p in ok_path.parent.iterdir() if p.name != ok_path.name]
            self.assertEqual([], leftovers)

    def test_w18_r2_c5_unconditional_key_redaction_http200_sse_nonjson_and_passthrough(self):
        """R2-C5 (Blocker #2): Unconditionally redact api_key on HTTP 200 JSON, non-JSON SSE lines, and GET/POST passthrough."""
        mock_key = "MOCK_R2_SECRET_VALUE_9911_DO_NOT_LEAK"

        class _Leak200Upstream(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                body = json.dumps({"status": "ok", "debug_echo": f"key={mock_key}"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                clen = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(clen)
                if self.path.rstrip("/") != "/v1/chat/completions":
                    body = json.dumps({"object": "list", "echo": f"pt_post={mock_key}"}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                req = json.loads(raw.decode("utf-8"))
                model = str(req.get("model") or "")
                if model == "http200-err-json":
                    body = json.dumps({"error": {"message": f"bad token {mock_key}"}}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if model == "sse-nonjson-leak":
                    sse = (
                        f"data: AuthError invalid key {mock_key}\n\n"
                        "data: [DONE]\n\n"
                    ).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Content-Length", str(len(sse)))
                    self.end_headers()
                    self.wfile.write(sse)
                    return
                body = json.dumps(
                    {
                        "id": "chatcmpl-r2",
                        "object": "chat.completion",
                        "model": model,
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"ok {mock_key}"}, "finish_reason": "stop"}],
                    }
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _Leak200Upstream)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        gws = gateway_adapter.parse_gateways_payload(
            [
                {
                    "id": "redact_gw",
                    "base_url": f"http://127.0.0.1:{port}/v1",
                    "dialect": "openai_strict",
                    "api_key": mock_key,
                }
            ]
        )
        # Test both keepalive disabled (0.0) and enabled (0.5) SSE paths
        for ka_s in (0.0, 0.5):
            adapter = gateway_adapter.GatewayAdapterServer(
                gws,
                port=0,
                preheader_keepalive_after_s=ka_s,
            )
            adapter.start()
            try:
                # 1. Upstream HTTP 200 JSON containing error with secret key
                rt1 = adapter.register_route("redact_gw", "http200-err-json")
                r1 = requests.post(
                    f"{rt1.url}/chat/completions",
                    json={"model": "http200-err-json", "messages": [{"role": "user", "content": "hi"}]},
                    timeout=5.0,
                )
                self.assertEqual(200, r1.status_code)
                self.assertNotIn(mock_key, r1.text)
                self.assertIn("[REDACTED]", r1.text)

                # 2. Upstream SSE non-JSON line (`saw_error=False`) containing secret key
                rt2 = adapter.register_route("redact_gw", "sse-nonjson-leak")
                r2 = requests.post(
                    f"{rt2.url}/chat/completions",
                    json={"model": "sse-nonjson-leak", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    timeout=5.0,
                )
                self.assertEqual(200, r2.status_code)
                self.assertNotIn(mock_key, r2.text)
                self.assertIn("[REDACTED]", r2.text)

                # 3. Upstream HTTP 200 normal completion & JSON->SSE stream conversion
                rt3 = adapter.register_route("redact_gw", "normal-echo")
                r3 = requests.post(
                    f"{rt3.url}/chat/completions",
                    json={"model": "normal-echo", "stream": True, "messages": [{"role": "user", "content": "hi"}]},
                    timeout=5.0,
                )
                self.assertEqual(200, r3.status_code)
                self.assertNotIn(mock_key, r3.text)
                self.assertIn("[REDACTED]", r3.text)

                # 4. HTTP 200 passthrough GET & POST
                r_get = requests.get(f"{rt3.url}/custom/status", timeout=5.0)
                self.assertEqual(200, r_get.status_code)
                self.assertNotIn(mock_key, r_get.text)
                self.assertIn("[REDACTED]", r_get.text)

                r_post = requests.post(
                    f"{rt3.url}/embeddings",
                    json={"model": "embed-1", "input": "hello"},
                    timeout=5.0,
                )
                self.assertEqual(200, r_post.status_code)
                self.assertNotIn(mock_key, r_post.text)
                self.assertIn("[REDACTED]", r_post.text)
            finally:
                adapter.stop()
        srv.shutdown()
        srv.server_close()

    def test_w18_r2_c3_static_models_only_empty_list_zero_io(self):
        """R2-C3 (Blocker #3): static_models_only=True with models=() returns [] with 0 resolve_api_key and 0 HTTP calls."""
        gw = gateway_adapter.GatewayConfig(
            id="empty_static_gw",
            name="Empty Static GW",
            base_url="https://empty-static.example.invalid/v1",
            api_key_cmd=("false",),
            models=(),
            static_models_only=True,
        )
        rt = gateway_adapter.GatewayRuntimeState()
        http_calls = []

        def _fail_http(*args, **kwargs):
            http_calls.append((args, kwargs))
            raise AssertionError("HTTP /models MUST NOT be called when static_models_only=True")

        with mock.patch.object(rt, "resolve_api_key", side_effect=AssertionError("resolve_api_key MUST NOT be called")) as m_key:
            models = rt.list_gateway_models(gw, force_refresh=True, http_get=_fail_http)
            self.assertEqual([], models)
            self.assertEqual(0, m_key.call_count)
            self.assertEqual([], http_calls)


class TestGatewayCacheUsageContract(unittest.TestCase):
    """Prod-Release C1-C8: cache usage semantics and request allowlist regressions."""

    @staticmethod
    def _frames(translator, events):
        frames = []
        for event in events:
            frame = translator.process_line("data: " + json.dumps(event))
            if frame:
                frames.append(frame)
        tail = translator.finalize()
        if tail:
            frames.append(tail)
        text = b"".join(frames).decode("utf-8")
        objects = [json.loads(line[6:]) for line in text.splitlines()
                   if line.startswith("data: {")]
        return text, objects

    @staticmethod
    def _responses_usage():
        return {
            "input_tokens": 100, "output_tokens": 20, "total_tokens": 120,
            "input_tokens_details": {"cached_tokens": 80, "audio_tokens": 0},
            "output_tokens_details": {"reasoning_tokens": 5, "audio_tokens": 0},
        }

    @staticmethod
    def _anthropic_usage():
        return {
            "input_tokens": 10, "cache_read_input_tokens": 80,
            "cache_creation_input_tokens": 10, "output_tokens": 20,
            "cache_creation": {"ephemeral_5m_input_tokens": 6, "ephemeral_1h_input_tokens": 4},
        }

    def test_c1_responses_json_usage_details_and_no_double_count(self):
        response = {"usage": self._responses_usage()}
        before = copy.deepcopy(response)
        usage = gateway_adapter.responses_json_to_openai_chat(response)["usage"]
        self.assertEqual(100, usage["prompt_tokens"])
        self.assertEqual(20, usage["completion_tokens"])
        self.assertEqual(120, usage["total_tokens"])
        self.assertEqual({"cached_tokens": 80, "audio_tokens": 0}, usage["prompt_tokens_details"])
        self.assertEqual({"reasoning_tokens": 5, "audio_tokens": 0}, usage["completion_tokens_details"])
        usage["prompt_tokens_details"]["cached_tokens"] = 0
        self.assertEqual(before, response, "usage details must not alias the upstream payload")

    def test_c2_responses_sse_usage_before_done_once(self):
        event = {"type": "response.completed", "response": {"usage": self._responses_usage()}}
        text, objects = self._frames(gateway_adapter.ResponsesSSETranslator(), [event, event])
        usages = [obj for obj in objects if "usage" in obj]
        self.assertEqual(1, len(usages))
        self.assertEqual([], usages[0]["choices"])
        expected = gateway_adapter.responses_json_to_openai_chat(event["response"])["usage"]
        self.assertEqual(expected, usages[0]["usage"])
        self.assertEqual(1, text.count("data: [DONE]"))
        self.assertLess(text.index('"usage"'), text.index("data: [DONE]"))

    def test_c3_anthropic_json_read_write_and_creation_breakdown(self):
        response = {"usage": self._anthropic_usage()}
        before = copy.deepcopy(response)
        usage = gateway_adapter.anthropic_json_to_openai_chat(response)["usage"]
        self.assertEqual({"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                          "prompt_tokens_details": {"cached_tokens": 80}}, usage)
        self.assertEqual(before, response)
        response["usage"]["cache_read_input_tokens"] = 0
        write_only = gateway_adapter.anthropic_json_to_openai_chat(response)["usage"]
        self.assertEqual(20, write_only["prompt_tokens"])
        self.assertEqual(0, write_only["prompt_tokens_details"]["cached_tokens"])

    def test_c4_anthropic_sse_partial_cumulative_overwrite_and_zero(self):
        initial = self._anthropic_usage()
        initial["output_tokens"] = 2
        events = [
            {"type": "message_start", "message": {"usage": initial}},
            {"type": "message_delta", "usage": {"output_tokens": 9}},
            {"type": "message_delta", "usage": {"output_tokens": 20}},
            {"type": "message_delta", "usage": {"input_tokens": 0, "cache_creation_input_tokens": 20}},
            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
            {"type": "message_stop"}, {"type": "message_stop"},
        ]
        text, objects = self._frames(gateway_adapter.AnthropicSSETranslator(), events)
        usages = [obj for obj in objects if "usage" in obj]
        self.assertEqual(1, len(usages))
        self.assertEqual([], usages[0]["choices"])
        self.assertEqual({"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                          "prompt_tokens_details": {"cached_tokens": 80}}, usages[0]["usage"])
        self.assertEqual(1, text.count("data: [DONE]"))
        self.assertLess(text.index('"usage"'), text.index("data: [DONE]"))
        _, initial_only = self._frames(gateway_adapter.AnthropicSSETranslator(), [events[0], events[-1]])
        self.assertEqual(2, next(o["usage"] for o in initial_only if "usage" in o)["completion_tokens"])
        _, reset = self._frames(gateway_adapter.AnthropicSSETranslator(), [
            events[0], {"type": "message_delta", "usage": {"output_tokens": 0, "cache_read_input_tokens": 0}},
            events[-1],
        ])
        reset_usage = next(o["usage"] for o in reset if "usage" in o)
        self.assertEqual(0, reset_usage["completion_tokens"])
        self.assertEqual(0, reset_usage["prompt_tokens_details"]["cached_tokens"])

    def test_c4_r2_anthropic_terminal_usage_once_for_stop_done_and_eof(self):
        """R2 P1: every successful terminal path preserves usage before DONE once."""
        for terminal in ("message_stop", "done", "eof"):
            for stop_reason, expected_finish in ((None, "stop"), ("end_turn", "stop"),
                                                 ("max_tokens", "length"), ("tool_use", "tool_calls")):
                with self.subTest(terminal=terminal, stop_reason=stop_reason):
                    translator = gateway_adapter.AnthropicSSETranslator()
                    initial = self._anthropic_usage()
                    initial["output_tokens"] = 2
                    frames = [translator.process_line("data: " + json.dumps({
                        "type": "message_start", "message": {"usage": initial},
                    })) or b""]
                    frames.append(translator.process_line("data: " + json.dumps({
                        "type": "message_delta", "delta": {"stop_reason": stop_reason},
                        "usage": {"output_tokens": 20},
                    })) or b"")
                    if terminal == "eof":
                        tail = translator.finalize()
                    else:
                        line = "data: [DONE]" if terminal == "done" else 'data: {"type":"message_stop"}'
                        tail = translator.process_line(line)
                    frames.append(tail or b"")
                    for line in ('data: {"type":"message_stop"}', "data: [DONE]",
                                 'data: {"type":"message_delta","usage":{"output_tokens":999}}'):
                        self.assertIsNone(translator.process_line(line))
                        self.assertIsNone(translator.finalize())
                    text = b"".join(frames).decode("utf-8")
                    objects = [json.loads(line[6:]) for line in text.splitlines()
                               if line.startswith("data: {")]
                    usages = [obj for obj in objects if "usage" in obj]
                    self.assertEqual(1, len(usages))
                    self.assertEqual([], usages[0]["choices"])
                    self.assertEqual({"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                                      "prompt_tokens_details": {"cached_tokens": 80}}, usages[0]["usage"])
                    finishes = [choice["finish_reason"] for obj in objects for choice in obj["choices"]
                                if choice.get("finish_reason") is not None]
                    self.assertEqual([expected_finish], finishes)
                    self.assertEqual(1, text.count("data: [DONE]"))
                    self.assertLess(text.index(f'"finish_reason": "{expected_finish}"'), text.index('"usage"'))
                    self.assertLess(text.index('"usage"'), text.index("data: [DONE]"))

    def test_c4_r2_anthropic_error_never_flushes_usage_or_repeats_done(self):
        for has_usage in (False, True):
            for has_finish in (False, True):
                with self.subTest(has_usage=has_usage, has_finish=has_finish):
                    translator = gateway_adapter.AnthropicSSETranslator()
                    message = {"usage": self._anthropic_usage()} if has_usage else {}
                    frames = [translator.process_line("data: " + json.dumps({
                        "type": "message_start", "message": message,
                    })) or b""]
                    if has_finish:
                        frames.append(translator.process_line('data: {"type":"message_delta",'
                                                              '"delta":{"stop_reason":"end_turn"}}') or b"")
                    error_line = 'data: {"type":"error","error":{"type":"api_error","message":"fixture failure"}}'
                    frames.append(translator.process_line(error_line) or b"")
                    for line in (error_line, 'data: {"type":"message_stop"}', "data: [DONE]",
                                 'data: {"type":"message_delta","usage":{"output_tokens":999}}'):
                        self.assertIsNone(translator.finalize())
                        self.assertIsNone(translator.process_line(line))
                    self.assertIsNone(translator.finalize())
                    text = b"".join(frames).decode("utf-8")
                    self.assertNotIn('"usage"', text)
                    self.assertEqual(1, text.count("data: UPSTREAM_ERROR"))
                    self.assertEqual(1, text.count("data: [DONE]"))
                    self.assertEqual(int(has_finish), text.count('"finish_reason": "stop"'))
                    self.assertLess(text.index("data: UPSTREAM_ERROR"), text.index("data: [DONE]"))

    def test_c4_r2_anthropic_terminal_without_usage_does_not_invent_counts(self):
        for terminal in ("message_stop", "done", "eof"):
            with self.subTest(terminal=terminal):
                translator = gateway_adapter.AnthropicSSETranslator()
                frames = [translator.process_line('data: {"type":"message_start","message":{}}') or b""]
                if terminal == "eof":
                    tail = translator.finalize()
                else:
                    line = "data: [DONE]" if terminal == "done" else 'data: {"type":"message_stop"}'
                    tail = translator.process_line(line)
                frames.append(tail or b"")
                self.assertIsNone(translator.finalize())
                self.assertIsNone(translator.process_line('data: {"type":"message_stop"}'))
                self.assertIsNone(translator.process_line("data: [DONE]"))
                self.assertIsNone(translator.finalize())
                text = b"".join(frames).decode("utf-8")
                self.assertNotIn('"usage"', text)
                self.assertEqual(1, text.count('"finish_reason": "stop"'))
                self.assertEqual(1, text.count("data: [DONE]"))

    def test_c5_responses_zero_missing_aliases_and_malformed_usage(self):
        zero = {"input_tokens": 0, "prompt_tokens": 100, "output_tokens": 0,
                "completion_tokens": 20, "total_tokens": 0,
                "input_tokens_details": {"cached_tokens": 99}}
        out = gateway_adapter.responses_json_to_openai_chat({"usage": zero})["usage"]
        self.assertEqual(0, out["prompt_tokens"])
        self.assertEqual(0, out["completion_tokens"])
        self.assertEqual(0, out["total_tokens"])
        self.assertEqual(0, out["prompt_tokens_details"]["cached_tokens"])
        clamped = gateway_adapter.responses_json_to_openai_chat({"usage": {
            "input_tokens": 100, "input_tokens_details": {"cached_tokens": 150, "audio_tokens": True,
                                                         "bad": "not-a-count", "nested": {"cached_tokens": 1}},
        }})["usage"]
        self.assertEqual({"cached_tokens": 100}, clamped["prompt_tokens_details"])
        self.assertEqual(100, clamped["total_tokens"])
        alias = {"prompt_tokens": 100, "completion_tokens": 20,
                 "prompt_tokens_details": {"cached_tokens": 80},
                 "completion_tokens_details": {"reasoning_tokens": 5}}
        out = gateway_adapter.responses_json_to_openai_chat({"usage": alias})["usage"]
        self.assertEqual(80, out["prompt_tokens_details"]["cached_tokens"])
        self.assertEqual(120, out["total_tokens"])
        for bad in (True, False, -1, "n/a", "-2", 1.5, float("nan"), float("inf"), [], {}, None):
            with self.subTest(bad=repr(bad)):
                raw = {"input_tokens": bad, "output_tokens": bad, "total_tokens": bad,
                       "input_tokens_details": {"cached_tokens": bad, "audio_tokens": bad},
                       "output_tokens_details": {"reasoning_tokens": bad}}
                before = copy.deepcopy(raw)
                result = gateway_adapter.responses_json_to_openai_chat({"usage": raw})["usage"]
                self.assertEqual(0, result["prompt_tokens"])
                self.assertEqual(0, result["completion_tokens"])
                self.assertEqual(0, result["total_tokens"])
                self.assertEqual(0, result.get("prompt_tokens_details", {}).get("cached_tokens", 0))
                _, objects = self._frames(gateway_adapter.ResponsesSSETranslator(), [
                    {"type": "response.completed", "response": {"usage": raw}},
                ])
                self.assertEqual(result, next(o["usage"] for o in objects if "usage" in o))
                self.assertEqual(repr(before), repr(raw))
        _, zero_stream = self._frames(gateway_adapter.ResponsesSSETranslator(), [
            {"type": "response.completed", "response": {"usage": zero}},
        ])
        self.assertEqual(gateway_adapter.responses_json_to_openai_chat({"usage": zero})["usage"],
                         next(o["usage"] for o in zero_stream if "usage" in o))
        self.assertEqual(0, next(o["usage"] for o in zero_stream if "usage" in o)["total_tokens"])
        for bad_details in ([], "invalid", True, None):
            result = gateway_adapter.responses_json_to_openai_chat({
                "usage": {"input_tokens": 100, "output_tokens": 20, "input_tokens_details": bad_details},
            })["usage"]
            self.assertEqual(0, result.get("prompt_tokens_details", {}).get("cached_tokens", 0))
        for absent_usage in (None, [], True, "invalid"):
            self.assertNotIn("usage", gateway_adapter.responses_json_to_openai_chat({"usage": absent_usage}))
        missing = gateway_adapter.responses_json_to_openai_chat({"usage": {}})["usage"]
        self.assertEqual(0, missing.get("prompt_tokens_details", {}).get("cached_tokens", 0))

    def test_c5_anthropic_malformed_counters_and_stream_updates(self):
        for bad in (True, False, -8, "invalid", 2.3, float("nan"), float("inf"), [], {}, None):
            with self.subTest(bad=repr(bad)):
                raw = {k: bad for k in ("input_tokens", "cache_read_input_tokens",
                                       "cache_creation_input_tokens", "output_tokens")}
                result = gateway_adapter.anthropic_json_to_openai_chat({"usage": raw})["usage"]
                self.assertEqual({"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0,
                                  "prompt_tokens_details": {"cached_tokens": 0}}, result)
                _, objs = self._frames(gateway_adapter.AnthropicSSETranslator(), [
                    {"type": "message_start", "message": {"usage": raw}},
                    {"type": "message_delta", "usage": raw}, {"type": "message_stop"},
                ])
                self.assertEqual(result, next(o["usage"] for o in objs if "usage" in o))
        _, objects = self._frames(gateway_adapter.AnthropicSSETranslator(), [
            {"type": "message_start", "message": {"usage": self._anthropic_usage()}},
            {"type": "message_delta", "usage": {}}, {"type": "message_stop"},
        ])
        self.assertEqual(80, next(o["usage"] for o in objects if "usage" in o)["prompt_tokens_details"]["cached_tokens"])
        result = gateway_adapter.anthropic_json_to_openai_chat({"usage": {"input_tokens": 4}})["usage"]
        self.assertEqual(4, result["prompt_tokens"])
        self.assertEqual(0, result["prompt_tokens_details"]["cached_tokens"])

    def test_c6_responses_cache_hint_allowlist_and_no_defaults(self):
        gw = gateway_adapter.GatewayConfig(id="test", name="Test", base_url="https://api.example.invalid/v1")
        raw = {"model": "test", "messages": [], "prompt_cache_key": "fixture-prefix",
               "prompt_cache_retention": "24h", "store": True, "previous_response_id": "resp_private",
               "Authorization": "MOCK_CLIENT_AUTH", "headers": {"X-Gateway-ID": "private"},
               "metadata": {"test": "original"}}
        before = copy.deepcopy(raw)
        result = gateway_adapter.openai_chat_to_responses_request(raw, gw)
        self.assertEqual("fixture-prefix", result["prompt_cache_key"])
        self.assertEqual("24h", result["prompt_cache_retention"])
        for key in ("store", "previous_response_id", "Authorization", "headers"):
            self.assertNotIn(key, result)
        result["metadata"]["test"] = "changed"
        self.assertEqual(before, raw)
        default = gateway_adapter.openai_chat_to_responses_request({"messages": []}, gw)
        self.assertNotIn("prompt_cache_key", default)
        self.assertNotIn("prompt_cache_retention", default)
        for bad in (None, "", " ", False, 42, {}, []):
            result = gateway_adapter.openai_chat_to_responses_request({
                "prompt_cache_key": bad, "prompt_cache_retention": bad,
            }, gw)
            self.assertNotIn("prompt_cache_key", result)
            self.assertNotIn("prompt_cache_retention", result)

    def test_c7_chat_json_sse_and_json_to_sse_preserve_full_usage(self):
        usage = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                 "prompt_tokens_details": {"cached_tokens": 80},
                 "completion_tokens_details": {"reasoning_tokens": 5}}
        completion = {"id": "chatcmpl-fixture", "model": "test", "choices": [
            {"index": 0, "message": {"role": "assistant", "content": "OK"}, "finish_reason": "stop"},
        ], "usage": usage}
        before = copy.deepcopy(completion)
        normalized = gateway_adapter.normalize_completion_json(completion)
        self.assertEqual(usage, normalized["usage"])
        frames = gateway_adapter.json_completion_to_sse_chunks(completion)
        _, objects = self._frames(gateway_adapter.SSEStreamNormalizer(), [
            # _frames expects objects, not wire-format SSE.
            {"id": "chatcmpl-fixture", "choices": [], "usage": usage},
        ])
        self.assertEqual(usage, next(o["usage"] for o in objects if "usage" in o))
        parsed = [json.loads(line[6:]) for line in b"".join(frames).decode().splitlines()
                  if line.startswith("data: {")]
        self.assertEqual(usage, next(o["usage"] for o in parsed if "usage" in o))
        self.assertEqual(before, completion)
        payload = {"stream": True, "stream_options": {"include_usage": True}}
        for dialect, quirks, expected in (("cpa", {}, True), ("openai_strict", {}, False),
                                          ("cpa", {"strip_stream_options": True}, False)):
            gw = gateway_adapter.parse_gateways_payload([
                {"id": "test", "base_url": "https://api.example.invalid/v1", "dialect": dialect},
            ])["test"]
            out = gateway_adapter.transform_chat_request(payload, gw, quirks=quirks)
            self.assertEqual(expected, "stream_options" in out)
            if expected:
                self.assertEqual({"include_usage": True}, out["stream_options"])


class TestGatewayCacheUsageHTTPContract(unittest.TestCase):
    """Offline loopback proof, plus opt-in real agy/transcript pairing (no live auth)."""

    def setUp(self):
        self.captured = []
        captured = self.captured

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def reply(self, status, body, content_type="application/json"):
                data = body if isinstance(body, bytes) else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.reply(200, {"object": "list", "data": [{"id": "c8-mock", "object": "model"}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                captured.append({"path": self.path, "body": body,
                                 "headers": {k.lower(): v for k, v in self.headers.items()}})
                model = body.get("model", "c8-mock")
                for hint in ("prompt_cache_key", "prompt_cache_retention"):
                    if model == "reject-" + hint:
                        self.reply(400, {"error": {"message": "Unsupported parameter: " + hint,
                                                  "param": hint, "type": "invalid_request_error"}})
                        return
                if self.path.endswith("/responses"):
                    response = {"id": "resp_fixture", "model": model, "created_at": 1,
                                "output": [{"type": "message", "role": "assistant", "content": [
                                    {"type": "output_text", "text": "C8_OK"},
                                ]}], "usage": TestGatewayCacheUsageContract._responses_usage()}
                    events = [
                        {"type": "response.created", "response": {"id": "resp_fixture", "model": model}},
                        {"type": "response.output_text.delta", "delta": "C8_OK"},
                        {"type": "response.completed", "response": response},
                    ]
                elif self.path.endswith("/messages"):
                    response = {"id": "msg_fixture", "type": "message", "role": "assistant", "model": model,
                                "content": [{"type": "text", "text": "C8_OK"}], "stop_reason": "end_turn",
                                "usage": TestGatewayCacheUsageContract._anthropic_usage()}
                    initial = dict(response["usage"], output_tokens=0)
                    events = [
                        {"type": "message_start", "message": {"id": "msg_fixture", "model": model, "usage": initial}},
                        {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": "C8_OK"}},
                        {"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 20}},
                        {"type": "message_stop"},
                    ]
                else:
                    usage = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
                             "prompt_tokens_details": {"cached_tokens": 80},
                             "completion_tokens_details": {"reasoning_tokens": 5}}
                    response = {"id": "chatcmpl-fixture", "model": model, "object": "chat.completion", "created": 1,
                                "choices": [{"index": 0, "message": {"role": "assistant", "content": "C8_OK"},
                                             "finish_reason": "stop"}], "usage": usage}
                    frames = gateway_adapter.json_completion_to_sse_chunks(response)
                    if body.get("stream") and model != "json-as-stream":
                        self.reply(200, b"".join(frames), "text/event-stream")
                        return
                    self.reply(200, response)
                    return
                if body.get("stream") and model != "json-as-stream":
                    data = "".join("data: " + json.dumps(e) + "\n\n" for e in events).encode()
                    self.reply(200, data, "text/event-stream")
                else:
                    self.reply(200, response)

        self.upstream = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self._close_upstream)
        gateways = gateway_adapter.parse_gateways_payload([
            {"id": dialect, "base_url": f"http://127.0.0.1:{self.upstream.server_port}/v1",
             "dialect": dialect, "api_key": "MOCK_CACHE_UPSTREAM", "static_models_only": True,
             "models": ["c8-mock"]}
            for dialect in ("openai_responses", "anthropic_messages", "cpa", "openai_strict")
        ])
        self.adapter = gateway_adapter.GatewayAdapterServer(gateways, port=0, preheader_keepalive_after_s=0)
        self.adapter.start()
        self.addCleanup(self.adapter.stop)

    def _close_upstream(self):
        self.upstream.shutdown()
        self.upstream.server_close()
        self.thread.join(timeout=5)

    def _post(self, dialect, stream=False, model="c8-mock", **extra):
        route = self.adapter.register_route(dialect, model)
        return requests.post(route.url + "/chat/completions", json={
            "model": model, "messages": [{"role": "user", "content": "Reply C8_OK"}],
            "stream": stream, "stream_options": {"include_usage": True}, **extra,
        }, headers={"Authorization": "Bearer " + route.local_api_key,
                    "X-Client-Private": "MOCK_CLIENT_ROUTING_HEADER"}, timeout=10)

    def test_c6_cache_hint_field_400_is_explicit_and_single_attempt(self):
        for hint in ("prompt_cache_key", "prompt_cache_retention"):
            with self.subTest(hint=hint):
                before = len(self.captured)
                response = self._post("openai_responses", model="reject-" + hint,
                                      prompt_cache_key="fixture-prefix", prompt_cache_retention="24h",
                                      store=True, previous_response_id="resp_private")
                self.assertEqual(400, response.status_code)
                self.assertIn("Unsupported parameter: " + hint, response.text)
                self.assertEqual(before + 1, len(self.captured), "no retry or parameter deletion")
                request = self.captured[-1]
                self.assertEqual("fixture-prefix", request["body"]["prompt_cache_key"])
                self.assertEqual("24h", request["body"]["prompt_cache_retention"])
                self.assertNotIn("store", request["body"])
                self.assertNotIn("previous_response_id", request["body"])
                self.assertNotIn("x-client-private", request["headers"])
                self.assertEqual("Bearer MOCK_CACHE_UPSTREAM", request["headers"].get("authorization"))

    def test_c7_c8_loopback_usage_all_wire_modes_and_bridge_accounting(self):
        for dialect in ("openai_responses", "anthropic_messages", "cpa", "openai_strict"):
            for stream, model in ((False, "c8-mock"), (True, "c8-mock"), (True, "json-as-stream")):
                with self.subTest(dialect=dialect, stream=stream, model=model):
                    response = self._post(dialect, stream=stream, model=model)
                    self.assertEqual(200, response.status_code, response.text)
                    if stream:
                        objs = [json.loads(line[6:]) for line in response.text.splitlines()
                                if line.startswith("data: {")]
                        usages = [obj for obj in objs if "usage" in obj]
                        self.assertEqual(1, len(usages))
                        self.assertEqual([], usages[0]["choices"])
                        usage = usages[0]["usage"]
                        self.assertEqual(1, response.text.count("data: [DONE]"))
                    else:
                        usage = response.json()["usage"]
                    self.assertEqual(100, usage["prompt_tokens"])
                    self.assertEqual(80, usage["prompt_tokens_details"]["cached_tokens"])
                    self.assertEqual(20, usage["completion_tokens"])
                    self.assertEqual(120, usage["total_tokens"])
                    if dialect != "anthropic_messages":
                        self.assertEqual(5, usage["completion_tokens_details"]["reasoning_tokens"])
                    wire_body = self.captured[-1]["body"]
                    if dialect == "cpa":
                        self.assertEqual({"include_usage": True}, wire_body["stream_options"])
                    elif dialect == "openai_strict":
                        self.assertNotIn("stream_options", wire_body)

    def test_c8_real_agy_transcript_pair_and_bridge_cache_rate(self):
        """AGY_GATEWAY_C8_CLI=1 reruns real CLI offline; no OAuth or production settings required."""
        if os.environ.get("AGY_GATEWAY_C8_CLI") != "1":
            self.skipTest("opt-in real agy CLI loopback pairing")
        agy = shutil.which("agy")
        if not agy:
            self.skipTest("agy binary not installed")
        evidence_root = os.environ.get("AGY_GATEWAY_C8_EVIDENCE_ROOT")
        if evidence_root:
            root = Path(evidence_root)
            root.mkdir(parents=True, exist_ok=True)
        else:
            tmp = tempfile.TemporaryDirectory(prefix="agy-cache-c8-")
            self.addCleanup(tmp.cleanup)
            root = Path(tmp.name)
        for dialect in ("openai_responses", "anthropic_messages"):
            with self.subTest(dialect=dialect):
                run = root / dialect
                run.mkdir(mode=0o700)  # Never reuse another invocation's profile/state.
                home = run / "home"
                work = run / "workspace"
                home.mkdir()
                work.mkdir()
                route = self.adapter.register_route(dialect, "c8-mock")
                env = dict(os.environ)
                env.update({
                    "HOME": str(home), "ANTIGRAVITY_GEMINI_DIR": str(home / ".gemini"),
                    "ANTIGRAVITY_APP_DATA_DIR": "antigravity-c8",
                    "XDG_CONFIG_HOME": str(home / ".config"), "XDG_DATA_HOME": str(home / ".local/share"),
                    "XDG_CACHE_HOME": str(home / ".cache"), "XDG_RUNTIME_DIR": str(home / "runtime"),
                    "SSH_CONNECTION": "127.0.0.1 0 127.0.0.1 0", "AGY_CLI_DISABLE_AUTO_UPDATE": "1",
                    "AGY_INTERNAL_OBSERVER": "1", "AGY_LLM_GATEWAY_URL": route.url,
                    "AGY_LLM_GATEWAY_API_KEY": route.local_api_key, "AGY_LLM_GATEWAY_WIRE_PROTOCOL": "openai",
                    "AGY_LLM_GATEWAY_MODELS": "c8-mock",
                })
                Path(env["XDG_RUNTIME_DIR"]).mkdir(mode=0o700)
                command = [agy, "--settings", json.dumps({"trustedWorkspaces": [str(work)]}),
                           "--model", "c8-mock", "--mode", "plan", "--disable-slash-commands",
                           "--output-format", "stream-json", "--print-timeout", "60s",
                           "--log-file", str(run / "cli.log"), "--print", "Reply C8_OK only. Do not use tools."]
                before_calls = len(self.captured)
                result = subprocess.run(command, cwd=work, env=env, capture_output=True, text=True, timeout=90)
                (run / "stdout.jsonl").write_text(result.stdout)
                (run / "stderr.log").write_text(result.stderr)
                self.assertEqual(0, result.returncode, result.stderr[-1000:])
                self.assertEqual(before_calls + 1, len(self.captured), "one planner request reaches our own mock")
                self.assertTrue(self.captured[-1]["path"].endswith(
                    "/responses" if dialect == "openai_responses" else "/messages"))
                transcripts = list(home.rglob("transcript.jsonl"))
                self.assertTrue(transcripts, "real CLI must create an isolated transcript")
                records = []
                for transcript in transcripts:
                    records.extend(json.loads(line) for line in transcript.read_text().splitlines() if line.strip())
                usage_records = [r for r in records if r.get("type") == "PLANNER_RESPONSE" and r.get("output_tokens")]
                self.assertEqual(1, len(usage_records), "one actual planner call per protocol")
                record = usage_records[0]
                self.assertEqual(20, record["input_tokens"], "CLI must subtract cached input once, not twice")
                self.assertEqual(80, record["cache_read_tokens"])
                self.assertEqual(20, record["output_tokens"])
                transcript = next(t for t in transcripts if '"PLANNER_RESPONSE"' in t.read_text())
                # Use the actual Bridge parser and cache summary, not a reimplemented formula.
                bridge = _load_isolated_bridge(str(run / "bridge"))
                cid = transcript.parents[2].name
                with mock.patch.object(bridge, "BRAIN_ROOT", str(transcript.parents[3])):
                    summary = bridge._summarize_conv_usage(cid, time.time())
                self.assertEqual(80.0, summary["cache_hit_pct"])
                self.assertEqual(20, summary["input_tokens"])
                self.assertEqual(80, summary["cache_read_tokens"])
                receipt = {"dialect": dialect, "transcript": str(transcript), "input_tokens": record["input_tokens"],
                           "cache_read_tokens": record["cache_read_tokens"], "output_tokens": record["output_tokens"],
                           "bridge_cache_hit_pct": summary["cache_hit_pct"]}
                (run / "receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")


if __name__ == "__main__":
    unittest.main()

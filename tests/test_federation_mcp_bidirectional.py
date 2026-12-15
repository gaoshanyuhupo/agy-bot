#!/usr/bin/env python3
"""Prod-Release contract tests (DE1-DE8) for Bidirectional Federation Hub MCP.

Covers:
- DE1: OAuth 2.1 Discovery (RFC 9728 / RFC 8414), 401 WWW-Authenticate, DCR, PKCE S256
- DE2: Human pairing code approval, single-use codes, refresh rotation & family revocation, lifecycle & reload
- DE3: MCP Events (2026-07-28) eligibility guard, URL/host/anti-SSRF policy, Challenge handshake & DNS rebinding
- DE4: Subscription ownership isolation, quota, Standard Webhooks HMAC-SHA256 & secret redaction
- DE5: Off-lock bounded async push dispatcher (threading.Event sync proof, concurrency/queue/retry caps, pull fallback)
- DE6: Bidirectional worker MCP tools (worker_inbox/claim/progress/result) eligibility & self-scoping
- DE7: Shared MCP/REST terminal state machine, batch_done uniqueness & independent group delivery verification
- DE8: Static Bearer, REST, and public export zero-regression compatibility
"""

from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import http.client
import io
import json
import os
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock
from urllib.parse import parse_qsl, quote_plus, urlencode, urlsplit

REPO_ROOT = Path(__file__).resolve().parent.parent
BRIDGE_DIR = REPO_ROOT / "bridge"
SCRIPTS_DIR = REPO_ROOT / "scripts"
for p in (str(REPO_ROOT), str(BRIDGE_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import bot_bus  # noqa: E402
import federation_hub as hub  # noqa: E402
import federation_mcp_events as mcp_events  # noqa: E402
import federation_oauth as oauth  # noqa: E402
import federation_registry as fed  # noqa: E402

if (SCRIPTS_DIR / "export_public.py").is_file():
    import export_public  # noqa: E402
else:
    export_public = None  # type: ignore[assignment]


def _clean_env(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    base = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
    }
    if extra:
        base.update(extra)
    return base


def _make_pkce_pair() -> Tuple[str, str]:
    verifier = "v_" + ("A1b2C3d4E5f6" * 4)
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest())
        .decode("ascii")
        .rstrip("=")
    )
    return verifier, challenge


def _make_whsec(seed: bytes = b"example-webhook-hmac-secret-32b!") -> str:
    return "whsec_" + base64.b64encode(seed).decode("ascii")


_CHATGPT_HOST = "chatgpt" + ".com"
_DEFAULT_OAUTH_REDIRECT_URI = f"https://{_CHATGPT_HOST}/connector/oauth/callback"
_DEFAULT_CHAT_CB_URI = f"https://{_CHATGPT_HOST}/cb"
_MOCK_PUBLIC_IP = ".".join(("93", "184", "216", "34"))


def _fake_public_dns(hostname: str, port: int, **kwargs: Any) -> List[Any]:
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_MOCK_PUBLIC_IP, int(port)))]


class _RunningHub:
    def __init__(self, bus_dir: str, **kwargs: Any):
        self.bus_dir = bus_dir
        self.kwargs = kwargs
        self.server: Optional[hub.FederationHubServer] = None
        self.thread: Optional[threading.Thread] = None

    def __enter__(self) -> "_RunningHub":
        self.server = hub.FederationHubServer(
            host="127.0.0.1",
            port=0,
            bus_dir=self.bus_dir,
            start_dispatcher=False,
            **self.kwargs,
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
        )
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if self.server is not None:
            self.server.close_hub()
        if self.thread is not None:
            self.thread.join(timeout=3.0)

    def raw_request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        body_bytes: Optional[bytes] = None,
        content_type: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        assert self.server is not None
        conn = http.client.HTTPConnection("127.0.0.1", self.server.bound_port, timeout=10.0)
        try:
            hdrs: Dict[str, str] = {"Host": f"127.0.0.1:{self.server.bound_port}"}
            if token is not None:
                hdrs["Authorization"] = f"Bearer {token}"
            if content_type is not None:
                hdrs["Content-Type"] = content_type
            elif body_bytes is not None:
                hdrs["Content-Type"] = "application/json"
            if headers:
                hdrs.update(headers)
            conn.request(method, path, body=body_bytes, headers=hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, raw
        finally:
            conn.close()

    def request_json(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = None,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], Any]:
        raw_b = None if body is None else json.dumps(body).encode("utf-8")
        st, hdrs, raw = self.raw_request(method, path, token=token, body_bytes=raw_b, headers=headers)
        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except Exception:
            parsed = raw.decode("utf-8", errors="replace")
        return st, hdrs, parsed

    def mcp(
        self,
        method: str,
        params: Optional[Dict[str, Any]] = None,
        *,
        token: Optional[str] = None,
        req_id: int = 1,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], Any]:
        payload: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            payload["params"] = params
        return self.request_json("POST", "/hub/mcp", token=token, body=payload, headers=headers)

    def mcp_tool(
        self,
        name: str,
        arguments: Optional[Dict[str, Any]] = None,
        *,
        token: Optional[str] = None,
        req_id: int = 1,
    ) -> Tuple[int, Dict[str, Any]]:
        st, _hdrs, body = self.mcp(
            "tools/call",
            {"name": name, "arguments": arguments or {}},
            token=token,
            req_id=req_id,
        )
        return st, body


def _seed_cluster(bus_dir: str) -> Dict[str, Any]:
    owner = fed.make_owner_auth("owner_root", env=_clean_env())
    fed.register_agent(
        "coord_lead",
        kind="agy_local",
        trust_level="local_admin",
        capabilities={"coordinator_peer": True, "can_dispatch": True, "can_receive": True},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "dot",
        kind="http_a2a",
        transport="pull_worker",
        driver="pull_worker",
        trust_level="remote_untrusted",
        capabilities={"can_receive": True, "can_dispatch": False, "host_server_invoke": False},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "dot_b",
        kind="muse_remote",
        transport="pull_worker",
        driver="pull_worker",
        trust_level="remote_untrusted",
        capabilities={"can_receive": True, "can_dispatch": False, "host_server_invoke": False},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "hark_mcp",
        kind="mcp_inbound_only",
        transport="mcp_inbound",
        driver="mcp_inbound_only",
        trust_level="remote_untrusted",
        capabilities={
            "can_receive": False,
            "can_dispatch": False,
            "host_server_invoke": False,
            "content_pipeline": True,
        },
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "a2a_push_only",
        kind="http_a2a",
        transport="http_push",
        driver="http_a2a",
        endpoint_url="https://agent.example.com/a2a",
        trust_level="remote_untrusted",
        capabilities={"can_receive": True, "can_dispatch": False, "host_server_invoke": False},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.register_agent(
        "pull_no_recv",
        kind="http_a2a",
        transport="pull_worker",
        driver="pull_worker",
        trust_level="remote_untrusted",
        capabilities={"can_receive": False, "can_dispatch": False, "host_server_invoke": False},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    fed.create_team(
        "team-alpha",
        leader_agent_id="coord_lead",
        members=["coord_lead", "dot", "dot_b", "hark_mcp", "a2a_push_only", "pull_no_recv"],
        metadata={"allowed_chats": [-123]},
        owner_auth=owner,
        bus_dir=bus_dir,
        env=_clean_env(),
    )
    tokens = {
        "lead": fed.mint_agent_token("coord_lead", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "dot": fed.mint_agent_token("dot", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "dot_peek": fed.mint_agent_token("dot", scope="peek", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "dot_b": fed.mint_agent_token("dot_b", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "hark": fed.mint_agent_token("hark_mcp", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "local": fed.mint_agent_token("coord_lead", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "a2a": fed.mint_agent_token("a2a_push_only", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
        "no_recv": fed.mint_agent_token("pull_no_recv", owner_auth=owner, bus_dir=bus_dir, env=_clean_env())["token"],
    }
    return {"owner": owner, "tokens": tokens}


def _complete_oauth_flow(
    rh: _RunningHub,
    bus_dir: str,
    agent_id: str,
    owner: fed.OwnerAuth,
    *,
    redirect_uri: str = _DEFAULT_OAUTH_REDIRECT_URI,
    state: str = "st-ok-1",
    host_header: Optional[str] = None,
    scope: str = "mcp:tools mcp:events",
) -> Dict[str, Any]:
    hdrs = {"Host": host_header} if host_header else None
    st_reg, _, reg = rh.request_json(
        "POST",
        "/oauth/register",
        body={
            "client_name": f"client-{agent_id}",
            "redirect_uris": [redirect_uri],
            "token_endpoint_auth_method": "none",
        },
        headers=hdrs,
    )
    assert st_reg == 201, reg
    cid = reg["client_id"]
    verifier, challenge = _make_pkce_pair()
    pairing = oauth.create_pairing_code(agent_id, bus_dir=bus_dir, owner_auth=owner, env=_clean_env())

    form = urlencode(
        {
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": state,
            "scope": scope,
            "pairing_code": pairing["pairing_code"],
        }
    ).encode("utf-8")
    st_auth, ahdrs, _ = rh.raw_request(
        "POST",
        "/oauth/authorize",
        body_bytes=form,
        content_type="application/x-www-form-urlencoded",
        headers=hdrs,
    )
    assert st_auth == 302, (st_auth, ahdrs)
    loc = urlsplit(ahdrs["location"])
    q = dict(parse_qsl(loc.query))
    assert q.get("state") == state
    code = q["code"]

    tok_form = urlencode(
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": redirect_uri,
            "client_id": cid,
            "code_verifier": verifier,
        }
    ).encode("utf-8")
    st_tok, _, tok_raw = rh.raw_request(
        "POST",
        "/oauth/token",
        body_bytes=tok_form,
        content_type="application/x-www-form-urlencoded",
        headers=hdrs,
    )
    assert st_tok == 200, tok_raw
    tok_json = json.loads(tok_raw.decode("utf-8"))
    tok_json["client_id"] = cid
    tok_json["redirect_uri"] = redirect_uri
    tok_json["verifier"] = verifier
    tok_json["challenge"] = challenge
    tok_json["code"] = code
    tok_json["pairing_code"] = pairing["pairing_code"]
    return tok_json


class TestBidirectionalFederationMcp(unittest.TestCase):
    """DE1-DE8 Prod-Release test suite for Bidirectional MCP & OAuth 2.1."""

    def test_de1_oauth_discovery_dcr_and_pkce_integrity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_patch = _clean_env(
                {
                    "AGY_BOT_BUS_DIR": tmp,
                    "AGY_FEDERATION_HUB_PUBLIC_URL": "https://hub.example.com/",
                    "AGY_FEDERATION_HUB_ALLOWED_HOSTS": "hub.example.com",
                }
            )
            with mock.patch.dict(os.environ, env_patch, clear=True):
                seeded = _seed_cluster(tmp)
                with _RunningHub(tmp, allowed_hosts=["hub.example.com"]) as rh:
                    # 1. RFC 9728 & RFC 8414 metadata consistency without trailing-slash drift
                    st1, _, pr1 = rh.request_json("GET", "/.well-known/oauth-protected-resource")
                    st2, _, pr2 = rh.request_json("GET", "/.well-known/oauth-protected-resource/hub/mcp")
                    st3, _, asm = rh.request_json("GET", "/.well-known/oauth-authorization-server")
                    self.assertEqual((200, 200, 200), (st1, st2, st3))
                    self.assertEqual(pr1, pr2)
                    self.assertEqual("https://hub.example.com/hub/mcp", pr1["resource"])
                    self.assertEqual(["https://hub.example.com"], pr1["authorization_servers"])
                    self.assertEqual("https://hub.example.com", asm["issuer"])
                    self.assertEqual("https://hub.example.com/oauth/authorize", asm["authorization_endpoint"])
                    self.assertEqual("https://hub.example.com/oauth/token", asm["token_endpoint"])
                    self.assertEqual("https://hub.example.com/oauth/register", asm["registration_endpoint"])
                    self.assertEqual(["S256"], asm["code_challenge_methods_supported"])

                    # 2. Host + X-Forwarded-Proto fallback derivation when PUBLIC_URL unset
                    with mock.patch.dict(os.environ, {"AGY_FEDERATION_HUB_PUBLIC_URL": ""}, clear=False):
                        st_f, _, pr_f = rh.request_json(
                            "GET",
                            "/.well-known/oauth-protected-resource",
                            headers={"Host": "hub.example.com", "X-Forwarded-Proto": "https"},
                        )
                        self.assertEqual(200, st_f)
                        self.assertEqual("https://hub.example.com/hub/mcp", pr_f["resource"])

                    # 3. Unauthenticated /hub/mcp -> 401 + WWW-Authenticate
                    st_u1, h_u1, _ = rh.mcp("tools/list", token=None)
                    st_u2, h_u2, _ = rh.request_json("GET", "/hub/mcp", token=None)
                    self.assertEqual(401, st_u1)
                    self.assertEqual(401, st_u2)
                    expected_www = 'Bearer resource_metadata="https://hub.example.com/.well-known/oauth-protected-resource"'
                    self.assertEqual(expected_www, h_u1.get("www-authenticate"))
                    self.assertEqual(expected_www, h_u2.get("www-authenticate"))

                    # 4. DCR rejects invalid/non-HTTPS/non-allowlisted/wildcard redirect_uris with zero disk residue
                    bad_dcr_bodies = [
                        {"redirect_uris": []},
                        {"redirect_uris": [f"http://{_CHATGPT_HOST}/cb"]},
                        {"redirect_uris": ["https://evil.example.com/cb"]},
                        {"redirect_uris": ["https://*.openai.com/cb"]},
                        {"redirect_uris": ["https://127.0.0.1/cb"]},
                        {"redirect_uris": [f"https://{_CHATGPT_HOST}/cb#frag"]},
                    ]
                    for bad_body in bad_dcr_bodies:
                        st_b, _, _ = rh.request_json("POST", "/oauth/register", body=bad_body)
                        self.assertGreaterEqual(st_b, 400)
                        self.assertLess(st_b, 500)
                    for bad_env_val in ("*", "*.openai.com", "http://openai.com", ""):
                        with mock.patch.dict(
                            os.environ,
                            {"AGY_FEDERATION_OAUTH_ALLOWED_REDIRECT_HOSTS": bad_env_val},
                            clear=False,
                        ):
                            st_cfg, _, _ = rh.request_json(
                                "POST",
                                "/oauth/register",
                                body={"redirect_uris": [_DEFAULT_CHAT_CB_URI]},
                            )
                            self.assertEqual(403, st_cfg)
                    self.assertFalse(Path(rh.server.oauth.state_path).exists())

                    # 5. Valid DCR + PKCE plain rejection + wrong verifier/binding rejection
                    st_ok, _, reg = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={"redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI]},
                    )
                    self.assertEqual(201, st_ok)
                    cid = reg["client_id"]
                    verifier, challenge = _make_pkce_pair()

                    # Reject plain PKCE
                    st_plain, _, _ = rh.request_json(
                        "GET",
                        "/oauth/authorize?"
                        + urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": verifier,
                                "code_challenge_method": "plain",
                            }
                        ),
                    )
                    self.assertEqual(400, st_plain)

                    # GET /oauth/authorize escapes XSS and enforces strict CSP
                    st_html, h_html, raw_html = rh.raw_request(
                        "GET",
                        "/oauth/authorize?"
                        + urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": challenge,
                                "code_challenge_method": "S256",
                                "state": '<script>alert(1)</script>',
                            }
                        ),
                    )
                    self.assertEqual(200, st_html)
                    self.assertIn("default-src 'none'", h_html.get("content-security-policy", ""))
                    html_txt = raw_html.decode("utf-8")
                    self.assertNotIn("<script>alert(1)</script>", html_txt)
                    self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html_txt)

                    # Issue a code via pairing and test wrong verifier + wrong client/redirect binding
                    pairing = oauth.create_pairing_code(
                        "dot", bus_dir=tmp, owner_auth=seeded["owner"], env=_clean_env()
                    )
                    auth_form = urlencode(
                        {
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": "s1",
                            "pairing_code": pairing["pairing_code"],
                        }
                    ).encode("utf-8")
                    st_302, h_302, _ = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=auth_form,
                        content_type="application/x-www-form-urlencoded",
                    )
                    self.assertEqual(302, st_302)
                    issued_code = dict(parse_qsl(urlsplit(h_302["location"]).query))["code"]

                    # Wrong verifier / wrong client_id / wrong redirect_uri leave 0 families/tokens
                    for bad_tok_req in (
                        {
                            "grant_type": "authorization_code",
                            "code": issued_code,
                            "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                            "client_id": cid,
                            "code_verifier": "wrong_" + ("X" * 44),
                        },
                        {
                            "grant_type": "authorization_code",
                            "code": issued_code,
                            "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                            "client_id": "cli_other",
                            "code_verifier": verifier,
                        },
                        {
                            "grant_type": "authorization_code",
                            "code": issued_code,
                            "redirect_uri": f"https://{_CHATGPT_HOST}/other",
                            "client_id": cid,
                            "code_verifier": verifier,
                        },
                    ):
                        st_fail, _, _ = rh.raw_request(
                            "POST",
                            "/oauth/token",
                            body_bytes=urlencode(bad_tok_req).encode("utf-8"),
                            content_type="application/x-www-form-urlencoded",
                        )
                        self.assertIn(st_fail, (400, 401))
                    state_disk = json.loads(Path(rh.server.oauth.state_path).read_text())
                    self.assertEqual({}, state_disk["families"])
                    self.assertEqual({}, state_disk["access_tokens"])
                    self.assertEqual({}, state_disk["refresh_tokens"])

                    # 6. Full positive OAuth 2.1 flow
                    tok = _complete_oauth_flow(rh, tmp, "dot", seeded["owner"])
                    st_mcp, _, body_mcp = rh.mcp("tools/list", token=tok["access_token"])
                    self.assertEqual(200, st_mcp, body_mcp)
                    tool_names = [t["name"] for t in body_mcp["result"]["tools"]]
                    self.assertIn("worker_inbox", tool_names)

    def test_de2_human_pairing_one_time_rotation_reuse_revocation_and_reload(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            with _RunningHub(tmp) as rh:
                # 1. Missing/invalid pairing code cannot mint auth code
                _, _, reg = rh.request_json(
                    "POST",
                    "/oauth/register",
                    body={"redirect_uris": [_DEFAULT_CHAT_CB_URI]},
                )
                cid = reg["client_id"]
                verifier, challenge = _make_pkce_pair()
                st_no_pair, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/authorize",
                    body_bytes=urlencode(
                        {
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": _DEFAULT_CHAT_CB_URI,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "pairing_code": "agy_pair_invalid",
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(403, st_no_pair)

                # 2. Complete OAuth flow -> pairing code and auth code are strictly single-use
                tok_a = _complete_oauth_flow(rh, tmp, "dot", seeded["owner"])
                tok_b = _complete_oauth_flow(rh, tmp, "dot_b", seeded["owner"])

                # Replay pairing code
                st_pair_reuse, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/authorize",
                    body_bytes=urlencode(
                        {
                            "response_type": "code",
                            "client_id": tok_a["client_id"],
                            "redirect_uri": tok_a["redirect_uri"],
                            "code_challenge": tok_a["challenge"],
                            "code_challenge_method": "S256",
                            "pairing_code": tok_a["pairing_code"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(403, st_pair_reuse)

                # Replay auth code
                st_code_reuse, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "authorization_code",
                            "code": tok_a["code"],
                            "redirect_uri": tok_a["redirect_uri"],
                            "client_id": tok_a["client_id"],
                            "code_verifier": tok_a["verifier"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(400, st_code_reuse)

                # 3. Refresh token rotation & reuse detection revoking entire family
                st_rot, _, rot_raw = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": tok_a["refresh_token"],
                            "client_id": tok_a["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(200, st_rot)
                rot = json.loads(rot_raw.decode("utf-8"))
                self.assertNotEqual(tok_a["refresh_token"], rot["refresh_token"])
                self.assertNotEqual(tok_a["access_token"], rot["access_token"])

                # New access token works before reuse attack
                self.assertEqual(200, rh.mcp("tools/list", token=rot["access_token"])[0])

                # Replay OLD refresh_token -> revokes ENTIRE family_id
                st_reuse, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": tok_a["refresh_token"],
                            "client_id": tok_a["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(400, st_reuse)

                # Both rotated access_token AND rotated refresh_token are now invalidated!
                self.assertEqual(401, rh.mcp("tools/list", token=rot["access_token"])[0])
                st_new_rt_dead, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": rot["refresh_token"],
                            "client_id": tok_a["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(400, st_new_rt_dead)

                # 4. Agent lifecycle revocation immediately kills access & refresh without affecting dot_b
                tok_a2 = _complete_oauth_flow(rh, tmp, "dot", seeded["owner"])
                self.assertEqual(200, rh.mcp("tools/list", token=tok_a2["access_token"])[0])
                fed.revoke_agent("dot", owner_auth=seeded["owner"], bus_dir=tmp, env=_clean_env())

                self.assertEqual(401, rh.mcp("tools/list", token=tok_a2["access_token"])[0])
                st_rev_ref, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": tok_a2["refresh_token"],
                            "client_id": tok_a2["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(401, st_rev_ref)

                # Independent agent dot_b remains 100% functional
                self.assertEqual(200, rh.mcp("tools/list", token=tok_b["access_token"])[0])

                # 5. State file permissions 0600 and zero plaintext secrets stored
                st_path = Path(rh.server.oauth.state_path)
                self.assertEqual(0o600, stat.S_IMODE(st_path.stat().st_mode))
                raw_disk = st_path.read_text(encoding="utf-8")
                for secret_val in (
                    tok_a["pairing_code"],
                    tok_a["code"],
                    tok_a["access_token"],
                    tok_a["refresh_token"],
                    rot["access_token"],
                    rot["refresh_token"],
                    tok_b["access_token"],
                    tok_b["refresh_token"],
                ):
                    self.assertNotIn(secret_val, raw_disk)

            # 6. Reload persistence: consumed/revoked tokens do NOT revive in a fresh hub instance
            with _RunningHub(tmp) as rh2:
                self.assertEqual(401, rh2.mcp("tools/list", token=tok_a2["access_token"])[0])
                self.assertEqual(401, rh2.mcp("tools/list", token=rot["access_token"])[0])
                self.assertEqual(200, rh2.mcp("tools/list", token=tok_b["access_token"])[0])

    def test_de2_dcr_active_client_eviction_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ), mock.patch.object(oauth, "_MAX_CLIENTS", 3):
            seeded = _seed_cluster(tmp)
            with _RunningHub(tmp) as rh:
                # 1. Active paired client completes full flow (holds active family)
                tok_active = _complete_oauth_flow(rh, tmp, "dot", seeded["owner"])

                # Flood 5 idle DCR registrations -> only idle clients are evicted; active client survives
                for i in range(5):
                    st_flood, _, reg_flood = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={
                            "client_name": f"idle-flood-{i}",
                            "redirect_uris": [_DEFAULT_CHAT_CB_URI],
                        },
                    )
                    self.assertEqual(201, st_flood, reg_flood)

                state_disk = json.loads(Path(rh.server.oauth.state_path).read_text(encoding="utf-8"))
                self.assertLessEqual(len(state_disk["clients"]), 3)
                self.assertIn(tok_active["client_id"], state_disk["clients"])

                # Active client still rotates refresh_token and accesses MCP cleanly
                st_rot, _, rot_raw = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": tok_active["refresh_token"],
                            "client_id": tok_active["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(200, st_rot, rot_raw)
                rot_tok = json.loads(rot_raw.decode("utf-8"))
                self.assertEqual(200, rh.mcp("tools/list", token=rot_tok["access_token"])[0])

                # 2. Fill remaining 2 slots with active clients (1 active family + 1 unconsumed unexpired auth_code)
                tok_active2 = _complete_oauth_flow(rh, tmp, "dot_b", seeded["owner"])

                st_c3, _, reg_c3 = rh.request_json(
                    "POST",
                    "/oauth/register",
                    body={"client_name": "pending-auth-code", "redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI]},
                )
                self.assertEqual(201, st_c3, reg_c3)
                c3_id = reg_c3["client_id"]
                c3_ver, c3_chal = _make_pkce_pair()
                c3_pair = oauth.create_pairing_code("dot", bus_dir=tmp, owner_auth=seeded["owner"], env=_clean_env())
                st_c3_auth, h_c3_auth, _ = rh.raw_request(
                    "POST",
                    "/oauth/authorize",
                    body_bytes=urlencode(
                        {
                            "response_type": "code",
                            "client_id": c3_id,
                            "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                            "code_challenge": c3_chal,
                            "code_challenge_method": "S256",
                            "state": "c3-pending",
                            "pairing_code": c3_pair["pairing_code"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(302, st_c3_auth)
                c3_code = dict(parse_qsl(urlsplit(h_c3_auth["location"]).query))["code"]

                # All 3 slots now occupied by protected active clients -> new DCR fails closed with 429
                st_full, _, err_full = rh.request_json(
                    "POST",
                    "/oauth/register",
                    body={"client_name": "overflow-attacker", "redirect_uris": [_DEFAULT_CHAT_CB_URI]},
                )
                self.assertEqual(429, st_full, err_full)
                self.assertEqual("too_many_clients", err_full.get("error"))

                # Zero active clients were evicted: refresh_token & pending auth_code exchange both succeed
                st_rot2, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": rot_tok["refresh_token"],
                            "client_id": tok_active["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(200, st_rot2)
                st_rot_b, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "refresh_token",
                            "refresh_token": tok_active2["refresh_token"],
                            "client_id": tok_active2["client_id"],
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(200, st_rot_b)
                st_c3_tok, _, _ = rh.raw_request(
                    "POST",
                    "/oauth/token",
                    body_bytes=urlencode(
                        {
                            "grant_type": "authorization_code",
                            "code": c3_code,
                            "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                            "client_id": c3_id,
                            "code_verifier": c3_ver,
                        }
                    ).encode("utf-8"),
                    content_type="application/x-www-form-urlencoded",
                )
                self.assertEqual(200, st_c3_tok)

    def test_de2_revoke_agent_tokens_owner_auth_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            with _RunningHub(tmp) as rh:
                tok_dot = _complete_oauth_flow(rh, tmp, "dot", seeded["owner"])
                tok_b = _complete_oauth_flow(rh, tmp, "dot_b", seeded["owner"])
                mgr = oauth.OAuthManager(bus_dir=tmp, env=_clean_env())

                # Tainted / non-owner callers fail closed with PermissionError and leave tokens intact
                for bad_env in (
                    _clean_env({"AGY_UNTRUSTED_SESSION": "1"}),
                    _clean_env({"AGY_MEMORY_READONLY": "1"}),
                    _clean_env({"AGY_RBAC_ROLE": "readonly"}),
                    _clean_env({"AGY_BOT_BUS_ROLE": "worker"}),
                ):
                    with self.assertRaises(PermissionError):
                        mgr.revoke_agent_tokens("dot", env=bad_env)

                with self.assertRaises(PermissionError):
                    mgr.revoke_agent_tokens(
                        "dot",
                        owner_auth={"actor_id": "dot", "is_owner": False, "role": "worker"},
                        env=_clean_env(),
                    )
                self.assertEqual(200, rh.mcp("tools/list", token=tok_dot["access_token"])[0])

                # Authorized owner_auth revokes all token families for dot without touching dot_b
                revoked_cnt = mgr.revoke_agent_tokens("dot", owner_auth=seeded["owner"], env=_clean_env())
                self.assertGreaterEqual(revoked_cnt, 1)
                self.assertEqual(401, rh.mcp("tools/list", token=tok_dot["access_token"])[0])
                self.assertEqual(200, rh.mcp("tools/list", token=tok_b["access_token"])[0])

                # CLI main() passes owner_auth cleanly
                rc = oauth.main(["--bus-dir", tmp, "revoke-agent", "--agent", "dot_b"])
                self.assertEqual(0, rc)
                self.assertEqual(401, rh.mcp("tools/list", token=tok_b["access_token"])[0])

    def test_de3_mcp_events_eligibility_ssrf_and_challenge(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            # Also create a legacy pull_worker missing capabilities.can_receive explicitly
            fed.register_agent(
                "legacy_pull",
                kind="http_a2a",
                transport="pull_worker",
                driver="pull_worker",
                trust_level="remote_untrusted",
                owner_auth=seeded["owner"],
                bus_dir=tmp,
                env=_clean_env(),
            )
            with fed._registry_lock(tmp, shared=False):
                reg_data = fed._load_agents_unlocked(tmp)
                reg_data["agents"]["legacy_pull"]["capabilities"].pop("can_receive", None)
                fed._atomic_write_json(fed.agents_file_path(tmp), reg_data)
            tok_legacy = fed.mint_agent_token(
                "legacy_pull", owner_auth=seeded["owner"], bus_dir=tmp, env=_clean_env()
            )["token"]

            dns_state = {"ips": [_MOCK_PUBLIC_IP], "raise": False}
            challenge_mode = {"status": 200, "tamper": False, "raise": False, "calls": []}

            def dns_fn(host: str, port: int, **kwargs: Any):
                if dns_state["raise"]:
                    raise socket.gaierror("simulated dns failure")
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, int(port))) for ip in dns_state["ips"]]

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                challenge_mode["calls"].append({"url": url, "hdrs": dict(hdrs), "payload": payload})
                if challenge_mode["raise"]:
                    raise TimeoutError("simulated timeout")
                if challenge_mode["status"] != 200:
                    return challenge_mode["status"], b"{}"
                if payload.get("type") == "verification":
                    echo = "wrong-challenge" if challenge_mode["tamper"] else payload["challenge"]
                    return 200, json.dumps({"challenge": echo}).encode("utf-8")
                return 200, b'{"ok":true}'

            with _RunningHub(
                tmp,
                mcp_events_dns_resolver=dns_fn,
                mcp_events_http_post_fn=http_post,
            ) as rh:
                tok_dot = seeded["tokens"]["dot"]

                # 1. initialize advertises tools.listChanged=True and events
                st_init, _, init_res = rh.mcp("initialize", {"protocolVersion": "2024-11-05"}, token=tok_dot)
                self.assertEqual(200, st_init)
                caps = init_res["result"]["capabilities"]
                self.assertTrue(caps["tools"]["listChanged"])
                self.assertIn("events", caps)

                # 2. Non-eligible nodes rejected on events/*
                for bad_tok in (
                    seeded["tokens"]["hark"],
                    seeded["tokens"]["local"],
                    seeded["tokens"]["a2a"],
                    seeded["tokens"]["no_recv"],
                    tok_legacy,
                    seeded["tokens"]["dot_peek"],
                ):
                    st_el, _, _ = rh.mcp("events/list", {}, token=bad_tok)
                    self.assertIn(st_el, (401, 403))

                # 3. Eligible dot lists events
                st_l, _, ev_list = rh.mcp("events/list", {}, token=tok_dot)
                self.assertEqual(200, st_l)
                ev_names = {e["name"] for e in ev_list["result"]["events"]}
                self.assertEqual({mcp_events.EVENT_JOB_ASSIGNED, mcp_events.EVENT_JOB_CANCELLED}, ev_names)

                sec = _make_whsec()
                # 4. Reject bad URLs / hosts / misconfig / non-public IPs / redirects / bad challenge
                bad_urls = [
                    "http://api.openai.com/hook",
                    "https://evil.example.com/hook",
                    "https://127.0.0.1/hook",
                    "https://[::1]/hook",
                    "https://api.openai.com/hook#frag",
                ]
                for bu in bad_urls:
                    st_bu, _, _ = rh.mcp(
                        "events/subscribe",
                        {"name": mcp_events.EVENT_JOB_ASSIGNED, "delivery": {"mode": "webhook", "url": bu, "secret": sec}},
                        token=tok_dot,
                    )
                    self.assertGreaterEqual(st_bu, 400)

                with mock.patch.dict(
                    os.environ, {"AGY_FEDERATION_MCP_EVENTS_ALLOWED_HOSTS": "*"}, clear=False
                ):
                    st_wc, _, _ = rh.mcp(
                        "events/subscribe",
                        {
                            "name": mcp_events.EVENT_JOB_ASSIGNED,
                            "delivery": {"mode": "webhook", "url": "https://api.openai.com/hook", "secret": sec},
                        },
                        token=tok_dot,
                    )
                    self.assertEqual(403, st_wc)

                ssrf_ips = (
                    "127.0.0.1",
                    ".".join(("10", "0", "0", "5")),
                    ".".join(("172", "16", "0", "1")),
                    ".".join(("192", "168", "1", "1")),
                    ".".join(("169", "254", "169", "254")),
                    ".".join(("100", "64", "0", "1")),
                    "::1",
                    ":".join(("fc00", "", "1")),
                    ":".join(("fe80", "", "1")),
                    "::ffff:127.0.0.1",
                )
                for bad_ip in ssrf_ips:
                    dns_state["ips"] = [bad_ip]
                    st_ip, _, _ = rh.mcp(
                        "events/subscribe",
                        {
                            "name": mcp_events.EVENT_JOB_ASSIGNED,
                            "delivery": {"mode": "webhook", "url": "https://api.openai.com/hook", "secret": sec},
                        },
                        token=tok_dot,
                    )
                    self.assertEqual(403, st_ip, f"Expected SSRF block for {bad_ip}")

                dns_state["ips"] = [_MOCK_PUBLIC_IP]
                dns_state["raise"] = True
                self.assertEqual(
                    400,
                    rh.mcp(
                        "events/subscribe",
                        {
                            "name": mcp_events.EVENT_JOB_ASSIGNED,
                            "delivery": {"mode": "webhook", "url": "https://api.openai.com/hook", "secret": sec},
                        },
                        token=tok_dot,
                    )[0],
                )
                dns_state["raise"] = False

                # Challenge redirect / tamper / timeout -> NOT persisted
                for c_cfg in (
                    {"status": 302, "tamper": False, "raise": False},
                    {"status": 200, "tamper": True, "raise": False},
                    {"status": 200, "tamper": False, "raise": True},
                ):
                    challenge_mode.update(c_cfg)
                    st_c, _, _ = rh.mcp(
                        "events/subscribe",
                        {
                            "name": mcp_events.EVENT_JOB_ASSIGNED,
                            "delivery": {"mode": "webhook", "url": "https://api.openai.com/hook", "secret": sec},
                        },
                        token=tok_dot,
                    )
                    self.assertEqual(400, st_c)
                self.assertFalse(Path(rh.server.mcp_events.subscriptions_path).exists())

                # 5. Valid subscribe succeeds
                challenge_mode.update({"status": 200, "tamper": False, "raise": False})
                st_sub, _, sub_res = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "url": "https://api.openai.com/hook", "secret": sec},
                    },
                    token=tok_dot,
                )
                self.assertEqual(200, st_sub, sub_res)
                sub_id = sub_res["result"]["subscription"]["subscription_id"]

                # 6. Pre-delivery DNS rebinding & revocation checks
                calls_before = len(challenge_mode["calls"])
                dns_state["ips"] = ["127.0.0.1"]  # Rebound to loopback!
                rh.server.mcp_events.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "job-rebind"})
                deadline = time.monotonic() + 2.0
                while rh.server.mcp_events.snapshot_metrics()["skipped_ssrf"] < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertGreaterEqual(rh.server.mcp_events.snapshot_metrics()["skipped_ssrf"], 1)
                self.assertEqual(calls_before, len(challenge_mode["calls"]))

                dns_state["ips"] = [_MOCK_PUBLIC_IP]
                fed.revoke_agent("dot", owner_auth=seeded["owner"], bus_dir=tmp, env=_clean_env())
                rh.server.mcp_events.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "job-revoked"})
                deadline = time.monotonic() + 2.0
                while rh.server.mcp_events.snapshot_metrics()["skipped_revoked"] < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertGreaterEqual(rh.server.mcp_events.snapshot_metrics()["skipped_revoked"], 1)
                self.assertEqual(calls_before, len(challenge_mode["calls"]))
                self.assertTrue(sub_id.startswith("sub_"))

    def test_de4_subscription_isolation_standard_webhooks_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            captured: List[Dict[str, Any]] = []

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                captured.append({"hdrs": dict(hdrs), "raw_body": body, "payload": payload})
                if payload.get("type") == "verification":
                    return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
                return 200, b'{"ok":true}'

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                max_subscriptions_per_agent=2,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                ev_mgr.audit = rh.server.audit
                sec_a = _make_whsec(b"alpha-secret-material-for-de4-01")
                sec_b = _make_whsec(b"bravo-secret-material-for-de4-02")

                st_a1, _, res_a1 = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "url": "https://api.openai.com/a1", "secret": sec_a},
                    },
                    token=seeded["tokens"]["dot"],
                )
                st_a2, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_CANCELLED,
                        "delivery": {"mode": "webhook", "url": "https://api.openai.com/a2", "secret": sec_a},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual((200, 200), (st_a1, st_a2))
                # Quota exceeded
                st_a3, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "url": "https://api.openai.com/a3", "secret": sec_a},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(429, st_a3)

                st_b1, _, res_b1 = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "url": f"https://{_CHATGPT_HOST}/b1", "secret": sec_b},
                    },
                    token=seeded["tokens"]["dot_b"],
                )
                self.assertEqual(200, st_b1)
                sub_b_id = res_b1["result"]["subscription"]["subscription_id"]

                # Cross-agent list & unsubscribe isolation
                _, _, list_a = rh.mcp("events/list", {}, token=seeded["tokens"]["dot"])
                self.assertEqual(2, len(list_a["result"]["subscriptions"]))
                self.assertNotIn(sub_b_id, json.dumps(list_a))
                st_unsub_x, _, _ = rh.mcp(
                    "events/unsubscribe",
                    {"subscription_id": sub_b_id},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(403, st_unsub_x)
                _, _, list_b = rh.mcp("events/list", {}, token=seeded["tokens"]["dot_b"])
                self.assertEqual([sub_b_id], [s["subscription_id"] for s in list_b["result"]["subscriptions"]])

                # Standard Webhooks verification & tamper detection
                ev_mgr.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "job-sw-1"})
                deadline = time.monotonic() + 3.0
                while ev_mgr.snapshot_metrics()["delivered"] < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(1, ev_mgr.snapshot_metrics()["delivered"])
                delivery = [c for c in captured if c["payload"].get("event") == mcp_events.EVENT_JOB_ASSIGNED][-1]
                hdrs = delivery["hdrs"]
                for req_hdr in ("webhook-id", "webhook-timestamp", "webhook-signature", "x-mcp-subscription-id"):
                    self.assertIn(req_hdr, {k.lower() for k in hdrs})
                self.assertTrue(hdrs["webhook-signature"].startswith("v1,"))
                self.assertTrue(mcp_events.verify_standard_webhook(sec_a, hdrs, delivery["raw_body"]))
                self.assertFalse(mcp_events.verify_standard_webhook(sec_a, hdrs, delivery["raw_body"] + b" "))
                tampered_hdrs = dict(hdrs)
                tampered_hdrs["webhook-signature"] = "v1,AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                self.assertFalse(mcp_events.verify_standard_webhook(sec_a, tampered_hdrs, delivery["raw_body"]))

                # 0600 subscription file & zero secret leakage in responses & audit log
                sub_file = Path(ev_mgr.subscriptions_path)
                self.assertEqual(0o600, stat.S_IMODE(sub_file.stat().st_mode))
                audit_text = Path(rh.server.audit.log_path).read_text(encoding="utf-8")
                for blob in (json.dumps(res_a1), json.dumps(list_a), audit_text):
                    self.assertNotIn(sec_a, blob)
                    self.assertNotIn(sec_b, blob)

    def test_de5_off_lock_async_push_bounded_and_resilient(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            sender_entered = threading.Event()
            release_sender = threading.Event()

            def blocking_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                if payload.get("type") == "verification":
                    return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
                sender_entered.set()
                release_sender.wait(timeout=5.0)
                return 502, b"upstream down"

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                max_queue=4,
                max_workers=2,
                max_retries=2,
                retry_base_delay_sec=0.0,
                dns_resolver=_fake_public_dns,
                http_post_fn=blocking_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                sec = _make_whsec()
                st_sub, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "url": "https://api.openai.com/hook", "secret": sec},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_sub)

                # Dispatch via MCP while webhook sender is blocked on release_sender
                st_d, body_d = rh.mcp_tool(
                    "team_dispatch",
                    {"bot": "dot", "prompt": "run async task", "team_id": "team-alpha"},
                    token=seeded["tokens"]["lead"],
                )
                self.assertEqual(200, st_d, body_d)
                jid = body_d["result"]["structuredContent"]["jobs"][0]["job_id"]

                # Confirm delivery worker entered and is blocked, yet dispatch already returned and other ops work!
                self.assertTrue(sender_entered.wait(timeout=3.0))
                self.assertFalse(release_sender.is_set())
                st_inb, inb = rh.mcp_tool("worker_inbox", {}, token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_inb)
                self.assertEqual([jid], [j["job_id"] for j in inb["result"]["structuredContent"]["jobs"]])
                self.assertEqual(200, rh.mcp_tool("team_roster", {}, token=seeded["tokens"]["lead"])[0])

                # Release sender so retries run (max_retries=2 -> fails after 3 attempts)
                release_sender.set()
                deadline = time.monotonic() + 3.0
                while ev_mgr.snapshot_metrics()["failed"] < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                m = ev_mgr.snapshot_metrics()
                self.assertEqual(1, m["failed"])
                self.assertEqual(2, m["retried"])
                self.assertLessEqual(m["max_concurrent_observed"], 2)

                # Job was NOT revoked by webhook failure: worker claims & completes it normally
                st_c, res_c = rh.mcp_tool("worker_claim", {"job_id": jid}, token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_c, res_c)
                st_r, res_r = rh.mcp_tool(
                    "worker_result",
                    {"job_id": jid, "status": "done", "result": "completed despite webhook 502"},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_r, res_r)
                self.assertTrue(res_r["result"]["structuredContent"]["bus_synced"])

                # Bounded queue overflow check (max_queue=4, max_workers=2)
                ev_mgr2_entered = threading.Event()
                ev_mgr2_release = threading.Event()

                def post2(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                    p = json.loads(body.decode("utf-8"))
                    if p.get("type") == "verification":
                        return 200, json.dumps({"challenge": p["challenge"]}).encode("utf-8")
                    ev_mgr2_entered.set()
                    ev_mgr2_release.wait(timeout=5.0)
                    return 200, b"{}"

                ev_mgr2 = mcp_events.McpEventsManager(
                    bus_dir=tmp,
                    max_queue=3,
                    max_workers=2,
                    max_retries=0,
                    dns_resolver=_fake_public_dns,
                    http_post_fn=post2,
                )
                try:
                    for i in range(15):
                        ev_mgr2.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": f"j-{i}"})
                    self.assertTrue(ev_mgr2_entered.wait(timeout=2.0))
                    m2 = ev_mgr2.snapshot_metrics()
                    self.assertGreater(m2["dropped_full"], 0)
                    self.assertLessEqual(m2["max_concurrent_observed"], 2)
                finally:
                    ev_mgr2_release.set()
                    ev_mgr2.stop()

    def test_de6_worker_tool_eligibility_and_self_scoping(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            q = fed.PullWorkerQueue(tmp)
            j_dot = q.enqueue("dot", "task for dot", team_id="team-alpha", owner_auth=seeded["owner"])["job_id"]
            j_b = q.enqueue("dot_b", "task for dot_b", team_id="team-alpha", owner_auth=seeded["owner"])["job_id"]

            with _RunningHub(tmp) as rh:
                # 1. hark_mcp baseline tools preserved identically (zero worker_* tools)
                st_h, _, body_h = rh.mcp("tools/list", token=seeded["tokens"]["hark"])
                self.assertEqual(200, st_h)
                hark_tools = [t["name"] for t in body_h["result"]["tools"]]
                self.assertEqual(
                    [
                        "team_roster",
                        "team_list",
                        "group_say",
                        "pipeline_list",
                        "pipeline_get",
                        "pipeline_claim",
                        "pipeline_submit_plan",
                        "pipeline_artifact",
                    ],
                    hark_tools,
                )

                # 2. Eligible dot gets 4 worker_* tools and ZERO orchestration/host tools
                st_d, _, body_d = rh.mcp("tools/list", token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_d)
                dot_tools = [t["name"] for t in body_d["result"]["tools"]]
                self.assertEqual(
                    ["team_roster", "team_list", "group_say", "worker_inbox", "worker_claim", "worker_progress", "worker_result"],
                    dot_tools,
                )

                # 3. Non-eligible nodes rejected on worker_* calls with 0 state mutation
                for bad_tok in (
                    seeded["tokens"]["hark"],
                    seeded["tokens"]["local"],
                    seeded["tokens"]["a2a"],
                    seeded["tokens"]["no_recv"],
                    seeded["tokens"]["dot_peek"],
                ):
                    for wtool, wargs in (
                        ("worker_inbox", {}),
                        ("worker_claim", {"job_id": j_dot}),
                        ("worker_progress", {"job_id": j_dot, "percent": 50}),
                        ("worker_result", {"job_id": j_dot, "status": "done", "result": "hijack"}),
                    ):
                        st_bad, _ = rh.mcp_tool(wtool, wargs, token=bad_tok)
                        self.assertIn(st_bad, (401, 403))
                self.assertEqual("queued", q.get(j_dot)["status"])

                # 4. Self-scoping: dot cannot read/claim/progress/complete dot_b's job or invoke host/orchestration
                self.assertEqual(403, rh.mcp_tool("worker_inbox", {"agent_id": "dot_b"}, token=seeded["tokens"]["dot"])[0])
                self.assertEqual(403, rh.mcp_tool("worker_claim", {"job_id": j_b}, token=seeded["tokens"]["dot"])[0])
                self.assertEqual(403, rh.mcp_tool("worker_progress", {"job_id": j_b, "percent": 10}, token=seeded["tokens"]["dot"])[0])
                self.assertEqual(
                    403,
                    rh.mcp_tool("worker_result", {"job_id": j_b, "status": "done", "result": "x"}, token=seeded["tokens"]["dot"])[0],
                )
                self.assertEqual(403, rh.mcp_tool("team_dispatch", {"bot": "dot_b", "prompt": "x"}, token=seeded["tokens"]["dot"])[0])
                self.assertEqual(403, rh.mcp_tool("host_exec", {"argv": ["pwd"]}, token=seeded["tokens"]["dot"])[0])
                self.assertEqual("queued", q.get(j_b)["status"])

                # 5. worker_inbox honors include_events=False while preserving ok, agent_id, jobs, and default True
                hub.store_leader_event(
                    tmp,
                    "dot",
                    {"event_id": "ev-inb-1", "type": "notice", "summary": "worker event"},
                )
                st_inb_def, inb_def = rh.mcp_tool("worker_inbox", {}, token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_inb_def)
                sc_def = inb_def["result"]["structuredContent"]
                self.assertEqual([j_dot], [j["job_id"] for j in sc_def["jobs"]])
                self.assertEqual(["ev-inb-1"], [e["event_id"] for e in sc_def["events"]])

                st_inb_t, inb_t = rh.mcp_tool(
                    "worker_inbox", {"include_events": True}, token=seeded["tokens"]["dot"]
                )
                self.assertEqual(200, st_inb_t)
                self.assertEqual(
                    ["ev-inb-1"],
                    [e["event_id"] for e in inb_t["result"]["structuredContent"]["events"]],
                )

                st_inb_f, inb_f = rh.mcp_tool(
                    "worker_inbox", {"include_events": False}, token=seeded["tokens"]["dot"]
                )
                self.assertEqual(200, st_inb_f)
                sc_f = inb_f["result"]["structuredContent"]
                self.assertTrue(sc_f["ok"])
                self.assertEqual("dot", sc_f["agent_id"])
                self.assertEqual([j_dot], [j["job_id"] for j in sc_f["jobs"]])
                self.assertEqual([], sc_f["events"])

    def test_de7_shared_terminal_state_machine_and_group_delivery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            sent_group_msgs: List[Dict[str, Any]] = []
            disp = hub.ExternalWorkerDispatcher(bus_dir=tmp)

            def mock_group_sender(msg: Dict[str, Any]) -> bool:
                sent_group_msgs.append(dict(msg))
                return True

            with _RunningHub(tmp, group_sender=mock_group_sender) as rh:
                # Case 1: notify_group=True + authorized chat -> delivered once + concurrent claim race
                with hub._with_bot_bus_dir(tmp):
                    d1 = bot_bus.dispatch_assignments(
                        "coord_lead",
                        [{"bot": "dot", "prompt": "authorized group job", "label": "DE7-OK", "notify_group": True}],
                        team_id="team-alpha",
                        origin_chat_id=-123,
                        origin_thread_id=42,
                        wake_on_async=True,
                        auth_token=seeded["tokens"]["lead"],
                    )
                jid1 = d1["jobs"][0]["job_id"]
                self.assertEqual(1, disp.poll_once()["bridged_pull"])

                def _race(_i: int) -> int:
                    return rh.mcp_tool("worker_claim", {"job_id": jid1}, token=seeded["tokens"]["dot"])[0]

                with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                    race_codes = list(pool.map(_race, range(8)))
                self.assertEqual(1, race_codes.count(200), race_codes)
                self.assertEqual(7, race_codes.count(409), race_codes)

                st_prog, _ = rh.mcp_tool(
                    "worker_progress",
                    {"job_id": jid1, "percent": 60, "step": "working"},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_prog)

                st_done, res_done = rh.mcp_tool(
                    "worker_result",
                    {"job_id": jid1, "status": "done", "result": "final-deliverable-ok"},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_done, res_done)
                sc_done = res_done["result"]["structuredContent"]
                self.assertTrue(sc_done["bus_synced"])
                self.assertTrue(sc_done["group_delivered"])

                with hub._with_bot_bus_dir(tmp):
                    b1 = bot_bus.get_job(jid1)
                    self.assertEqual("done", b1["status"])
                    self.assertEqual("final-deliverable-ok", b1["result_text"])
                    self.assertTrue(b1["batch_notified"])
                    self.assertTrue(b1["group_delivered"])
                    batch1 = [p for p in bot_bus.pop_inbox_packets("coord_lead") if p.get("type") == "batch_done"]
                    self.assertEqual(1, len(batch1))

                self.assertEqual(1, len(sent_group_msgs))
                self.assertEqual(-123, sent_group_msgs[0]["chat_id"])
                self.assertEqual(42, sent_group_msgs[0]["thread_id"])
                self.assertIn("final-deliverable-ok", sent_group_msgs[0]["text"])

                # Duplicate submission via MCP and REST -> 409, zero extra notifications
                self.assertEqual(
                    409,
                    rh.mcp_tool("worker_result", {"job_id": jid1, "status": "error", "error": "dup"}, token=seeded["tokens"]["dot"])[0],
                )
                self.assertEqual(
                    409,
                    rh.request_json("POST", f"/hub/v1/jobs/{jid1}/result", token=seeded["tokens"]["dot"], body={"status": "done", "result": "dup2"})[0],
                )
                self.assertEqual(1, len(sent_group_msgs))
                with hub._with_bot_bus_dir(tmp):
                    self.assertEqual("done", bot_bus.get_job(jid1)["status"])
                    self.assertEqual([], [p for p in bot_bus.pop_inbox_packets("coord_lead") if p.get("type") == "batch_done"])

                # Case 2: notify_group=False -> group_sender NOT called, batch_done still 1
                with hub._with_bot_bus_dir(tmp):
                    d2 = bot_bus.dispatch_assignments(
                        "coord_lead",
                        [{"bot": "dot", "prompt": "silent job", "notify_group": False}],
                        team_id="team-alpha",
                        origin_chat_id=-123,
                        origin_thread_id=42,
                        wake_on_async=True,
                        auth_token=seeded["tokens"]["lead"],
                    )
                jid2 = d2["jobs"][0]["job_id"]
                self.assertEqual(1, disp.poll_once()["bridged_pull"])
                self.assertEqual(200, rh.mcp_tool("worker_claim", {"job_id": jid2}, token=seeded["tokens"]["dot"])[0])
                st_e2, res_e2 = rh.mcp_tool(
                    "worker_result",
                    {"job_id": jid2, "status": "error", "error": "controlled_failure"},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_e2)
                self.assertFalse(res_e2["result"]["structuredContent"]["group_delivered"])
                self.assertEqual(1, len(sent_group_msgs))
                with hub._with_bot_bus_dir(tmp):
                    b2 = bot_bus.get_job(jid2)
                    self.assertEqual("error", b2["status"])
                    self.assertEqual("controlled_failure", b2["error"])
                    self.assertTrue(b2["batch_notified"])
                    self.assertFalse(b2["group_delivered"])
                    self.assertEqual(1, len([p for p in bot_bus.pop_inbox_packets("coord_lead") if p.get("type") == "batch_done"]))

                # Case 3: notify_group=True + unauthorized chat -> group_sender NOT called
                with hub._with_bot_bus_dir(tmp):
                    d3 = bot_bus.dispatch_assignments(
                        "coord_lead",
                        [{"bot": "dot", "prompt": "unauth chat", "notify_group": True}],
                        team_id="team-alpha",
                        origin_chat_id=-777,
                        origin_thread_id=9,
                        wake_on_async=True,
                        auth_token=seeded["tokens"]["lead"],
                    )
                jid3 = d3["jobs"][0]["job_id"]
                self.assertEqual(1, disp.poll_once()["bridged_pull"])
                self.assertEqual(200, rh.mcp_tool("worker_claim", {"job_id": jid3}, token=seeded["tokens"]["dot"])[0])
                st_r3, _, body_r3 = rh.request_json(
                    "POST",
                    f"/hub/v1/jobs/{jid3}/result",
                    token=seeded["tokens"]["dot"],
                    body={"status": "done", "result": "no-group-leak"},
                )
                self.assertEqual(200, st_r3)
                self.assertFalse(body_r3["group_delivered"])
                self.assertEqual(1, len(sent_group_msgs))

    def test_de8_static_bearer_rest_and_public_export_zero_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            with _RunningHub(tmp) as rh:
                # Static Bearer works alongside OAuth 2.1 on both /hub/v1/* and /hub/mcp
                st_me, _, me_b = rh.request_json("GET", "/hub/v1/me", token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_me)
                self.assertEqual("dot", me_b["actor_id"])
                self.assertEqual(200, rh.mcp("tools/list", token=seeded["tokens"]["hark"])[0])

        if export_public is None:
            self.skipTest("export_public.py is private-repo only")

        with tempfile.TemporaryDirectory() as tmp_out:
            dst = Path(tmp_out)
            plan = export_public.build_sync_plan(REPO_ROOT, dst)
            self.assertEqual([], plan.unclassified_source, plan.unclassified_source)
            exported_set = set(plan.copy_new + plan.copy_updated + plan.unchanged) | set(plan.untracked_core_source)
            self.assertIn("bridge/federation_oauth.py", exported_set)
            self.assertIn("bridge/federation_mcp_events.py", exported_set)
            self.assertIn("tests/test_federation_mcp_bidirectional.py", exported_set)

            # Materialize isolated public export and verify clean import + zero private leakage
            rc = export_public.run_sync(source_root=REPO_ROOT, target_root=dst, skip_verify=True)
            self.assertEqual(0, rc)
            for rel_untracked in plan.untracked_core_source:
                src_u = REPO_ROOT / rel_untracked
                dst_u = dst / rel_untracked
                dst_u.parent.mkdir(parents=True, exist_ok=True)
                dst_u.write_bytes(src_u.read_bytes())
            self.assertTrue((dst / "bridge/federation_oauth.py").is_file())
            self.assertTrue((dst / "bridge/federation_mcp_events.py").is_file())
            self.assertTrue((dst / "tests/test_federation_mcp_bidirectional.py").is_file())

            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys; sys.path.insert(0, 'bridge'); "
                    "import federation_oauth, federation_mcp_events, federation_hub; "
                    "print('EXPORT_IMPORT_OK')",
                ],
                cwd=str(dst),
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertEqual(0, proc.returncode, proc.stderr or proc.stdout)
            self.assertIn("EXPORT_IMPORT_OK", proc.stdout)

    def test_de8_legacy_static_bearer_pull_worker_rest_e2e(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            owner = seeded["owner"]
            # Equivalent to legacy static-Bearer pull worker configuration (muse-f01 style)
            fed.register_agent(
                "muse-legacy-sim",
                kind="http_a2a",
                driver="pull_worker",
                transport="pull_worker",
                trust_level="remote_trusted",
                capabilities={
                    "can_dispatch": False,
                    "can_receive": True,
                    "coordinator_peer": False,
                    "host_server_invoke": False,
                    "allowed_teams": ["bbw"],
                },
                owner_auth=owner,
                bus_dir=tmp,
                env=_clean_env(),
            )
            fed.create_team(
                "bbw",
                leader_agent_id="coord_lead",
                members=["coord_lead", "muse-legacy-sim"],
                owner_auth=owner,
                bus_dir=tmp,
                env=_clean_env(),
            )
            tok_legacy = fed.mint_agent_token(
                "muse-legacy-sim", owner_auth=owner, bus_dir=tmp, env=_clean_env()
            )["token"]
            self.assertTrue(tok_legacy.startswith("agy_fed_"))

            disp = hub.ExternalWorkerDispatcher(bus_dir=tmp)
            with _RunningHub(tmp) as rh:
                with hub._with_bot_bus_dir(tmp):
                    dispatched = bot_bus.dispatch_assignments(
                        "coord_lead",
                        [{"bot": "muse-legacy-sim", "prompt": "legacy rest task", "label": "LEGACY-REST"}],
                        team_id="bbw",
                        wake_on_async=True,
                        auth_token=seeded["tokens"]["lead"],
                    )
                jid = dispatched["jobs"][0]["job_id"]
                self.assertEqual(1, disp.poll_once()["bridged_pull"])

                # 1. GET /hub/v1/agents/<id>/inbox
                st_inb, _, body_inb = rh.request_json(
                    "GET", "/hub/v1/agents/muse-legacy-sim/inbox", token=tok_legacy
                )
                self.assertEqual(200, st_inb, body_inb)
                self.assertEqual({"ok", "agent_id", "jobs", "events"}, set(body_inb.keys()))
                self.assertEqual("muse-legacy-sim", body_inb["agent_id"])
                self.assertEqual([jid], [j["job_id"] for j in body_inb["jobs"]])

                # 2. POST /hub/v1/jobs/<jid>/claim
                st_clm, _, body_clm = rh.request_json(
                    "POST", f"/hub/v1/jobs/{jid}/claim", token=tok_legacy, body={}
                )
                self.assertEqual(200, st_clm, body_clm)
                self.assertEqual({"ok", "job"}, set(body_clm.keys()))
                self.assertEqual("claimed", body_clm["job"]["status"])
                with hub._with_bot_bus_dir(tmp):
                    self.assertEqual("running", bot_bus.get_job(jid)["status"])

                # 3. POST /hub/v1/jobs/<jid>/progress
                st_prg, _, body_prg = rh.request_json(
                    "POST",
                    f"/hub/v1/jobs/{jid}/progress",
                    token=tok_legacy,
                    body={"percent": 50, "step": "executing"},
                )
                self.assertEqual(200, st_prg, body_prg)
                self.assertEqual(
                    {
                        "ok",
                        "job_id",
                        "progress",
                        "progress_updated_at",
                        "progress_detail",
                        "history_count",
                        "bus_synced",
                    },
                    set(body_prg.keys()),
                )
                self.assertTrue(body_prg["bus_synced"])

                # 4. POST /hub/v1/jobs/<jid>/result
                st_res, _, body_res = rh.request_json(
                    "POST",
                    f"/hub/v1/jobs/{jid}/result",
                    token=tok_legacy,
                    body={"status": "done", "result": "legacy-rest-ok"},
                )
                self.assertEqual(200, st_res, body_res)
                self.assertEqual({"ok", "job", "bus_synced", "group_delivered"}, set(body_res.keys()))
                self.assertTrue(body_res["bus_synced"])
                self.assertEqual("done", body_res["job"]["status"])

                with hub._with_bot_bus_dir(tmp):
                    b_job = bot_bus.get_job(jid)
                    self.assertEqual("done", b_job["status"])
                    self.assertEqual("legacy-rest-ok", b_job["result_text"])
                    self.assertTrue(b_job["batch_notified"])
                    batch_pkts = [
                        p for p in bot_bus.pop_inbox_packets("coord_lead") if p.get("type") == "batch_done"
                    ]
                    self.assertEqual(1, len(batch_pkts))

    def test_de9_chunked_keepalive_desync_and_unauth_mcp_probe_401(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_patch = _clean_env(
                {
                    "AGY_BOT_BUS_DIR": tmp,
                    "AGY_FEDERATION_HUB_PUBLIC_URL": "https://hub.example.com",
                    "AGY_FEDERATION_HUB_ALLOWED_HOSTS": "hub.example.com",
                }
            )
            with mock.patch.dict(os.environ, env_patch, clear=True):
                seeded = _seed_cluster(tmp)
                with _RunningHub(tmp, allowed_hosts=["hub.example.com"]) as rh:
                    assert rh.server is not None
                    port = rh.server.bound_port

                    # 1. Raw TCP: unauth POST /hub/mcp + chunked 0\r\n\r\n + no Content-Type (keep-alive default)
                    # Must return 401 + WWW-Authenticate + Connection: close, with NO trailing 400 Bad request syntax.
                    for auth_line in (b"", b"Authorization: Basic invalidbase64==\r\n"):
                        raw_req = (
                            b"POST /hub/mcp HTTP/1.1\r\n"
                            + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                            + auth_line
                            + b"Transfer-Encoding: chunked\r\n"
                            + b"\r\n"
                            + b"0\r\n\r\n"
                        )
                        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                            s.sendall(raw_req)
                            chunks: List[bytes] = []
                            while True:
                                part = s.recv(4096)
                                if not part:
                                    break
                                chunks.append(part)
                        resp_text = b"".join(chunks).decode("utf-8", errors="replace")
                        self.assertEqual(1, resp_text.count("HTTP/1."), resp_text)
                        head_part, _, body_part = resp_text.partition("\r\n\r\n")
                        self.assertIn("401 Unauthorized", head_part)
                        self.assertIn(
                            'Bearer resource_metadata="https://hub.example.com/.well-known/oauth-protected-resource"',
                            head_part,
                        )
                        self.assertIn("connection: close", head_part.lower())
                        self.assertNotIn("Bad request syntax", resp_text)
                        parsed_401 = json.loads(body_part)
                        self.assertEqual("UNAUTHORIZED", parsed_401.get("error"))

                    # 2. Raw TCP: POST /hub/v1/dispatch + chunked + invalid Content-Type -> 415 + Connection: close, no desync
                    tok_lead = seeded["tokens"]["lead"]
                    bad_ct_req = (
                        b"POST /hub/v1/dispatch HTTP/1.1\r\n"
                        + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                        + f"Authorization: Bearer {tok_lead}\r\n".encode("ascii")
                        + b"Content-Type: text/plain\r\n"
                        + b"Transfer-Encoding: chunked\r\n"
                        + b"\r\n"
                        + b"5\r\nhello\r\n0\r\n\r\n"
                    )
                    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                        s.sendall(bad_ct_req)
                        chunks_415: List[bytes] = []
                        while True:
                            part = s.recv(4096)
                            if not part:
                                break
                            chunks_415.append(part)
                    resp_415 = b"".join(chunks_415).decode("utf-8", errors="replace")
                    self.assertEqual(1, resp_415.count("HTTP/1."), resp_415)
                    head_415, _, body_415 = resp_415.partition("\r\n\r\n")
                    self.assertIn("415 Unsupported Media Type", head_415)
                    self.assertIn("connection: close", head_415.lower())
                    self.assertNotIn("Bad request syntax", resp_415)
                    self.assertEqual("UNSUPPORTED_MEDIA_TYPE", json.loads(body_415).get("error"))

                    # Also verify positive Content-Length + invalid Content-Type closes cleanly without desync
                    bad_cl_req = (
                        b"POST /hub/v1/dispatch HTTP/1.1\r\n"
                        + f"Host: 127.0.0.1:{port}\r\n".encode("ascii")
                        + f"Authorization: Bearer {tok_lead}\r\n".encode("ascii")
                        + b"Content-Type: text/plain\r\n"
                        + b"Content-Length: 12\r\n"
                        + b"\r\n"
                        + b'{"x":"hello"'
                    )
                    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
                        s.sendall(bad_cl_req)
                        chunks_cl: List[bytes] = []
                        while True:
                            part = s.recv(4096)
                            if not part:
                                break
                            chunks_cl.append(part)
                    resp_cl = b"".join(chunks_cl).decode("utf-8", errors="replace")
                    self.assertEqual(1, resp_cl.count("HTTP/1."), resp_cl)
                    self.assertIn("415 Unsupported Media Type", resp_cl)
                    self.assertIn("connection: close", resp_cl.lower())

    def test_de10_mcp_streamable_methods_head_options_and_discovery_aliases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_patch = _clean_env(
                {
                    "AGY_BOT_BUS_DIR": tmp,
                    "AGY_FEDERATION_HUB_PUBLIC_URL": "https://hub.example.com",
                    "AGY_FEDERATION_HUB_ALLOWED_HOSTS": "hub.example.com",
                }
            )
            with mock.patch.dict(os.environ, env_patch, clear=True):
                seeded = _seed_cluster(tmp)
                tok_dot = seeded["tokens"]["dot"]
                with _RunningHub(tmp, allowed_hosts=["hub.example.com"]) as rh:
                    assert rh.server is not None
                    expected_www = (
                        'Bearer resource_metadata="https://hub.example.com/.well-known/oauth-protected-resource"'
                    )

                    # 1. Unauthenticated GET / DELETE / HEAD /hub/mcp -> 401 + WWW-Authenticate
                    for m in ("GET", "DELETE", "HEAD"):
                        st_u, h_u, raw_u = rh.raw_request(m, "/hub/mcp")
                        self.assertEqual(401, st_u, m)
                        self.assertEqual(expected_www, h_u.get("www-authenticate"), m)
                        if m == "HEAD":
                            self.assertEqual(b"", raw_u)

                    # 2. Authenticated GET / DELETE / HEAD /hub/mcp -> 405 + Allow: POST
                    for m in ("GET", "DELETE", "HEAD"):
                        st_a, h_a, raw_a = rh.raw_request(m, "/hub/mcp", token=tok_dot)
                        self.assertEqual(405, st_a, m)
                        self.assertEqual("POST", h_a.get("allow"), m)
                        if m == "HEAD":
                            self.assertEqual(b"", raw_a)

                    # 3. HEAD on /hub/v1/health & /.well-known/* over keep-alive connection -> 200 empty body
                    conn = http.client.HTTPConnection("127.0.0.1", rh.server.bound_port, timeout=5.0)
                    try:
                        for head_path in (
                            "/hub/v1/health",
                            "/.well-known/oauth-protected-resource",
                            "/.well-known/oauth-protected-resource/hub/mcp",
                            "/.well-known/oauth-authorization-server",
                            "/.well-known/oauth-authorization-server/hub/mcp",
                            "/.well-known/openid-configuration",
                        ):
                            conn.request("HEAD", head_path, headers={"Host": "hub.example.com"})
                            r = conn.getresponse()
                            body_h = r.read()
                            self.assertEqual(200, r.status, head_path)
                            self.assertEqual(b"", body_h, head_path)
                        # Verify keep-alive connection remains healthy after HEAD
                        conn.request("GET", "/hub/v1/health", headers={"Host": "hub.example.com"})
                        r_after = conn.getresponse()
                        self.assertEqual(200, r_after.status)
                        self.assertTrue(json.loads(r_after.read().decode("utf-8"))["ok"])
                    finally:
                        conn.close()

                    # 4. OAuth discovery aliases return identical metadata with client_secret_basic & unchanged scopes
                    st_a1, _, asm1 = rh.request_json("GET", "/.well-known/oauth-authorization-server")
                    st_a2, _, asm2 = rh.request_json("GET", "/.well-known/oauth-authorization-server/hub/mcp")
                    st_a3, _, asm3 = rh.request_json("GET", "/.well-known/openid-configuration")
                    self.assertEqual((200, 200, 200), (st_a1, st_a2, st_a3))
                    self.assertEqual(asm1, asm2)
                    self.assertEqual(asm1, asm3)
                    self.assertEqual(
                        ["none", "client_secret_post", "client_secret_basic"],
                        asm1["token_endpoint_auth_methods_supported"],
                    )
                    self.assertEqual(["mcp:tools", "mcp:events"], asm1["scopes_supported"])

                    # 5. OPTIONS returns 204 + Allow (never 501) and preserves Host/Origin CSRF checks
                    st_opt, h_opt, raw_opt = rh.raw_request("OPTIONS", "/hub/mcp")
                    self.assertEqual(204, st_opt)
                    self.assertIn("POST", h_opt.get("allow", ""))
                    self.assertEqual(b"", raw_opt)

                    st_bad_origin, _, b_orig = rh.request_json(
                        "OPTIONS",
                        "/hub/mcp",
                        headers={"Origin": "https://evil.example.com"},
                    )
                    self.assertEqual(403, st_bad_origin)
                    self.assertEqual("ORIGIN_FORBIDDEN", b_orig.get("error"))

                    st_bad_host, _, b_host = rh.request_json(
                        "OPTIONS",
                        "/hub/mcp",
                        headers={"Host": "evil.example.com"},
                    )
                    self.assertEqual(403, st_bad_host)
                    self.assertEqual("INVALID_HOST_HEADER", b_host.get("error"))

    def test_de11_oauth_client_secret_basic_and_offline_access_scope(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_patch = _clean_env(
                {
                    "AGY_BOT_BUS_DIR": tmp,
                    "AGY_FEDERATION_HUB_PUBLIC_URL": "https://hub.example.com",
                    "AGY_FEDERATION_HUB_ALLOWED_HOSTS": "hub.example.com",
                }
            )
            with mock.patch.dict(os.environ, env_patch, clear=True):
                seeded = _seed_cluster(tmp)
                owner = seeded["owner"]
                with _RunningHub(tmp, allowed_hosts=["hub.example.com"]) as rh:
                    # 1. DCR with client_secret_basic issues client_secret
                    st_reg, _, reg_basic = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={
                            "client_name": "basic-client",
                            "redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI],
                            "token_endpoint_auth_method": "client_secret_basic",
                        },
                    )
                    self.assertEqual(201, st_reg, reg_basic)
                    cid_b = reg_basic["client_id"]
                    csec_b = reg_basic["client_secret"]
                    self.assertEqual("client_secret_basic", reg_basic["token_endpoint_auth_method"])
                    self.assertTrue(csec_b.startswith("cs_"))

                    def _basic_hdr(cid: str, sec: str) -> str:
                        pair = f"{quote_plus(cid)}:{quote_plus(sec)}".encode("utf-8")
                        return "Basic " + base64.b64encode(pair).decode("ascii")

                    # 2. Authorize with mcp:tools mcp:events offline_access
                    verifier, challenge = _make_pkce_pair()
                    pairing = oauth.create_pairing_code("dot", bus_dir=tmp, owner_auth=owner, env=_clean_env())
                    st_302, h_302, _ = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid_b,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": challenge,
                                "code_challenge_method": "S256",
                                "state": "basic-st",
                                "scope": "mcp:tools mcp:events offline_access",
                                "pairing_code": pairing["pairing_code"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                    )
                    self.assertEqual(302, st_302)
                    auth_code = dict(parse_qsl(urlsplit(h_302["location"]).query))["code"]

                    # 3. Wrong Basic secret -> 401 invalid_client (auth_code remains unconsumed)
                    st_bad_pw, _, b_bad_pw = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "authorization_code",
                                "code": auth_code,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_verifier": verifier,
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, "cs_wrong_secret")},
                    )
                    self.assertEqual(401, st_bad_pw)
                    self.assertEqual("invalid_client", json.loads(b_bad_pw.decode("utf-8")).get("error"))

                    # 4. Downgrade/mixing attempts on client_secret_basic fail closed (401)
                    for mix_form, mix_hdrs in (
                        (
                            {
                                "grant_type": "authorization_code",
                                "code": auth_code,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "client_id": cid_b,
                                "client_secret": csec_b,
                                "code_verifier": verifier,
                            },
                            None,
                        ),
                        (
                            {
                                "grant_type": "authorization_code",
                                "code": auth_code,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "client_secret": csec_b,
                                "code_verifier": verifier,
                            },
                            {"Authorization": _basic_hdr(cid_b, csec_b)},
                        ),
                    ):
                        st_mix, _, _ = rh.raw_request(
                            "POST",
                            "/oauth/token",
                            body_bytes=urlencode(mix_form).encode("utf-8"),
                            content_type="application/x-www-form-urlencoded",
                            headers=mix_hdrs,
                        )
                        self.assertEqual(401, st_mix)

                    # 5. Valid Basic Auth exchange (with client_id omitted from POST body)
                    st_tok, _, raw_tok = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "authorization_code",
                                "code": auth_code,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_verifier": verifier,
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, csec_b)},
                    )
                    self.assertEqual(200, st_tok, raw_tok)
                    tok1 = json.loads(raw_tok.decode("utf-8"))
                    self.assertEqual("mcp:tools mcp:events offline_access", tok1["scope"])
                    self.assertEqual(200, rh.mcp("tools/list", token=tok1["access_token"])[0])

                    # 6. Refresh token rotation via Basic Auth + wrong password does not revoke family
                    st_rf_bad, _, _ = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "refresh_token",
                                "refresh_token": tok1["refresh_token"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, "cs_bad")},
                    )
                    self.assertEqual(401, st_rf_bad)

                    st_rf_ok, _, raw_rf_ok = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "refresh_token",
                                "refresh_token": tok1["refresh_token"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, csec_b)},
                    )
                    self.assertEqual(200, st_rf_ok, raw_rf_ok)
                    tok2 = json.loads(raw_rf_ok.decode("utf-8"))
                    self.assertNotEqual(tok1["refresh_token"], tok2["refresh_token"])
                    self.assertEqual(200, rh.mcp("tools/list", token=tok2["access_token"])[0])

                    # Reuse of rotated refresh token revokes family
                    st_reuse, _, _ = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "refresh_token",
                                "refresh_token": tok1["refresh_token"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, csec_b)},
                    )
                    self.assertEqual(400, st_reuse)
                    self.assertEqual(401, rh.mcp("tools/list", token=tok2["access_token"])[0])

                    # 7. Auth method mismatch fail-closed for client_secret_post and none clients
                    _, _, reg_post = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={
                            "redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI],
                            "token_endpoint_auth_method": "client_secret_post",
                        },
                    )
                    _, _, reg_none = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={
                            "redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI],
                            "token_endpoint_auth_method": "none",
                        },
                    )
                    for bad_cid, bad_sec in (
                        (reg_post["client_id"], reg_post["client_secret"]),
                        (reg_none["client_id"], "cs_spurious"),
                    ):
                        p_x = oauth.create_pairing_code("dot", bus_dir=tmp, owner_auth=owner, env=_clean_env())
                        v_x, c_x = _make_pkce_pair()
                        _, hx, _ = rh.raw_request(
                            "POST",
                            "/oauth/authorize",
                            body_bytes=urlencode(
                                {
                                    "response_type": "code",
                                    "client_id": bad_cid,
                                    "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                    "code_challenge": c_x,
                                    "code_challenge_method": "S256",
                                    "pairing_code": p_x["pairing_code"],
                                }
                            ).encode("utf-8"),
                            content_type="application/x-www-form-urlencoded",
                        )
                        code_x = dict(parse_qsl(urlsplit(hx["location"]).query))["code"]
                        st_mismatch, _, _ = rh.raw_request(
                            "POST",
                            "/oauth/token",
                            body_bytes=urlencode(
                                {
                                    "grant_type": "authorization_code",
                                    "code": code_x,
                                    "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                    "code_verifier": v_x,
                                }
                            ).encode("utf-8"),
                            content_type="application/x-www-form-urlencoded",
                            headers={"Authorization": _basic_hdr(bad_cid, bad_sec)},
                        )
                        self.assertEqual(401, st_mismatch)

                    # 8. offline_access scope: allowed, never invents mcp:*, rejects unknown scopes
                    self.assertEqual("offline_access", oauth._normalize_scope("offline_access"))
                    self.assertEqual("mcp:tools offline_access", oauth._normalize_scope("mcp:tools offline_access"))
                    with self.assertRaises(oauth.OAuthError):
                        oauth._normalize_scope("unknown_scope")

                    # Client requesting ONLY offline_access must NOT receive mcp:* access
                    p_off = oauth.create_pairing_code("dot", bus_dir=tmp, owner_auth=owner, env=_clean_env())
                    v_off, c_off = _make_pkce_pair()
                    st_off_auth, h_off_auth, _ = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid_b,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": c_off,
                                "code_challenge_method": "S256",
                                "scope": "offline_access",
                                "pairing_code": p_off["pairing_code"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                    )
                    self.assertEqual(302, st_off_auth)
                    code_off = dict(parse_qsl(urlsplit(h_off_auth["location"]).query))["code"]
                    st_off_tok, _, raw_off_tok = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "authorization_code",
                                "code": code_off,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_verifier": v_off,
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, csec_b)},
                    )
                    self.assertEqual(200, st_off_tok)
                    tok_off = json.loads(raw_off_tok.decode("utf-8"))
                    self.assertEqual("offline_access", tok_off["scope"])
                    self.assertEqual(401, rh.mcp("tools/list", token=tok_off["access_token"])[0])

                    # Client requesting mcp:tools + offline_access gets tools/list (200) but not events/list (403)
                    p_t_off = oauth.create_pairing_code("dot", bus_dir=tmp, owner_auth=owner, env=_clean_env())
                    v_t_off, c_t_off = _make_pkce_pair()
                    _, h_t_off, _ = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid_b,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": c_t_off,
                                "code_challenge_method": "S256",
                                "scope": "mcp:tools offline_access",
                                "pairing_code": p_t_off["pairing_code"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                    )
                    code_t_off = dict(parse_qsl(urlsplit(h_t_off["location"]).query))["code"]
                    _, _, raw_t_off = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "authorization_code",
                                "code": code_t_off,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_verifier": v_t_off,
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": _basic_hdr(cid_b, csec_b)},
                    )
                    tok_t_off = json.loads(raw_t_off.decode("utf-8"))
                    self.assertEqual("mcp:tools offline_access", tok_t_off["scope"])
                    self.assertEqual(200, rh.mcp("tools/list", token=tok_t_off["access_token"])[0])
                    st_ev_denied, _, b_ev_denied = rh.mcp("events/list", token=tok_t_off["access_token"])
                    self.assertEqual(403, st_ev_denied)
                    self.assertEqual("INSUFFICIENT_SCOPE", b_ev_denied["error"]["data"]["code"])

    def test_de12_diagnostic_stderr_logs_zero_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env_patch = _clean_env(
                {
                    "AGY_BOT_BUS_DIR": tmp,
                    "AGY_FEDERATION_HUB_PUBLIC_URL": "https://hub.example.com",
                    "AGY_FEDERATION_HUB_ALLOWED_HOSTS": "hub.example.com",
                }
            )
            stderr_buf = io.StringIO()
            with mock.patch.dict(os.environ, env_patch, clear=True), mock.patch("sys.stderr", stderr_buf):
                seeded = _seed_cluster(tmp)
                owner = seeded["owner"]
                with _RunningHub(tmp, allowed_hosts=["hub.example.com"]) as rh:
                    rh.request_json("GET", "/.well-known/oauth-authorization-server/hub/mcp")
                    rh.mcp("tools/list", token=None)

                    _, _, reg = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={
                            "redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI],
                            "token_endpoint_auth_method": "client_secret_basic",
                        },
                    )
                    cid = reg["client_id"]
                    csec = reg["client_secret"]
                    verifier, challenge = _make_pkce_pair()
                    pairing = oauth.create_pairing_code("dot", bus_dir=tmp, owner_auth=owner, env=_clean_env())
                    _, h_302, _ = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": challenge,
                                "code_challenge_method": "S256",
                                "pairing_code": pairing["pairing_code"],
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                    )
                    code = dict(parse_qsl(urlsplit(h_302["location"]).query))["code"]
                    basic_b64 = base64.b64encode(f"{cid}:{csec}".encode("utf-8")).decode("ascii")
                    _, _, raw_tok = rh.raw_request(
                        "POST",
                        "/oauth/token",
                        body_bytes=urlencode(
                            {
                                "grant_type": "authorization_code",
                                "code": code,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_verifier": verifier,
                            }
                        ).encode("utf-8"),
                        content_type="application/x-www-form-urlencoded",
                        headers={"Authorization": f"Basic {basic_b64}"},
                    )
                    tok = json.loads(raw_tok.decode("utf-8"))
                    rh.mcp("tools/list", token=tok["access_token"])
                    rh.request_json("GET", "/hub/mcp?foo=bar", token=None)

            diag_text = stderr_buf.getvalue()
            diag_lines = [ln for ln in diag_text.splitlines() if ln.strip()]
            self.assertGreaterEqual(len(diag_lines), 6)
            expected_keys = {
                "event",
                "method",
                "path_only",
                "status",
                "error_code",
                "ct_media",
                "has_te",
                "auth_scheme",
                "has_origin",
            }
            for ln in diag_lines:
                obj = json.loads(ln)
                self.assertEqual(expected_keys, set(obj.keys()), obj)
                self.assertIn(obj["auth_scheme"], ("Bearer", "Basic", "other", "none"))
                self.assertNotIn("?", obj["path_only"])
                self.assertIsInstance(obj["has_te"], bool)
                self.assertIsInstance(obj["has_origin"], bool)
            for forbidden in (
                "agy_pair_",
                "agy_oac_",
                "agy_oat_",
                "agy_ort_",
                "cs_",
                "code_verifier",
                "Basic ",
                basic_b64,
                verifier,
                pairing["pairing_code"],
                code,
                csec,
                tok["access_token"],
                tok["refresh_token"],
                "foo=bar",
            ):
                self.assertNotIn(forbidden, diag_text)

    def test_de13_authorize_page_referrer_policy_and_csp_form_action(self) -> None:
        extract_origin = hub._FederationHubHandler._extract_csp_form_action_origin
        self.assertEqual(
            f"https://{_CHATGPT_HOST}",
            extract_origin(f"https://{_CHATGPT_HOST}/connector_platform_oauth_redirect"),
        )
        self.assertEqual(
            f"https://{_CHATGPT_HOST}:8443",
            extract_origin(f"HTTPS://{_CHATGPT_HOST.upper()}:8443/cb?x=1"),
        )
        self.assertEqual("http://127.0.0.1:8080", extract_origin("http://127.0.0.1:8080/cb"))
        self.assertEqual("http://localhost:3000", extract_origin("http://localhost:3000/cb"))
        self.assertEqual("http://[::1]:8080", extract_origin("http://[::1]:8080/cb"))
        for bad_uri in (
            "",
            f"http://{_CHATGPT_HOST}/cb",
            f"https://{_CHATGPT_HOST}/cb; script-src 'unsafe-inline'",
            f"https://{_CHATGPT_HOST}/cb;foo",
            f"https://{_CHATGPT_HOST}/cb foo",
            f"https://{_CHATGPT_HOST}/cb\tfoo",
            f"https://{_CHATGPT_HOST}/cb\r\nX-Inject: 1",
            f"https://{_CHATGPT_HOST}/cb\x00",
            f"https://user:pass@{_CHATGPT_HOST}/cb",
            f"https://user@{_CHATGPT_HOST}/cb",
            "javascript:alert(1)",
        ):
            self.assertEqual("", extract_origin(bad_uri), bad_uri)

        with tempfile.TemporaryDirectory() as tmp:
            env_patch = _clean_env(
                {
                    "AGY_BOT_BUS_DIR": tmp,
                    "AGY_FEDERATION_HUB_PUBLIC_URL": "https://hub.example.com",
                    "AGY_FEDERATION_HUB_ALLOWED_HOSTS": "hub.example.com",
                }
            )
            with mock.patch.dict(os.environ, env_patch, clear=True):
                seeded = _seed_cluster(tmp)
                owner = seeded["owner"]
                with _RunningHub(tmp, allowed_hosts=["hub.example.com"]) as rh:
                    st_reg, _, reg = rh.request_json(
                        "POST",
                        "/oauth/register",
                        body={"redirect_uris": [_DEFAULT_OAUTH_REDIRECT_URI]},
                    )
                    self.assertEqual(201, st_reg)
                    cid = reg["client_id"]
                    _, challenge = _make_pkce_pair()

                    st_get, h_get, _ = rh.raw_request(
                        "GET",
                        "/oauth/authorize?"
                        + urlencode(
                            {
                                "response_type": "code",
                                "client_id": cid,
                                "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                                "code_challenge": challenge,
                                "code_challenge_method": "S256",
                                "state": "de13",
                            }
                        ),
                    )
                    self.assertEqual(200, st_get)
                    self.assertEqual("same-origin", h_get.get("referrer-policy"))
                    expected_csp = (
                        "default-src 'none'; style-src 'unsafe-inline'; "
                        f"form-action 'self' https://{_CHATGPT_HOST}"
                    )
                    self.assertEqual(expected_csp, h_get.get("content-security-policy"))
                    self.assertNotIn("/connector/oauth/callback", h_get.get("content-security-policy", ""))

                    pairing = oauth.create_pairing_code(
                        "dot", bus_dir=tmp, owner_auth=owner, env=_clean_env()
                    )
                    form_bytes = urlencode(
                        {
                            "response_type": "code",
                            "client_id": cid,
                            "redirect_uri": _DEFAULT_OAUTH_REDIRECT_URI,
                            "code_challenge": challenge,
                            "code_challenge_method": "S256",
                            "state": "de13",
                            "pairing_code": pairing["pairing_code"],
                        }
                    ).encode("utf-8")

                    st_null, _, raw_null = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=form_bytes,
                        content_type="application/x-www-form-urlencoded",
                        headers={"Host": "hub.example.com", "Origin": "null"},
                    )
                    self.assertEqual(403, st_null)
                    self.assertEqual("ORIGIN_FORBIDDEN", json.loads(raw_null.decode("utf-8")).get("error"))

                    st_302, h_302, _ = rh.raw_request(
                        "POST",
                        "/oauth/authorize",
                        body_bytes=form_bytes,
                        content_type="application/x-www-form-urlencoded",
                        headers={"Host": "hub.example.com", "Origin": "https://hub.example.com"},
                    )
                    self.assertEqual(302, st_302)
                    self.assertEqual("no-referrer", h_302.get("referrer-policy"))
                    self.assertTrue(h_302.get("location", "").startswith(_DEFAULT_OAUTH_REDIRECT_URI))

    def test_de14_mcp_2026_07_28_server_discover_and_capability_gating(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            owner = seeded["owner"]
            fed.register_agent(
                "guest_ro",
                kind="http_a2a",
                transport="pull_worker",
                driver="pull_worker",
                trust_level="readonly_guest",
                capabilities={"can_receive": True, "can_dispatch": False},
                owner_auth=owner,
                bus_dir=tmp,
                env=_clean_env(),
            )
            tok_guest = fed.mint_agent_token("guest_ro", owner_auth=owner, bus_dir=tmp, env=_clean_env())["token"]

            with _RunningHub(tmp) as rh:
                # 1. Unauthenticated & forged Bearer rejected with 401 + WWW-Authenticate
                for tok_bad in (None, "forged-invalid-token"):
                    st_u, h_u, _ = rh.mcp(
                        "server/discover",
                        {},
                        token=tok_bad,
                    )
                    self.assertEqual(401, st_u)
                    self.assertIn("www-authenticate", h_u)

                # OAuth2 tokens: full (mcp:tools mcp:events) vs tools-only (mcp:tools)
                oauth_full = _complete_oauth_flow(rh, tmp, "dot", owner, state="de14-full")
                oauth_tools_only = _complete_oauth_flow(
                    rh, tmp, "dot_b", owner, state="de14-tools", scope="mcp:tools"
                )

                # 2. Eligible callers (static Bearer + OAuth2 with mcp:events)
                for tok in (seeded["tokens"]["dot"], oauth_full["access_token"]):
                    st_d, _, res_d = rh.mcp("server/discover", {}, token=tok)
                    self.assertEqual(200, st_d)
                    r_d = res_d["result"]
                    self.assertEqual("complete", r_d["resultType"])
                    self.assertEqual(["2026-07-28", "2025-03-26", "2024-11-05"], r_d["supportedVersions"])
                    self.assertEqual({"listChanged": True}, r_d["capabilities"]["tools"])
                    self.assertEqual({}, r_d["capabilities"]["events"])
                    self.assertEqual({}, r_d["capabilities"]["extensions"]["io.modelcontextprotocol/events"])
                    self.assertIn("name", r_d["serverInfo"])
                    self.assertIn("version", r_d["serverInfo"])
                    self.assertEqual(r_d["serverInfo"], r_d["_meta"]["io.modelcontextprotocol/serverInfo"])

                    for proto in ("2026-07-28", "2024-11-05"):
                        st_i, _, res_i = rh.mcp("initialize", {"protocolVersion": proto}, token=tok)
                        self.assertEqual(200, st_i)
                        r_i = res_i["result"]
                        self.assertEqual(proto, r_i["protocolVersion"])
                        self.assertEqual({"listChanged": True}, r_i["capabilities"]["tools"])
                        self.assertEqual({}, r_i["capabilities"]["events"])
                        self.assertEqual({}, r_i["capabilities"]["extensions"]["io.modelcontextprotocol/events"])
                        self.assertIn("name", r_i["serverInfo"])

                # 3. Ineligible / missing mcp:events scope callers must NOT see events extension
                for bad_tok, expected_code in (
                    (seeded["tokens"]["hark"], "EVENT_FORBIDDEN"),
                    (seeded["tokens"]["local"], "EVENT_FORBIDDEN"),
                    (seeded["tokens"]["no_recv"], "EVENT_FORBIDDEN"),
                    (tok_guest, "EVENT_FORBIDDEN"),
                    (oauth_tools_only["access_token"], "INSUFFICIENT_SCOPE"),
                ):
                    st_d, _, res_d = rh.mcp("server/discover", {}, token=bad_tok)
                    self.assertEqual(200, st_d)
                    caps_d = res_d["result"]["capabilities"]
                    self.assertNotIn("events", caps_d)
                    self.assertNotIn("io.modelcontextprotocol/events", caps_d.get("extensions") or {})

                    st_i, _, res_i = rh.mcp("initialize", {"protocolVersion": "2026-07-28"}, token=bad_tok)
                    self.assertEqual(200, st_i)
                    caps_i = res_i["result"]["capabilities"]
                    self.assertNotIn("events", caps_i)
                    self.assertNotIn("io.modelcontextprotocol/events", caps_i.get("extensions") or {})

                    for ev_method in ("events/list", "events/subscribe", "events/unsubscribe"):
                        st_e, _, res_e = rh.mcp(ev_method, {}, token=bad_tok)
                        self.assertEqual(403, st_e)
                        self.assertEqual(-32003, res_e["error"]["code"])
                        self.assertEqual(expected_code, res_e["error"]["data"]["code"])

                    if expected_code == "EVENT_FORBIDDEN":
                        st_tl, _, res_tl = rh.mcp("tools/list", {}, token=bad_tok)
                        self.assertEqual(200, st_tl)
                        tool_names = {t["name"] for t in res_tl["result"]["tools"]}
                        self.assertFalse(any(n.startswith("worker_") for n in tool_names))

    def test_de15_events_list_sep3415_schema_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                ev_mgr.audit = rh.server.audit
                sec = _make_whsec(b"de15-secret-material-for-events-list!")
                st_sub, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "callbackUrl": f"https://{_CHATGPT_HOST}/cb", "secret": sec},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_sub)

                st_l, _, res_l = rh.mcp("events/list", {}, token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_l)
                r_l = res_l["result"]
                self.assertEqual("complete", r_l["resultType"])
                by_name = {ev["name"]: ev for ev in r_l["events"]}
                self.assertIn(mcp_events.EVENT_JOB_ASSIGNED, by_name)
                self.assertIn(mcp_events.EVENT_JOB_CANCELLED, by_name)
                for ev_name in (mcp_events.EVENT_JOB_ASSIGNED, mcp_events.EVENT_JOB_CANCELLED):
                    ev = by_name[ev_name]
                    self.assertIsInstance(ev["title"], str)
                    self.assertTrue(ev["title"].strip())
                    self.assertIsInstance(ev["description"], str)
                    self.assertTrue(ev["description"].strip())
                    self.assertEqual(["webhook"], ev["delivery"])
                    self.assertEqual("object", ev["inputSchema"]["type"])
                    self.assertIn("team_id", ev["inputSchema"]["properties"])
                    self.assertEqual("object", ev["payloadSchema"]["type"])
                    self.assertIsInstance(ev["payloadSchema"]["properties"], dict)

                self.assertEqual(1, len(r_l["subscriptions"]))
                blob = json.dumps(res_l)
                self.assertNotIn("secret", blob)
                self.assertNotIn("whsec_", blob)

                st_bad, _, res_bad = rh.mcp("events/list", {}, token=seeded["tokens"]["hark"])
                self.assertEqual(403, st_bad)
                self.assertEqual(-32003, res_bad["error"]["code"])

    def test_de16_events_subscribe_sep3415_callback_url_and_params(self) -> None:
        from datetime import datetime, timezone

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            challenge_calls = 0

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                nonlocal challenge_calls
                challenge_calls += 1
                payload = json.loads(body.decode("utf-8"))
                return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                ev_mgr.audit = rh.server.audit
                sec = _make_whsec(b"de16-secret-material-callback-url!!")

                # Conflicting url and callbackUrl -> 400 -32602, 0 challenges
                st_c, _, res_c = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {
                            "mode": "webhook",
                            "url": f"https://{_CHATGPT_HOST}/cb1",
                            "callbackUrl": f"https://{_CHATGPT_HOST}/cb2",
                            "secret": sec,
                        },
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(400, st_c)
                self.assertEqual(-32602, res_c["error"]["code"])
                self.assertEqual(0, challenge_calls)

                # Invalid optional SEP-3415 parameters -> 400 -32602, 0 challenges
                for bad_params in (
                    {"ttlMs": False},
                    {"ttlMs": 0},
                    {"ttlMs": -5},
                    {"maxAgeMs": True},
                    {"maxAgeMs": 0},
                    {"arguments": "not-a-dict"},
                    {"cursor": 123},
                ):
                    p = {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "callbackUrl": f"https://{_CHATGPT_HOST}/cb", "secret": sec},
                        **bad_params,
                    }
                    st_p, _, res_p = rh.mcp("events/subscribe", p, token=seeded["tokens"]["dot"])
                    self.assertEqual(400, st_p, bad_params)
                    self.assertEqual(-32602, res_p["error"]["code"], bad_params)
                    self.assertEqual(0, challenge_calls)

                # callbackUrl SSRF / security rejections -> 400/403, 0 challenges
                for bad_cb in (
                    f"http://{_CHATGPT_HOST}/cb",
                    "https://127.0.0.1/cb",
                    f"https://user:pass@{_CHATGPT_HOST}/cb",
                    f"https://{_CHATGPT_HOST}/cb#frag",
                    "https://evil.example.com/cb",
                ):
                    st_s, _, _ = rh.mcp(
                        "events/subscribe",
                        {
                            "name": mcp_events.EVENT_JOB_ASSIGNED,
                            "delivery": {"mode": "webhook", "callbackUrl": bad_cb, "secret": sec},
                        },
                        token=seeded["tokens"]["dot"],
                    )
                    self.assertIn(st_s, (400, 403), bad_cb)
                    self.assertEqual(0, challenge_calls)

                self.assertEqual([], ev_mgr.list_subscriptions("dot"))

                # Valid callbackUrl + SEP-3415 params -> 200
                before_ts = datetime.now(timezone.utc)
                cb_url = f"https://{_CHATGPT_HOST}/sep3415/hook"
                st_ok, _, res_ok = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "callbackUrl": cb_url, "secret": sec},
                        "arguments": {"team_id": "team-alpha"},
                        "ttlMs": 60000,
                        "cursor": "cur-0",
                        "maxAgeMs": 5000,
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_ok)
                self.assertEqual(1, challenge_calls)
                r_ok = res_ok["result"]
                self.assertEqual("complete", r_ok["resultType"])
                self.assertRegex(r_ok["id"], r"^sub_")
                self.assertEqual(r_ok["id"], r_ok["subscriptionId"])
                self.assertEqual("active", r_ok["status"])
                self.assertTrue(r_ok["refreshBefore"].endswith("Z"))
                parsed_rb = datetime.fromisoformat(r_ok["refreshBefore"].replace("Z", "+00:00"))
                self.assertGreater(parsed_rb, before_ts)
                self.assertEqual(r_ok["id"], r_ok["subscription"]["subscription_id"])
                self.assertEqual(cb_url, r_ok["subscription"]["delivery"]["url"])

                # Both url and callbackUrl matching -> 200
                st_both, _, res_both = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_CANCELLED,
                        "delivery": {"mode": "webhook", "url": cb_url, "callbackUrl": cb_url, "secret": sec},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_both)
                self.assertEqual("complete", res_both["result"]["resultType"])

                audit_text = Path(rh.server.audit.log_path).read_text(encoding="utf-8")
                for blob in (json.dumps(res_ok), json.dumps(res_both), audit_text):
                    self.assertNotIn("whsec_", blob)
                    self.assertNotIn(seeded["tokens"]["dot"], blob)

    def test_de17_events_unsubscribe_sep3415_id_and_cross_agent_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                ev_mgr.audit = rh.server.audit
                sec = _make_whsec(b"de17-secret-material-unsubscribe!!")
                _, _, r_a = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "callbackUrl": f"https://{_CHATGPT_HOST}/a", "secret": sec},
                    },
                    token=seeded["tokens"]["dot"],
                )
                _, _, r_b = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "webhook", "callbackUrl": f"https://{_CHATGPT_HOST}/b", "secret": sec},
                    },
                    token=seeded["tokens"]["dot_b"],
                )
                sub_a = r_a["result"]["id"]
                sub_b = r_b["result"]["id"]

                # Conflicting id and subscription_id -> 400 -32602, both remain active
                st_conf, _, res_conf = rh.mcp(
                    "events/unsubscribe",
                    {"id": sub_a, "subscription_id": sub_b},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(400, st_conf)
                self.assertEqual(-32602, res_conf["error"]["code"])
                self.assertEqual(1, len(ev_mgr.list_subscriptions("dot")))
                self.assertEqual(1, len(ev_mgr.list_subscriptions("dot_b")))

                # Cross-agent unsubscribe via params.id -> 403 CROSS_AGENT_FORBIDDEN
                st_x, _, res_x = rh.mcp("events/unsubscribe", {"id": sub_b}, token=seeded["tokens"]["dot"])
                self.assertEqual(403, st_x)
                self.assertEqual(-32003, res_x["error"]["code"])
                self.assertEqual("CROSS_AGENT_FORBIDDEN", res_x["error"]["data"]["code"])
                self.assertEqual(1, len(ev_mgr.list_subscriptions("dot_b")))

                # Valid unsubscribe via params.id -> 200
                st_u, _, res_u = rh.mcp("events/unsubscribe", {"id": sub_a}, token=seeded["tokens"]["dot"])
                self.assertEqual(200, st_u)
                r_u = res_u["result"]
                self.assertEqual("complete", r_u["resultType"])
                self.assertIs(True, r_u["ok"])
                self.assertIs(True, r_u["unsubscribed"])
                self.assertEqual(sub_a, r_u["id"])
                self.assertEqual(sub_a, r_u["subscription_id"])

                # Second unsubscribe -> 404 SUBSCRIPTION_NOT_FOUND & removed from events/list
                st_u2, _, res_u2 = rh.mcp("events/unsubscribe", {"id": sub_a}, token=seeded["tokens"]["dot"])
                self.assertEqual(404, st_u2)
                self.assertEqual("SUBSCRIPTION_NOT_FOUND", res_u2["error"]["data"]["code"])
                _, _, list_a = rh.mcp("events/list", {}, token=seeded["tokens"]["dot"])
                self.assertEqual([], list_a["result"]["subscriptions"])

    def test_de18_outbound_webhook_sep3415_payload_and_conditional_result_type(self) -> None:
        from datetime import datetime

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            deliveries: List[Dict[str, Any]] = []
            delivery_attempts = 0

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                nonlocal delivery_attempts
                payload = json.loads(body.decode("utf-8"))
                if payload.get("type") == "verification":
                    return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
                delivery_attempts += 1
                deliveries.append({"hdrs": dict(hdrs), "raw_body": body, "payload": payload})
                if delivery_attempts == 1:
                    return 500, b"transient"
                return 200, b"ok"

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                max_retries=1,
                retry_base_delay_sec=0.01,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            stderr_buf = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr_buf):
                with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                    ev_mgr.audit = rh.server.audit
                    sec = _make_whsec(b"de18-secret-material-webhook-id!!")
                    st_sub, _, res_sub = rh.mcp(
                        "events/subscribe",
                        {
                            "name": mcp_events.EVENT_JOB_ASSIGNED,
                            "delivery": {"mode": "webhook", "callbackUrl": f"https://{_CHATGPT_HOST}/ev", "secret": sec},
                        },
                        token=seeded["tokens"]["dot"],
                    )
                    self.assertEqual(200, st_sub)
                    sub_id = res_sub["result"]["id"]

                    ev_mgr.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "job-de18-1"})
                    deadline = time.monotonic() + 3.0
                    while ev_mgr.snapshot_metrics()["delivered"] < 1 and time.monotonic() < deadline:
                        time.sleep(0.02)
                    self.assertEqual(1, ev_mgr.snapshot_metrics()["delivered"])
                    self.assertEqual(2, len(deliveries))

                    for d in deliveries:
                        hdrs = {k.lower(): v for k, v in d["hdrs"].items()}
                        p = d["payload"]
                        self.assertTrue(mcp_events.verify_standard_webhook(sec, d["hdrs"], d["raw_body"]))
                        self.assertTrue(p["eventId"])
                        self.assertEqual(hdrs["webhook-id"], p["eventId"])
                        self.assertEqual(mcp_events.EVENT_JOB_ASSIGNED, p["name"])
                        self.assertEqual(p["name"], p["event"])
                        self.assertTrue(p["occurredAt"].endswith("Z"))
                        datetime.fromisoformat(p["occurredAt"].replace("Z", "+00:00"))
                        self.assertIn("timestamp", p)
                        self.assertEqual(sub_id, p["subscription_id"])
                        self.assertEqual("dot", p["agent_id"])
                        self.assertEqual({"job_id": "job-de18-1"}, p["data"])

                    # Conditional resultType for MCP 2026-07-28 vs MCP 1.x
                    meta_2026 = {"_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}}
                    st_tl2, _, res_tl2 = rh.mcp("tools/list", meta_2026, token=seeded["tokens"]["dot"])
                    self.assertEqual(200, st_tl2)
                    self.assertEqual("complete", res_tl2["result"]["resultType"])
                    self.assertIn("tools", res_tl2["result"])

                    st_tc2, _, res_tc2 = rh.mcp(
                        "tools/call",
                        {"name": "team_roster", "arguments": {}, **meta_2026},
                        token=seeded["tokens"]["dot"],
                    )
                    self.assertEqual(200, st_tc2)
                    self.assertEqual("complete", res_tc2["result"]["resultType"])
                    self.assertIn("content", res_tc2["result"])
                    self.assertIn("structuredContent", res_tc2["result"])

                    st_tl1, _, res_tl1 = rh.mcp("tools/list", {}, token=seeded["tokens"]["hark"])
                    self.assertEqual(200, st_tl1)
                    self.assertNotIn("resultType", res_tl1["result"])

                    st_tc1, _, res_tc1 = rh.mcp(
                        "tools/call",
                        {"name": "team_roster", "arguments": {}},
                        token=seeded["tokens"]["hark"],
                    )
                    self.assertEqual(200, st_tc1)
                    self.assertNotIn("resultType", res_tc1["result"])

            diag_lines = [
                json.loads(line)
                for line in stderr_buf.getvalue().splitlines()
                if line.strip().startswith("{") and '"hub_http_diag"' in line
            ]
            self.assertGreaterEqual(len(diag_lines), 1)
            expected_diag_keys = {
                "event",
                "method",
                "path_only",
                "status",
                "error_code",
                "ct_media",
                "has_te",
                "auth_scheme",
                "has_origin",
            }
            for rec in diag_lines:
                self.assertEqual(expected_diag_keys, set(rec.keys()))

    def test_de19_sep3415_verification_envelope_ua_headers_and_challenge_diag(self) -> None:
        import urllib.request

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            captured_reqs: List[Any] = []

            class _FakeResp:
                def __init__(self, status: int, data: bytes) -> None:
                    self.status = status
                    self._data = data

                def read(self, n: int = -1) -> bytes:
                    return self._data[:n] if n >= 0 else self._data

                def __enter__(self) -> "_FakeResp":
                    return self

                def __exit__(self, *args: Any) -> None:
                    return None

            class _FakeOpener:
                def open(self, req: Any, timeout: float = 5.0) -> _FakeResp:
                    captured_reqs.append(req)
                    return _FakeResp(200, b'{"ok":true}')

            with mock.patch("urllib.request.build_opener", return_value=_FakeOpener()) as mock_builder:
                st_def, body_def = mcp_events._default_http_post(
                    f"https://{_CHATGPT_HOST}/hook",
                    {"Content-Type": "application/json"},
                    b"{}",
                )
                self.assertEqual(200, st_def)
                self.assertEqual(b'{"ok":true}', body_def)
                opener_handlers = mock_builder.call_args[0]
                self.assertTrue(any(isinstance(h, urllib.request.ProxyHandler) for h in opener_handlers))
                self.assertTrue(any(isinstance(h, mcp_events._NoRedirectHandler) for h in opener_handlers))
                req_hdrs = {k.lower(): v for k, v in captured_reqs[-1].header_items()}
                self.assertEqual("AGY-Federation-Hub/1.0", req_hdrs.get("user-agent"))
                self.assertEqual("application/json", req_hdrs.get("accept"))

                # Respect explicit case-insensitive headers
                mcp_events._default_http_post(
                    f"https://{_CHATGPT_HOST}/hook",
                    {"user-agent": "Custom-UA/2.0", "ACCEPT": "application/problem+json"},
                    b"{}",
                )
                req_hdrs2 = {k.lower(): v for k, v in captured_reqs[-1].header_items()}
                self.assertEqual("Custom-UA/2.0", req_hdrs2.get("user-agent"))
                self.assertEqual("application/problem+json", req_hdrs2.get("accept"))

            mode: Dict[str, Any] = {"kind": "ok"}
            seen_challenges: List[Dict[str, Any]] = []

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                seen_challenges.append({"hdrs": dict(hdrs), "payload": payload})
                k = mode["kind"]
                if k == "net_error":
                    raise TimeoutError("simulated timeout with secret_should_not_leak")
                if k == "redirect":
                    return 302, b"redirect-body-secret"
                if k == "http_error":
                    return 403, b"cf-waf-denied-body"
                if k == "invalid_json":
                    return 200, b"not-json-body"
                if k == "mismatch":
                    return 200, json.dumps({"challenge": "wrong-nonce"}).encode("utf-8")
                return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            stderr_buf = io.StringIO()
            with mock.patch.object(sys, "stderr", stderr_buf):
                with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                    ev_mgr.audit = rh.server.audit
                    sec = _make_whsec(b"de19-secret-material-verification!")
                    sub_params = {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {
                            "mode": "webhook",
                            "callbackUrl": f"https://{_CHATGPT_HOST}/secret-path?tok=xyz",
                            "secret": sec,
                        },
                    }
                    for outcome in ("net_error", "redirect", "http_error", "invalid_json", "mismatch", "ok"):
                        mode["kind"] = outcome
                        st, _, _ = rh.mcp("events/subscribe", sub_params, token=seeded["tokens"]["dot"])
                        self.assertEqual(200 if outcome == "ok" else 400, st)

            # Verify strict SEP-3415 WebhookVerificationEnvelope & headers
            self.assertGreaterEqual(len(seen_challenges), 1)
            for item in seen_challenges:
                self.assertEqual({"type", "challenge"}, set(item["payload"].keys()))
                self.assertEqual("verification", item["payload"]["type"])
                self.assertEqual("application/json", item["hdrs"].get("Content-Type"))
                self.assertTrue(str(item["hdrs"].get("webhook-id") or "").startswith("msg_verification_"))

            diag_lines = [
                json.loads(line)
                for line in stderr_buf.getvalue().splitlines()
                if line.strip().startswith("{") and '"mcp_events_challenge_diag"' in line
            ]
            self.assertEqual(6, len(diag_lines))
            self.assertEqual(
                ["net_error", "redirect", "http_error", "invalid_json", "mismatch", "ok"],
                [d["outcome"] for d in diag_lines],
            )
            for d in diag_lines:
                self.assertEqual({"event", "outcome", "http_status", "host", "event_name"}, set(d.keys()))
                self.assertEqual(_CHATGPT_HOST, d["host"])
                self.assertEqual(mcp_events.EVENT_JOB_ASSIGNED, d["event_name"])
            diag_blob = stderr_buf.getvalue()
            for forbidden in ("whsec_", "secret-path", "tok=xyz", "cf-waf-denied-body", "wrong-nonce"):
                self.assertNotIn(forbidden, diag_blob)

    def test_de20_deterministic_upsert_optional_mode_and_composite_unsubscribe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                if payload.get("type") == "verification":
                    return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
                return 200, b"{}"

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                max_subscriptions_per_agent=1,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                ev_mgr.audit = rh.server.audit
                sec1 = _make_whsec(b"de20-secret-material-one-123456!!")
                sec2 = _make_whsec(b"de20-secret-material-two-123456!!")
                cb_url = f"https://{_CHATGPT_HOST}/sep3415/sub"

                # Invalid delivery.mode -> 400 INVALID_DELIVERY_MODE
                st_bad_mode, _, res_bad_mode = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": "sse", "callbackUrl": cb_url, "secret": sec1},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(400, st_bad_mode)
                self.assertEqual("INVALID_DELIVERY_MODE", res_bad_mode["error"]["data"]["code"])

                # Omitted delivery.mode defaults to "webhook" + canonical arguments
                st_1, _, res_1 = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"callbackUrl": cb_url, "secret": sec1},
                        "arguments": {"b": 2, "a": 1},
                        "ttlMs": 30000,
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_1)
                r1 = res_1["result"]
                self.assertRegex(r1["id"], r"^sub_[0-9a-f]{20}$")
                self.assertIsNone(r1["cursor"])
                self.assertIs(False, r1["truncated"])
                self.assertEqual("active", r1["status"])

                # Idempotent refresh with reordered arguments & new secret at quota=1 -> 200 (no 429)
                st_2, _, res_2 = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"mode": None, "url": cb_url, "secret": sec2},
                        "arguments": {"a": 1, "b": 2},
                        "ttlMs": 60000,
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_2)
                r2 = res_2["result"]
                self.assertEqual(r1["id"], r2["id"])
                self.assertEqual(r1["subscription"]["created_at"], r2["subscription"]["created_at"])

                # Different event or url hits quota=1 -> 429
                st_429, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_CANCELLED,
                        "delivery": {"callbackUrl": cb_url, "secret": sec2},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(429, st_429)

                # Different tenant dot_b gets distinct deterministic sub_id
                st_b, _, res_b = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"callbackUrl": cb_url, "secret": sec1},
                        "arguments": {"a": 1, "b": 2},
                    },
                    token=seeded["tokens"]["dot_b"],
                )
                self.assertEqual(200, st_b)
                self.assertNotEqual(r1["id"], res_b["result"]["id"])

                # Composite-key unsubscribe validation errors
                st_bad_ev, _, _ = rh.mcp(
                    "events/unsubscribe",
                    {"name": "unknown.event", "delivery": {"url": cb_url}},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(400, st_bad_ev)
                st_bad_args, _, _ = rh.mcp(
                    "events/unsubscribe",
                    {"name": mcp_events.EVENT_JOB_ASSIGNED, "delivery": {"url": cb_url}, "arguments": "bad"},
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(400, st_bad_args)
                st_conf, _, res_conf = rh.mcp(
                    "events/unsubscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"url": cb_url, "callbackUrl": f"https://{_CHATGPT_HOST}/other"},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(400, st_conf)
                self.assertEqual("INVALID_DELIVERY_URL_CONFLICT", res_conf["error"]["data"]["code"])

                # Missing both id and composite key -> 400 INVALID_SUBSCRIPTION_ID (-32602)
                st_empty, _, res_empty = rh.mcp("events/unsubscribe", {}, token=seeded["tokens"]["dot"])
                self.assertEqual(400, st_empty)
                self.assertEqual(-32602, res_empty["error"]["code"])
                self.assertEqual("INVALID_SUBSCRIPTION_ID", res_empty["error"]["data"]["code"])

                # Composite-key unsubscribe for dot -> 200 unsubscribed=True, dot_b unaffected
                st_cu1, _, res_cu1 = rh.mcp(
                    "events/unsubscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"url": cb_url},
                        "arguments": {"a": 1, "b": 2},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_cu1)
                self.assertIs(True, res_cu1["result"]["unsubscribed"])
                self.assertEqual(r1["id"], res_cu1["result"]["id"])
                self.assertEqual([], ev_mgr.list_subscriptions("dot"))
                self.assertEqual(1, len(ev_mgr.list_subscriptions("dot_b")))

                # Idempotent second composite-key unsubscribe -> 200 unsubscribed=False
                st_cu2, _, res_cu2 = rh.mcp(
                    "events/unsubscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"callbackUrl": cb_url},
                        "arguments": {"b": 2, "a": 1},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual(200, st_cu2)
                self.assertIs(False, res_cu2["result"]["unsubscribed"])
                self.assertEqual(1, len(ev_mgr.list_subscriptions("dot_b")))

    def test_de21_event_occurrence_timestamp_cursor_and_team_id_filter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, _clean_env({"AGY_BOT_BUS_DIR": tmp}), clear=True
        ):
            seeded = _seed_cluster(tmp)
            deliveries: List[Dict[str, Any]] = []

            def http_post(url: str, hdrs: Dict[str, str], body: bytes, **kwargs: Any) -> Tuple[int, bytes]:
                payload = json.loads(body.decode("utf-8"))
                if payload.get("type") == "verification":
                    return 200, json.dumps({"challenge": payload["challenge"]}).encode("utf-8")
                deliveries.append({"url": url, "hdrs": dict(hdrs), "raw_body": body, "payload": payload})
                return 200, b"ok"

            ev_mgr = mcp_events.McpEventsManager(
                bus_dir=tmp,
                dns_resolver=_fake_public_dns,
                http_post_fn=http_post,
            )
            with _RunningHub(tmp, mcp_events_manager=ev_mgr) as rh:
                ev_mgr.audit = rh.server.audit
                sec = _make_whsec(b"de21-secret-material-event-occur!!")
                # Sub 1: team_id = "team-alpha"
                st1, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"callbackUrl": f"https://{_CHATGPT_HOST}/alpha", "secret": sec},
                        "arguments": {"team_id": "team-alpha"},
                    },
                    token=seeded["tokens"]["dot"],
                )
                # Sub 2: no team_id filter
                st2, _, _ = rh.mcp(
                    "events/subscribe",
                    {
                        "name": mcp_events.EVENT_JOB_ASSIGNED,
                        "delivery": {"callbackUrl": f"https://{_CHATGPT_HOST}/all", "secret": sec},
                    },
                    token=seeded["tokens"]["dot"],
                )
                self.assertEqual((200, 200), (st1, st2))

                # Event for team-beta -> only /all receives it
                q1 = ev_mgr.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "j1", "team_id": "team-beta"})
                self.assertEqual(1, q1)
                # Event for team-alpha -> both /alpha and /all receive it
                q2 = ev_mgr.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "j2", "team_id": "team-alpha"})
                self.assertEqual(2, q2)
                # Event without team_id -> both /alpha and /all receive it
                q3 = ev_mgr.enqueue_event("dot", mcp_events.EVENT_JOB_ASSIGNED, {"job_id": "j3"})
                self.assertEqual(2, q3)

                deadline = time.monotonic() + 3.0
                while ev_mgr.snapshot_metrics()["delivered"] < 5 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertEqual(5, ev_mgr.snapshot_metrics()["delivered"])
                self.assertEqual(5, len(deliveries))

                alpha_jobs = {d["payload"]["data"]["job_id"] for d in deliveries if d["url"].endswith("/alpha")}
                all_jobs = {d["payload"]["data"]["job_id"] for d in deliveries if d["url"].endswith("/all")}
                self.assertEqual({"j2", "j3"}, alpha_jobs)
                self.assertEqual({"j1", "j2", "j3"}, all_jobs)

                for d in deliveries:
                    p = d["payload"]
                    self.assertTrue(mcp_events.verify_standard_webhook(sec, d["hdrs"], d["raw_body"]))
                    self.assertIsInstance(p["timestamp"], str)
                    self.assertTrue(p["timestamp"].endswith("Z"))
                    self.assertEqual(p["occurredAt"], p["timestamp"])
                    self.assertIn("cursor", p)
                    self.assertIsNone(p["cursor"])


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Wave 3 Contract Tests — Merge Bot Team & External Federation into Unified /bots (Prod-Release).

Covers W3-C1..W3-C8:
- W3-C1: Route compat (`/federation` & `/bots` zero-data 200 SPA fallback with no-store & CSP),
         nav convergence 9->8 (`federation-workbench` kept at `[1]` in desktop & `[0]` in MobileMoreSheet),
         lossless `/federation -> /bots` replaceState redirect, zero `new URLSearchParams(window.location.search)`
         in `App.tsx`, strict `?tab=members|teams` allowlist parsing & sanitization in `BotsView.tsx` /
         `federationHelpers.ts`, and `FederationWorkbenchView.tsx` updated to `onNavigate("bots")`.
- W3-C2: One-time Bearer token zero persistence (`localStorage`/`sessionStorage`/`document.cookie`/
         `workbench/state`/`console.log`), memory-only `setOneTimeToken(null)` cleanup across close,
         sub-tab/filter/member switch, navigate, and unmount; backend mint/rotate no-store & zero plaintext leak.
- W3-C3: Admin vs Readonly isolation in unified `BotsView` / `FederationAgentPanel` / `FederationTeamsPanel`
         plus live HTTP verification (`secret_ref == ""` + `has_secret_ref == True` and `GET /api/federation/audit` 403).
- W3-C4: Physical deletion of `FederationView.tsx` (zero remaining imports), complete removal of 3 hard locks
         (`FederationHardLockItem`, `hard_locks` in `types.ts`, `mockApi.ts`, and live `GET /api/federation/overview`),
         peer-equal registration defaults (no 5-level `trust_level` dropdown or `coordinator_peer`/`host_server_invoke`
         checkboxes in main form; optional `readonly_guest` in Advanced collapse), friendly Chinese `kind` labels,
         and strictly 2 main sub-tabs (`members`, `teams`).
- W3-C5: Local Bot zero regression (all 4 sub-tabs, `SOUL.md`/`RULES.md`/`MEMORY.md` 24 KiB + `expected_rev` 409,
         own & catalog Skills + coordinator aggregation, memory stats + safe reload double-confirm & 15s cooldown,
         `cfgReqSeqRef`/`profReqSeqRef`/`skillReqSeqRef`/`isDirtyRef`/`profDirtyRef`) + strict drawer isolation
         when selecting an external federated Bot (`selectedLocalHandle === null`).
- W3-C6: Unified multi-team candidate pool merging local bots + non-revoked external bots, handle normalization
         (strip leading `@`, lowercase), revoked exclusion, legacy hard-lock warning banner removed while backend
         `_annotate_team_warnings()` stays intact, and `App.tsx` passes `botsEventVer`, `federationEventVer`, `onNavigate`.
- W3-C7: Zero XSS sinks, `webui/package.json` strictly 3 deps, `mockApi.ts` export parity, zero strict
         `security_audit` findings across Wave 3 files.
- W3-C8: Protected files untouched, `export_public.py` registration & `is_public_core` coverage verified.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

try:
    from aiohttp.test_utils import TestClient, TestServer

    HAS_AIOHTTP = True
except ImportError:  # pragma: no cover - system python without studio venv
    TestClient = None  # type: ignore[assignment,misc]
    TestServer = None  # type: ignore[assignment,misc]
    HAS_AIOHTTP = False

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import security_audit  # noqa: E402

if HAS_AIOHTTP:
    from bridge import federation_registry  # noqa: E402
    from studio.auth import (  # noqa: E402
        SESSION_COOKIE_NAME,
        StudioAuthManager,
        hash_password_scrypt,
        save_users_file_atomic,
    )
    from studio.data_sources import StudioDataSources  # noqa: E402
    from studio.server import create_app  # noqa: E402

WEBUI_ROOT = REPO_ROOT / "webui"
WEBUI_SRC = WEBUI_ROOT / "src"
FORBIDDEN_HOME = "/" + "home" + "/" + "ubuntu"
TEST_PASS_ADMIN = "EXAMPLE_W3_ADMIN_PASS_01"
TEST_PASS_RO = "EXAMPLE_W3_RO_PASS_01"

WAVE3_FRONTEND_FILES = (
    "webui/src/components/BotsView.tsx",
    "webui/src/components/FederationAgentPanel.tsx",
    "webui/src/components/FederationTeamsPanel.tsx",
    "webui/src/components/federationHelpers.ts",
)


class TestWave3HttpContracts(unittest.IsolatedAsyncioTestCase):
    """Live HTTP verification for W3-C1, W3-C2, W3-C3, and W3-C4."""

    async def asyncSetUp(self) -> None:
        if not HAS_AIOHTTP:
            self.skipTest("aiohttp required for live HTTP Wave 3 tests")
        self._tmp = tempfile.TemporaryDirectory(prefix="agy-w3-http-")
        root = Path(self._tmp.name)
        self.bus_dir = root / "bus"
        self.bus_dir.mkdir(parents=True, exist_ok=True)
        users_path = root / "users.json"
        now_i = int(time.time())
        save_users_file_atomic(
            users_path,
            {
                "admin": {
                    "username": "admin",
                    "role": "admin",
                    "bot": "main",
                    "user_id": 111111111,
                    "password_hash": hash_password_scrypt(TEST_PASS_ADMIN),
                    "must_change_password": False,
                    "enabled": True,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
                "viewer": {
                    "username": "viewer",
                    "role": "readonly",
                    "bot": "main",
                    "user_id": 222222222,
                    "password_hash": hash_password_scrypt(TEST_PASS_RO),
                    "must_change_password": False,
                    "enabled": True,
                    "password_version": 1,
                    "created_at": now_i,
                    "updated_at": now_i,
                },
            },
        )
        dist_dir = root / "dist"
        dist_dir.mkdir(parents=True, exist_ok=True)
        (dist_dir / "index.html").write_text(
            "<!doctype html><html><head><title>AGY Studio</title></head><body><div id='root'></div></body></html>",
            encoding="utf-8",
        )
        clean_env = dict(os.environ)
        for k in (
            "AGY_UNTRUSTED_SESSION",
            "AGY_MEMORY_READONLY",
            "AGY_RBAC_ROLE",
            "AGY_AGENT_ORIGIN",
            "AGY_TRUST_LEVEL",
            "AGY_BOT_BUS_ROLE",
        ):
            clean_env.pop(k, None)
        clean_env.update(
            {
                "AGY_STUDIO_AUTH_MODE": "password",
                "AGY_STUDIO_USERS_FILE": str(users_path),
                "AGY_STUDIO_SECRET_FILE": str(root / "studio.secret"),
                "AGY_STUDIO_BUS_DIR": str(self.bus_dir),
                "AGY_STUDIO_DIST_DIR": str(dist_dir),
                "AGY_BOT_BUS_DIR": str(self.bus_dir),
            }
        )
        self._env_patch = mock.patch.dict(os.environ, clean_env, clear=True)
        self._env_patch.start()
        bridge_dir = root / "bridge"
        bridge_dir.mkdir(parents=True, exist_ok=True)
        (bridge_dir / ".env").write_text(
            "AGY_TG_BOT_TOKEN=123456789:EXAMPLE_W3_TEST_TOKEN_0001\n"
            "AGY_TG_ALLOWED_CHATS=111111111,222222222\n"
            "AGY_TG_ADMIN_USERS=111111111\n"
            "AGY_TG_READONLY_USERS=222222222\n",
            encoding="utf-8",
        )
        auth_mgr = StudioAuthManager(
            auth_mode="password",
            config_dir=root / "studio_cfg",
            bridge_dir=bridge_dir,
            users_file=users_path,
        )
        ds = StudioDataSources(bus_dir=self.bus_dir)
        self.app = create_app(
            auth_mgr=auth_mgr,
            data_sources=ds,
            static_dist_dir=dist_dir,
            audit_log_path=root / "audit.jsonl",
        )
        self.server = TestServer(self.app)
        self.client = TestClient(self.server)
        await self.client.start_server()

    async def asyncTearDown(self) -> None:
        await self.client.close()
        self._env_patch.stop()
        self._tmp.cleanup()

    def _origin(self) -> str:
        return f"http://{self.server.host}:{self.server.port}"

    async def _login(self, username: str, password: str) -> tuple[str, str]:
        resp = await self.client.post(
            "/api/auth/login",
            headers={"Origin": self._origin()},
            json={"username": username, "password": password},
        )
        self.assertEqual(resp.status, 200)
        data = await resp.json()
        cookie = resp.cookies.get(SESSION_COOKIE_NAME)
        self.assertIsNotNone(cookie)
        return cookie.value, str(data["csrf_token"])

    async def test_w3_c1_spa_routes_bots_and_federation_zero_data_no_store_csp(self) -> None:
        routes = (
            "/federation",
            "/bots",
            "/bots?tab=members",
            "/bots?tab=teams",
            "/bots?tab=<script>alert(1)</script>",
        )
        for route in routes:
            resp = await self.client.get(route)
            self.assertEqual(resp.status, 200, f"Expected 200 for {route}, got {resp.status}")
            self.assertIn("text/html", resp.headers.get("Content-Type", ""))
            self.assertEqual(resp.headers.get("Cache-Control"), "no-store, max-age=0")
            self.assertIn("script-src 'self'", resp.headers.get("Content-Security-Policy", ""))
            body = await resp.text()
            self.assertIn("<div id='root'></div>", body)
            self.assertNotIn("<script>alert(1)</script>", body)
            self.assertNotIn(TEST_PASS_ADMIN, body)

    async def test_w3_c2_c3_c4_overview_no_hard_locks_readonly_isolation_and_token_no_store(self) -> None:
        owner = federation_registry.make_owner_auth("owner")
        ref_path = "/".join(("lv1", "services", "w3-peer-demo")) + "#api_key"
        federation_registry.register_agent(
            "w3_peer_bot",
            kind="hermes_remote",
            endpoint_url="https://peer.example.com",
            secret_ref=ref_path,
            trust_level="remote_trusted",
            owner_auth=owner,
            bus_dir=str(self.bus_dir),
        )

        # Admin overview drops hard_locks completely and shows secret_ref
        admin_cookie, admin_csrf = await self._login("admin", TEST_PASS_ADMIN)
        admin_headers = {
            "Cookie": f"{SESSION_COOKIE_NAME}={admin_cookie}",
            "Origin": self._origin(),
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
            "X-Studio-CSRF": admin_csrf,
        }
        r_ov_admin = await self.client.get("/api/federation/overview", headers=admin_headers)
        self.assertEqual(r_ov_admin.status, 200)
        ov_admin = await r_ov_admin.json()
        self.assertTrue(ov_admin["ok"])
        self.assertNotIn("hard_locks", ov_admin)
        self.assertEqual(ov_admin["agents"][0]["secret_ref"], ref_path)
        self.assertTrue(ov_admin["agents"][0]["has_secret_ref"])

        # Token mint & rotate keep no-store + Pragma: no-cache and zero plaintext in overview
        r_mint = await self.client.post(
            "/api/federation/agents/w3_peer_bot/tokens",
            headers=admin_headers,
            json={"label": "w3-check"},
        )
        self.assertEqual(r_mint.status, 200)
        self.assertEqual(r_mint.headers.get("Cache-Control"), "no-store, max-age=0")
        self.assertEqual(r_mint.headers.get("Pragma"), "no-cache")
        mint_data = await r_mint.json()
        raw_token = mint_data["token"]
        self.assertTrue(raw_token.startswith("agy_fed_"))

        r_rot = await self.client.post(
            "/api/federation/agents/w3_peer_bot/rotate",
            headers=admin_headers,
            json={"label": "w3-rot", "revoke_existing": True},
        )
        self.assertEqual(r_rot.status, 200)
        self.assertEqual(r_rot.headers.get("Cache-Control"), "no-store, max-age=0")
        self.assertEqual(r_rot.headers.get("Pragma"), "no-cache")
        rot_token = (await r_rot.json())["token"]

        r_ov_after = await self.client.get("/api/federation/overview", headers=admin_headers)
        ov_text = await r_ov_after.text()
        self.assertNotIn(raw_token, ov_text)
        self.assertNotIn(rot_token, ov_text)

        # Readonly sees secret_ref == "" (with has_secret_ref: True) and audit returns 403
        ro_cookie, _ = await self._login("viewer", TEST_PASS_RO)
        ro_headers = {"Cookie": f"{SESSION_COOKIE_NAME}={ro_cookie}"}
        r_ov_ro = await self.client.get("/api/federation/overview", headers=ro_headers)
        self.assertEqual(r_ov_ro.status, 200)
        ov_ro = await r_ov_ro.json()
        self.assertNotIn("hard_locks", ov_ro)
        self.assertEqual(ov_ro["agents"][0]["secret_ref"], "")
        self.assertTrue(ov_ro["agents"][0]["has_secret_ref"])

        r_audit_ro = await self.client.get("/api/federation/audit", headers=ro_headers)
        self.assertEqual(r_audit_ro.status, 403)


class TestWave3WebuiContracts(unittest.TestCase):
    """Static + Node behavioral verification for W3-C1..W3-C8."""

    def test_w3_c1_nav_convergence_9_to_8_route_redirect_and_query_allowlist(self) -> None:
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        # Redline: NO new URLSearchParams(window.location.search) in App.tsx
        self.assertNotIn("new URLSearchParams(window.location.search)", app_src)
        # /federation redirects via replaceState to /bots
        self.assertIn('if (path === "federation")', app_src)
        self.assertIn('redirectUrl: "/bots"', app_src)
        self.assertIn("window.history.replaceState", app_src)
        self.assertIn('window.addEventListener("popstate"', app_src)

        # Desktop nav final 7 items (Wave 4 merged federation-workbench into /workspace)
        m_desk = re.search(r"const DESKTOP_NAV_ITEMS[\s\S]*?\];", app_src)
        self.assertIsNotNone(m_desk)
        desk_ids = re.findall(r'id:\s*"([a-z-]+)"', m_desk.group(0))
        self.assertEqual(
            desk_ids,
            [
                "workspace",
                "attention",
                "schedules",
                "bots",
                "models",
                "openbao",
                "overview",
                "settings",
            ],
        )
        self.assertEqual(len(desk_ids), 8)
        self.assertNotIn("federation", desk_ids)
        self.assertNotIn("federation-workbench", desk_ids)

        # Mobile primary tabs unchanged & MobileMoreSheet current 5 items
        m_mob = re.search(r"const MOBILE_PRIMARY_TABS[\s\S]*?\];", app_src)
        self.assertIsNotNone(m_mob)
        mob_ids = re.findall(r'id:\s*"([a-z-]+)"', m_mob.group(0))
        self.assertEqual(mob_ids, ["workspace", "attention", "browser", "bots"])

        sheet_src = (WEBUI_SRC / "components" / "MobileMoreSheet.tsx").read_text(encoding="utf-8")
        m_sheet = re.search(r"const SHEET_ITEMS[\s\S]*?\];", sheet_src)
        self.assertIsNotNone(m_sheet)
        sheet_ids = re.findall(r'id:\s*"([a-z-]+)"', m_sheet.group(0))
        self.assertEqual(sheet_ids, ["schedules", "models", "openbao", "overview", "settings"])

        # Narrowed NavTab type removes "federation" and "federation-workbench"
        types_src = (WEBUI_SRC / "types.ts").read_text(encoding="utf-8")
        m_navtab = re.search(r"export type NavTab =[\s\S]*?;", types_src)
        self.assertIsNotNone(m_navtab)
        nav_vals = set(re.findall(r'"([a-z-]+)"', m_navtab.group(0)))
        self.assertNotIn("federation", nav_vals)
        self.assertNotIn("federation-workbench", nav_vals)
        self.assertEqual(
            nav_vals,
            {
                "workspace",
                "attention",
                "schedules",
                "bots",
                "models",
                "openbao",
                "overview",
                "settings",
                "browser",
            },
        )

        # Zero remaining onNavigate("federation" | "federation-workbench") across webui/src & FederationPane points to "bots"
        bad_nav_re = re.compile(r'onNavigate\??\(\s*"(federation|federation-workbench)"')
        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            txt = fp.read_text(encoding="utf-8")
            self.assertIsNone(bad_nav_re.search(txt), f"Stale onNavigate target in {fp}")
        wb_src = (WEBUI_SRC / "components" / "FederationPane.tsx").read_text(encoding="utf-8")
        self.assertGreaterEqual(wb_src.count('onNavigate("bots")'), 2)

        # Preserved auth bootstrap order
        self.assertLess(app_src.index("await fetchMe()"), app_src.index('if (detectedMode === "password")'))
        self.assertLess(
            app_src.index('if (detectedMode === "password")'),
            app_src.index("const sdkPromise = loadTelegramSdkOnce()"),
        )

    def test_w3_c1_c4_c6_node_behavioral_helpers(self) -> None:
        helpers_path = WEBUI_SRC / "components" / "federationHelpers.ts"
        ts_pkg = WEBUI_ROOT / "node_modules" / "typescript"
        js_probe = r"""
const fs = require("fs");
const nodeModule = require("module");
let tsSrc = fs.readFileSync(process.argv[1], "utf8");
// Strip import type block for standalone eval
tsSrc = tsSrc.replace(/^import type[\s\S]*?;\n/m, "");
let jsCode;
if (fs.existsSync(process.argv[2])) {
  const ts = require(process.argv[2]);
  jsCode = ts.transpileModule(tsSrc, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
} else if (typeof nodeModule.stripTypeScriptTypes === "function") {
  jsCode =
    nodeModule.stripTypeScriptTypes(tsSrc).replace(/^export\s+/gm, "") +
    "\nmodule.exports = { normalizeBotsSubTab, parseBotsLocation, formatFederationKindLabel, normalizeBotIdForTeam, parseTeamAgentCsv, buildUnifiedTeamCandidates };\n";
} else {
  throw new Error("Neither typescript nor stripTypeScriptTypes available");
}
const mod = { exports: {} };
new Function("module", "exports", "URLSearchParams", jsCode)(mod, mod.exports, URLSearchParams);
const {
  normalizeBotsSubTab,
  parseBotsLocation,
  formatFederationKindLabel,
  normalizeBotIdForTeam,
  parseTeamAgentCsv,
  buildUnifiedTeamCandidates,
} = mod.exports;

// 1. W3-C1: ?tab= allowlist & fail-closed sanitization
for (const bad of ["<script>alert(1)</script>", "__proto__", "constructor", "../../etc/passwd", "audit", "TEAMS", ""]) {
  const n = normalizeBotsSubTab(bad);
  if (n.tab !== "members" || n.isValid !== false) {
    throw new Error("Expected fail-closed members for " + JSON.stringify(bad));
  }
  const p = parseBotsLocation("?tab=" + encodeURIComponent(bad));
  if (p.tab !== "members" || p.needsCleanUrl !== true) {
    throw new Error("Expected clean URL for " + JSON.stringify(bad));
  }
}
for (const ok of ["members", "teams"]) {
  const p = parseBotsLocation("?tab=" + ok);
  if (p.tab !== ok || p.needsCleanUrl !== false) {
    throw new Error("Expected valid tab " + ok);
  }
}
const extra = parseBotsLocation("?tab=teams&inject=1");
if (extra.tab !== "teams" || extra.needsCleanUrl !== true) {
  throw new Error("Expected extra param sanitization");
}
const demoHash = parseBotsLocation("", "#/bots?tab=teams");
if (demoHash.tab !== "teams" || demoHash.needsCleanUrl !== false) {
  throw new Error("Expected demo hash #/bots?tab=teams to parse");
}

// 2. W3-C4: Friendly Chinese kind labels (no raw enum leaking)
for (const [k, tr, drv] of [
  ["mcp_inbound_only", "mcp_inbound", "mcp_inbound_only"],
  ["http_a2a", "http_push", "http_external"],
  ["http_a2a", "pull_worker", "pull_worker"],
  ["pull_worker", "", ""],
  ["hermes_local", "local_cli", "hermes_local"],
  ["hermes_remote", "hermes_api", "hermes_remote"],
  ["muse_remote", "http_push", "http_external"],
]) {
  const label = formatFederationKindLabel(k, tr, drv);
  if (!label || /mcp_inbound_only|http_a2a|pull_worker|hermes_local|hermes_remote|muse_remote/.test(label)) {
    throw new Error("Unfriendly raw kind label: " + label);
  }
}

// 3. W3-C6: Handle normalization & unified candidate pool excluding revoked
const atSign = String.fromCharCode(64);
if (normalizeBotIdForTeam("  " + atSign + "Main_Bot ") !== "main_bot") {
  throw new Error("Failed handle normalization");
}
const csv = parseTeamAgentCsv(atSign + "Lead_Bot, worker_a  " + atSign + "LEAD_BOT, , ");
if (csv.join(",") !== "lead_bot,worker_a") {
  throw new Error("Unexpected CSV parse: " + JSON.stringify(csv));
}
const cands = buildUnifiedTeamCandidates(
  [
    { handle: atSign + "Lead_Bot", display_name: "Lead", role: "coordinator", online: true },
    { handle: atSign + "Worker_Bot", display_name: "Worker", role: "worker", online: false },
  ],
  [
    { agent_id: "hermes_ok", display_name: "Hermes OK", kind: "hermes_remote", transport: "hermes_api", driver: "hermes_remote", enabled: true, revoked: false },
    { agent_id: "hermes_revoked", display_name: "Revoked", kind: "hermes_remote", transport: "hermes_api", driver: "hermes_remote", enabled: false, revoked: true },
  ]
);
const ids = cands.map((c) => c.id);
if (ids.join(",") !== "lead_bot,worker_bot,hermes_ok") {
  throw new Error("Unexpected candidate IDs: " + JSON.stringify(ids));
}
if (ids.includes("hermes_revoked")) {
  throw new Error("Revoked agent leaked into candidate pool");
}

console.log("WAVE3_HELPERS_BEHAVIOR_OK");
"""
        proc = subprocess.run(
            ["node", "-e", js_probe, str(helpers_path), str(ts_pkg)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("WAVE3_HELPERS_BEHAVIOR_OK", proc.stdout)

    def test_w3_c2_c4_deleted_federation_view_no_hard_locks_and_zero_persistence(self) -> None:
        # FederationView.tsx physically deleted & zero remaining refs across webui/src
        self.assertFalse((WEBUI_SRC / "components" / "FederationView.tsx").exists())
        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            txt = fp.read_text(encoding="utf-8")
            self.assertNotIn("FederationView", txt, f"Residual FederationView in {fp}")
            self.assertNotIn("FederationHardLockItem", txt, f"Residual FederationHardLockItem in {fp}")
            self.assertNotIn("hard_locks", txt, f"Residual hard_locks in {fp}")
            self.assertNotIn("三把防自我提权硬锁", txt, f"Residual 3-hard-locks copy in {fp}")
            self.assertNotIn("最小权限安全提示（未执行静默自动提权）", txt, f"Residual hard-lock warning in {fp}")

        # Zero forbidden sinks across all Wave 3 frontend components
        for rel in WAVE3_FRONTEND_FILES:
            src = (REPO_ROOT / rel).read_text(encoding="utf-8")
            for sink in (
                "localStorage",
                "sessionStorage",
                "document.cookie",
                "workbench/state",
                "console.log",
                "dangerouslySetInnerHTML",
                "innerHTML",
                "<script",
                "eval(",
                "new Function",
                "unp" + "kg" + "." + "com",
                "cdn." + "jsdelivr",
                "cdnjs." + "cloudflare",
                FORBIDDEN_HOME,
            ):
                self.assertNotIn(sink, src, f"Forbidden sink {sink!r} in {rel}")

        # Registration form: no 5-level trust_level dropdown & no coordinator_peer/host_server_invoke UI checkboxes
        agent_panel = (WEBUI_SRC / "components" / "FederationAgentPanel.tsx").read_text(encoding="utf-8")
        self.assertNotIn("TRUST_LEVEL_OPTIONS", agent_panel)
        self.assertNotIn("与总指挥平权", agent_panel)
        self.assertNotIn("允许调用本机服务器", agent_panel)
        self.assertIn("readonly_guest", agent_panel)
        self.assertIn("高级设置", agent_panel)

        # BotsView: strictly 2 main sub-tabs (members, teams), token zeroed on multiple exit paths
        bots_src = (WEBUI_SRC / "components" / "BotsView.tsx").read_text(encoding="utf-8")
        self.assertIn('data-testid="bots-subtab-members"', bots_src)
        self.assertIn('data-testid="bots-subtab-teams"', bots_src)
        self.assertNotIn('subTab === "audit"', bots_src)
        self.assertGreaterEqual(bots_src.count("setOneTimeToken(null)"), 7)

    def test_w3_c5_c6_local_bot_zero_regression_and_app_prop_wiring(self) -> None:
        bots_src = (WEBUI_SRC / "components" / "BotsView.tsx").read_text(encoding="utf-8")
        # Local bot 4 tabs & race guards preserved
        for marker in (
            "SOUL.md",
            "RULES.md",
            "MEMORY.md",
            "expected_rev",
            "cfgReqSeqRef",
            "profReqSeqRef",
            "skillReqSeqRef",
            "isDirtyRef",
            "profDirtyRef",
            "allowlist",
            "安全热重载",
            "selectedLocalHandle",
            "buildUnifiedTeamCandidates",
        ):
            self.assertIn(marker, bots_src, f"Missing local/unified marker {marker!r} in BotsView.tsx")

        # App.tsx wires botsEventVer, federationEventVer, and onNavigate into BotsView
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        m_bots = re.search(r"<BotsView[\s\S]*?/>", app_src)
        self.assertIsNotNone(m_bots)
        bots_jsx = m_bots.group(0)
        self.assertIn("botsEventVer={botsEventVer}", bots_jsx)
        self.assertIn("federationEventVer={federationEventVer}", bots_jsx)
        self.assertIn("onNavigate={handleNavigate}", bots_jsx)
        self.assertIn("onSessionRevoked={handleSessionRevoked}", bots_jsx)

        # Backend _annotate_team_warnings remains intact
        fed_svc = (REPO_ROOT / "studio" / "federation_service.py").read_text(encoding="utf-8")
        self.assertIn("def _annotate_team_warnings", fed_svc)
        self.assertNotIn('"hard_locks": []', fed_svc)

    def test_w3_c7_c8_deps_security_audit_and_export_public(self) -> None:
        pkg = json.loads((WEBUI_ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(set((pkg.get("dependencies") or {}).keys()), {"lucide-react", "react", "react-dom"})

        # Strict security_audit scan on all touched/created Wave 3 files
        for rel in (
            *WAVE3_FRONTEND_FILES,
            "webui/src/App.tsx",
            "webui/src/components/MobileMoreSheet.tsx",
            "webui/src/components/FederationPane.tsx",
            "webui/src/components/WorkspaceView.tsx",
            "webui/src/types.ts",
            "webui/src/demo/mockApi.ts",
            "studio/federation_service.py",
        ):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            hits = security_audit.scan_text(txt, rel, strict=True)
            self.assertEqual(hits, [], f"Expected 0 strict security_audit hits in {rel}, got: {hits[:5]}")

        # Export public whitelist coverage
        export_script = REPO_ROOT / "scripts" / "export_public.py"
        if export_script.is_file():
            import export_public  # noqa: E402

            self.assertIn("tests/test_studio_webui_wave3.py", export_public.CORE_SYNC_EXACT)
            self.assertTrue(export_public.is_public_core("tests/test_studio_webui_wave3.py"))
            for rel in WAVE3_FRONTEND_FILES:
                self.assertTrue(export_public.is_public_core(rel), f"is_public_core({rel!r}) returned False")


if __name__ == "__main__":
    unittest.main()

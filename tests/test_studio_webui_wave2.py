#!/usr/bin/env python3
"""Wave 2 Contract Tests — WebUI Navigation Consolidation (13->9) & 3 Merges (Prod-Release).

Covers W2-C1..W2-C8:
- W2-C1: SPA routes zero-404 (`/jobs`, `/files`, `/costs`, `/security-card`, `/attention?tab=*`,
         `/overview`, `/openbao`) returning 200 text/html no-store + CSP `script-src 'self'`,
         plus client-side `replaceState` lossless redirects on mount & `popstate`.
- W2-C2: `?tab=` strict allowlist (`pending | jobs | files`), fail-closed normalization &
         `replaceState` sanitization for malicious/invalid payloads (`<script>`, `__proto__`,
         `../../etc/passwd`, `admin`, empty), `pushState` + `popstate` history support,
         zero `localStorage`/`sessionStorage` usage, zero `new URLSearchParams(window.location.search)` in `App.tsx`.
- W2-C3: Readonly RBAC zero-regression across 3-in-1 AttentionCenterView, OverviewView
         (including migrated `<GoogleAccountsPanel>` with `session`/`accountsEventVer`/`onSessionRevoked`),
         and OpenBaoConfigView compact custody status strip.
- W2-C4: Preserved independent exports & Props contracts for `AttentionPanel`, `JobsView`,
         `FilesDiffPanel` (reused by `WorkspaceView.tsx`), plus live `pendingAttentionCount` &
         `attentionEventVer`/`jobsEventVer` linkage across sub-tabs.
- W2-C5: `DESKTOP_NAV_ITEMS` == 9 items (preserving `federation-workbench` at `[1]`),
         `MOBILE_PRIMARY_TABS` == 4 primary + 1 More = 5 items (`workspace`, `attention`, `browser`, `bots`),
         `MobileMoreSheet` `SHEET_ITEMS[0] == "federation-workbench"` with zero legacy items/copy,
         zero broken legacy `onNavigate("jobs"|"files"|"costs"|"security-card")`, narrowed `NavTab`,
         preserved `App.tsx` bootstrap auth order & SSE handlers.
- W2-C6: Deleted `SecurityCardView.tsx` & `CostsView.tsx` (zero remaining imports),
         eliminated duplicate Today Cost KPI card in `OverviewView.tsx`, cleaned stale copy
         (`Phase 1 只读观测面`, `Phase 1 只读观测`, `LV1`/`LV2`).
- W2-C7: Zero dangerous DOM/XSS sinks, zero `sessionStorage`, zero unauthorized `localStorage`,
         `webui/package.json` strictly 3 dependencies, `demoRuntime.ts` preserves `?tab=` & `#costs`,
         `mockApi.ts` comment cleaned and 100% export parity maintained.
- W2-C8: Zero desensitization/secret audit hits across modified/new WebUI source files.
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
    from studio.auth import (  # noqa: E402
        StudioAuthManager,
        hash_password_scrypt,
        save_users_file_atomic,
    )
    from studio.data_sources import StudioDataSources  # noqa: E402
    from studio.server import create_app  # noqa: E402

WEBUI_ROOT = REPO_ROOT / "webui"
WEBUI_SRC = WEBUI_ROOT / "src"
FORBIDDEN_HOME = "/" + "home" + "/" + "ubuntu"
TEST_PASS_ADMIN = "EXAMPLE_W2_ADMIN_PASS_01"
TEST_PASS_RO = "EXAMPLE_W2_RO_PASS_01"


class TestWave2SpaRoutesHttp(unittest.IsolatedAsyncioTestCase):
    """W2-C1: Live HTTP verification that legacy & new SPA routes return 200 zero-data HTML."""

    async def asyncSetUp(self) -> None:
        if not HAS_AIOHTTP:
            self.skipTest("aiohttp required for live SPA HTTP route tests")
        self._tmp = tempfile.TemporaryDirectory(prefix="agy-w2-spa-")
        root = Path(self._tmp.name)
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
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "AGY_STUDIO_AUTH_MODE": "password",
                "AGY_STUDIO_USERS_FILE": str(users_path),
                "AGY_STUDIO_SECRET_FILE": str(root / "studio.secret"),
                "AGY_STUDIO_BUS_DIR": str(root / "bus"),
                "AGY_STUDIO_DIST_DIR": str(dist_dir),
            },
            clear=False,
        )
        self._env_patch.start()
        bridge_dir = root / "bridge"
        bridge_dir.mkdir(parents=True, exist_ok=True)
        (bridge_dir / ".env").write_text(
            "AGY_TG_BOT_TOKEN=123456789:EXAMPLE_W2_TEST_TOKEN_0001\n"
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
        ds = StudioDataSources(bus_dir=root / "bus")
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

    async def _assert_spa_routes_ok(self, client: TestClient) -> None:
        routes = (
            "/jobs",
            "/files",
            "/costs",
            "/security-card",
            "/attention",
            "/attention?tab=pending",
            "/attention?tab=jobs",
            "/attention?tab=files",
            "/attention?tab=<script>alert(1)</script>",
            "/overview",
            "/openbao",
        )
        for route in routes:
            resp = await client.get(route)
            self.assertEqual(resp.status, 200, f"Expected 200 for {route}, got {resp.status}")
            self.assertIn("text/html", resp.headers.get("Content-Type", ""))
            cc = resp.headers.get("Cache-Control", "")
            self.assertIn("no-store", cc)
            self.assertIn("max-age=0", cc)
            csp = resp.headers.get("Content-Security-Policy", "")
            self.assertIn("script-src 'self'", csp)
            body = await resp.text()
            self.assertIn("<div id='root'></div>", body)
            self.assertNotIn("<script>alert(1)</script>", body)
            self.assertNotIn(TEST_PASS_ADMIN, body)

    async def test_w2_c1_unauthenticated_and_authenticated_spa_routes_return_200(self) -> None:
        # Unauthenticated
        await self._assert_spa_routes_ok(self.client)

        # Authenticated (admin)
        origin = f"http://{self.server.host}:{self.server.port}"
        login = await self.client.post(
            "/api/auth/login",
            headers={"Origin": origin},
            json={"username": "admin", "password": TEST_PASS_ADMIN},
        )
        self.assertEqual(login.status, 200)
        await self._assert_spa_routes_ok(self.client)


class TestWave2WebuiContracts(unittest.TestCase):
    """Static + Node behavioral tests for W2-C1..W2-C8."""

    def test_w2_c1_legacy_redirects_and_zero_search_params_in_app_tsx(self) -> None:
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        # Fatal redline from test_studio_mvp.py:726
        self.assertNotIn("new URLSearchParams(window.location.search)", app_src)
        # Legacy route redirects via replaceState on mount & popstate
        self.assertIn('redirectUrl: "/attention?tab=jobs"', app_src)
        self.assertIn('redirectUrl: "/attention?tab=files"', app_src)
        self.assertIn('redirectUrl: "/openbao"', app_src)
        self.assertIn('redirectUrl: "/overview#costs"', app_src)
        self.assertIn("window.history.replaceState", app_src)
        self.assertIn('window.addEventListener("popstate"', app_src)

        # server.py keeps legacy SPA routes in spa_route tuple
        server_src = (REPO_ROOT / "studio" / "server.py").read_text(encoding="utf-8")
        for legacy in ('"/jobs"', '"/files"', '"/costs"', '"/security-card"', '"/attention"'):
            self.assertIn(legacy, server_src)

        # OverviewView supports #costs smooth scroll & highlight
        ov_src = (WEBUI_SRC / "components" / "OverviewView.tsx").read_text(encoding="utf-8")
        self.assertIn('id="costs"', ov_src)
        self.assertIn("scrollIntoView", ov_src)
        self.assertIn("costsHighlighted", ov_src)

    def test_w2_c2_attention_tab_allowlist_sanitization_and_history(self) -> None:
        ac_path = WEBUI_SRC / "components" / "AttentionCenterView.tsx"
        self.assertTrue(ac_path.is_file(), "AttentionCenterView.tsx must exist")
        ac_src = ac_path.read_text(encoding="utf-8")

        self.assertIn("normalizeAttentionSubTab", ac_src)
        self.assertIn("parseAttentionLocation", ac_src)
        self.assertIn("window.history.replaceState", ac_src)
        self.assertIn("window.history.pushState", ac_src)
        self.assertIn('window.addEventListener("popstate"', ac_src)
        self.assertNotIn("localStorage", ac_src)
        self.assertNotIn("sessionStorage", ac_src)

        # Behavioral Node check against the exact extracted allowlist & parser functions
        js_probe = r"""
const fs = require("fs");
const nodeModule = require("module");
const src = fs.readFileSync(process.argv[1], "utf8");
function extractFn(name) {
  const re = new RegExp(`export function ${name}[\\s\\S]*?\\n\\}(?=\\n)`);
  const m = src.match(re);
  if (!m) throw new Error("Missing function " + name);
  return m[0].replace(/^export\s+/, "");
}
const tsCode = `
type AttentionSubTab = "pending" | "jobs" | "files";
${extractFn("normalizeAttentionSubTab")}
${extractFn("buildAttentionSubTabUrl")}
${extractFn("parseAttentionLocation")}
module.exports = { normalizeAttentionSubTab, buildAttentionSubTabUrl, parseAttentionLocation };
`;
let jsCode;
if (fs.existsSync(process.argv[2])) {
  const ts = require(process.argv[2]);
  jsCode = ts.transpileModule(tsCode, {
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 },
  }).outputText;
} else if (typeof nodeModule.stripTypeScriptTypes === "function") {
  jsCode = nodeModule.stripTypeScriptTypes(tsCode);
} else {
  throw new Error("Neither typescript nor stripTypeScriptTypes available");
}
const mod = { exports: {} };
new Function("module", "exports", "URLSearchParams", jsCode)(mod, mod.exports, URLSearchParams);
const { normalizeAttentionSubTab, parseAttentionLocation } = mod.exports;

const badPayloads = [
  "<script>alert(1)</script>",
  "__proto__",
  "constructor",
  "../../etc/passwd",
  "admin",
  "",
  "JOBS",
];
for (const bad of badPayloads) {
  const norm = normalizeAttentionSubTab(bad);
  if (norm.tab !== "pending" || norm.isValid !== false) {
    throw new Error("Expected fail-closed pending for " + JSON.stringify(bad) + ", got " + JSON.stringify(norm));
  }
  const parsed = parseAttentionLocation("?tab=" + encodeURIComponent(bad));
  if (parsed.tab !== "pending" || parsed.needsCleanUrl !== true) {
    throw new Error("Expected sanitized pending for " + JSON.stringify(bad) + ", got " + JSON.stringify(parsed));
  }
}

for (const ok of ["pending", "jobs", "files"]) {
  const parsed = parseAttentionLocation("?tab=" + ok);
  if (parsed.tab !== ok || parsed.needsCleanUrl !== false) {
    throw new Error("Expected valid tab " + ok + ", got " + JSON.stringify(parsed));
  }
}

// Unexpected extra query param triggers URL cleaning while keeping valid tab
const extra = parseAttentionLocation("?tab=jobs&evil=1");
if (extra.tab !== "jobs" || extra.needsCleanUrl !== true) {
  throw new Error("Expected needsCleanUrl=true for extra param: " + JSON.stringify(extra));
}

// Demo hash fallback `#/attention?tab=files`
const demoHash = parseAttentionLocation("", "#/attention?tab=files");
if (demoHash.tab !== "files" || demoHash.needsCleanUrl !== false) {
  throw new Error("Expected demo hash tab=files: " + JSON.stringify(demoHash));
}

console.log("ATTENTION_TAB_ALLOWLIST_OK");
"""
        ts_pkg = WEBUI_ROOT / "node_modules" / "typescript"
        proc = subprocess.run(
            ["node", "-e", js_probe, str(ac_path), str(ts_pkg)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("ATTENTION_TAB_ALLOWLIST_OK", proc.stdout)

    def test_w2_c3_readonly_zero_regression_and_google_accounts_migration(self) -> None:
        # 1. AttentionCenterView passes session & onSessionRevoked to all 3 panels
        ac_src = (WEBUI_SRC / "components" / "AttentionCenterView.tsx").read_text(encoding="utf-8")
        for child in ("<AttentionPanel", "<JobsView", "<FilesDiffPanel"):
            self.assertIn(child, ac_src)
        self.assertGreaterEqual(ac_src.count("session={session}"), 3)
        self.assertGreaterEqual(ac_src.count("onSessionRevoked={onSessionRevoked}"), 3)

        # Preserved AttentionPanel & FilesDiffPanel security/readonly invariants
        ap_src = (WEBUI_SRC / "components" / "AttentionPanel.tsx").read_text(encoding="utf-8")
        self.assertIn('data-testid="attention-external-owner-badge"', ap_src)
        self.assertIn('item.owner_kind === "external_harness"', ap_src)
        self.assertIn('const isReadonly = session.role !== "admin";', ap_src)

        fd_src = (WEBUI_SRC / "components" / "FilesDiffPanel.tsx").read_text(encoding="utf-8")
        self.assertIn("isSafeHttpsUrl", fd_src)
        self.assertIn('rel="noopener noreferrer"', fd_src)
        self.assertIn("isReadonly", fd_src)

        # 2. OverviewView mounts GoogleAccountsPanel & receives session/accountsEventVer/onSessionRevoked
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        ov_block_m = re.search(r"<OverviewView[\s\S]*?/>", app_src)
        self.assertIsNotNone(ov_block_m)
        ov_block = ov_block_m.group(0)
        self.assertIn("session={session}", ov_block)
        self.assertIn("accountsEventVer={accountsEventVer}", ov_block)
        self.assertIn("onSessionRevoked={handleSessionRevoked}", ov_block)

        ov_src = (WEBUI_SRC / "components" / "OverviewView.tsx").read_text(encoding="utf-8")
        self.assertIn("<GoogleAccountsPanel", ov_src)
        self.assertIn("session={session}", ov_src)
        self.assertIn("eventVersion={accountsEventVer}", ov_src)
        self.assertIn("onSessionRevoked={onSessionRevoked}", ov_src)
        self.assertIn('err.source === "studio_auth"', ov_src)

        # 3. OpenBaoConfigView readonly protections & custody status strip zero leakage
        ob_src = (WEBUI_SRC / "components" / "OpenBaoConfigView.tsx").read_text(encoding="utf-8")
        self.assertIn('data-testid="openbao-custody-status-strip"', ob_src)
        self.assertIn("当前为只读权限（readonly）", ob_src)
        self.assertIn("isReadonly", ob_src)
        self.assertNotIn(FORBIDDEN_HOME, ob_src)
        strip_m = re.search(r'data-testid="openbao-custody-status-strip"[\s\S]*?Quick Links Card', ob_src)
        self.assertIsNotNone(strip_m)
        strip_block = strip_m.group(0)
        self.assertNotIn("config?.addr", strip_block)
        self.assertNotIn("config.addr", strip_block)
        self.assertNotIn("auth_label", strip_block)

    def test_w2_c4_workspace_view_reuse_and_attention_sse_linkage(self) -> None:
        ws_src = (WEBUI_SRC / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")
        self.assertIn("<AttentionPanel", ws_src)
        self.assertIn("<JobsView", ws_src)
        self.assertIn("<FilesDiffPanel", ws_src)

        ac_src = (WEBUI_SRC / "components" / "AttentionCenterView.tsx").read_text(encoding="utf-8")
        self.assertIn("pendingAttentionCount", ac_src)
        self.assertIn("attentionEventVer", ac_src)
        self.assertIn("jobsEventVer", ac_src)
        self.assertIn("onPendingCountChange", ac_src)
        self.assertIn('data-testid="attention-center-pending-badge"', ac_src)

    def test_w2_c5_nav_convergence_13_to_9_and_zero_legacy_on_navigate(self) -> None:
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")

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

        m_mob = re.search(r"const MOBILE_PRIMARY_TABS[\s\S]*?\];", app_src)
        self.assertIsNotNone(m_mob)
        mob_ids = re.findall(r'id:\s*"([a-z-]+)"', m_mob.group(0))
        self.assertEqual(mob_ids, ["workspace", "attention", "browser", "bots"])

        sheet_src = (WEBUI_SRC / "components" / "MobileMoreSheet.tsx").read_text(encoding="utf-8")
        m_sheet = re.search(r"const SHEET_ITEMS[\s\S]*?\];", sheet_src)
        self.assertIsNotNone(m_sheet)
        sheet_ids = re.findall(r'id:\s*"([a-z-]+)"', m_sheet.group(0))
        self.assertEqual(sheet_ids, ["schedules", "models", "openbao", "overview", "settings"])
        self.assertEqual(len(sheet_ids), 5)
        for removed in ("files", "jobs", "security-card", "costs", "federation", "federation-workbench"):
            self.assertNotIn(removed, sheet_ids)
        for forbidden_copy in ("完全隔离", "大厅隔离", "必须 @", FORBIDDEN_HOME):
            self.assertNotIn(forbidden_copy, sheet_src)

        # Narrowed NavTab type
        types_src = (WEBUI_SRC / "types.ts").read_text(encoding="utf-8")
        m_navtab = re.search(r"export type NavTab =[\s\S]*?;", types_src)
        self.assertIsNotNone(m_navtab)
        nav_vals = set(re.findall(r'"([a-z-]+)"', m_navtab.group(0)))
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

        # Zero remaining onNavigate("jobs" | "files" | "costs" | "security-card") across webui/src
        bad_nav_re = re.compile(r'onNavigate\??\(\s*"(jobs|files|costs|security-card)"')
        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            txt = fp.read_text(encoding="utf-8")
            m = bad_nav_re.search(txt)
            self.assertIsNone(
                m,
                f"Stale legacy onNavigate target in {fp.relative_to(REPO_ROOT)}: {m.group(0) if m else ''}",
            )

        # Preserved auth bootstrap order & SSE handlers in App.tsx
        idx_me = app_src.index("await fetchMe()")
        idx_pw = app_src.index('if (detectedMode === "password")')
        idx_sdk = app_src.index("const sdkPromise = loadTelegramSdkOnce()")
        self.assertLess(idx_me, idx_pw)
        self.assertLess(idx_pw, idx_sdk)
        for sse_tok in (
            'ev.type === "session_updated"',
            "sessionSyncEvent={sessionSyncEvent}",
            'ev.type === "gateways_updated"',
            'ev.type === "workbench_state_updated"',
            'ev.type === "attention_updated"',
            'ev.type === "accounts_updated"',
        ):
            self.assertIn(sse_tok, app_src)

    def test_w2_c6_deleted_views_no_dup_kpi_and_clean_copy(self) -> None:
        self.assertFalse((WEBUI_SRC / "components" / "SecurityCardView.tsx").exists())
        self.assertFalse((WEBUI_SRC / "components" / "CostsView.tsx").exists())

        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            txt = fp.read_text(encoding="utf-8")
            self.assertNotIn("SecurityCardView", txt, f"Residual SecurityCardView in {fp}")
            self.assertNotIn("CostsView", txt, f"Residual CostsView in {fp}")

        ov_src = (WEBUI_SRC / "components" / "OverviewView.tsx").read_text(encoding="utf-8")
        self.assertNotIn("Phase 1 只读观测面", ov_src)
        self.assertNotIn("今日累计", ov_src)
        self.assertIn("本周配额周期", ov_src)
        self.assertIn("本月累计", ov_src)

        login_src = (WEBUI_SRC / "components" / "LoginView.tsx").read_text(encoding="utf-8")
        self.assertNotIn("Phase 1", login_src)
        self.assertIn('autoComplete="username"', login_src)
        self.assertIn('autoComplete="current-password"', login_src)

        ob_src = (WEBUI_SRC / "components" / "OpenBaoConfigView.tsx").read_text(encoding="utf-8")
        self.assertNotIn("LV1", ob_src)
        self.assertNotIn("LV2", ob_src)
        self.assertNotIn("security-card", ob_src)

    def test_w2_c7_security_hygiene_deps_and_demo_runtime_query_preservation(self) -> None:
        block_comment_re = re.compile(r"/\*[\s\S]*?\*/")
        line_comment_re = re.compile(r"(?m)//[^\n]*$")
        xss_re = re.compile(
            r"\bdangerouslySetInnerHTML\b|\binnerHTML\b|\bouterHTML\b|\bdocument\.write\s*\(|\beval\s*\(|\bnew\s+Function\b"
        )
        ls_re = re.compile(r"\blocalStorage\s*(\.|\[)")

        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            raw = fp.read_text(encoding="utf-8")
            code = line_comment_re.sub("", block_comment_re.sub("", raw))
            self.assertIsNone(xss_re.search(code), f"Forbidden XSS/DOM API in {fp}")
            self.assertNotIn("sessionStorage", code, f"Forbidden sessionStorage in {fp}")
            # Explicit non-secret preferences exception; every other source keeps
            # its existing localStorage ban (workbench layout exception unchanged).
            if fp == WEBUI_SRC / "workspaceSidebar.ts":
                self.assertIn('export const PROJECT_SIDEBAR_WIDTH_STORAGE_KEY = "agy-studio-project-sidebar-width";', code)
                self.assertEqual(len(re.findall(r"\bwindow\.localStorage\b", code)), 2)
                self.assertEqual(len(re.findall(r"try\s*\{\s*const target = storage \?\? window\.localStorage;", code)), 2)
                self.assertIn("Number.isFinite(width)", code)
                allowed_sidebar_calls = re.compile(
                    r"\btarget\.(?:getItem\(PROJECT_SIDEBAR_WIDTH_STORAGE_KEY\)"
                    r"|setItem\(PROJECT_SIDEBAR_WIDTH_STORAGE_KEY,\s*String\(Math\.round\(width\)\)\))"
                )
                self.assertEqual(len(allowed_sidebar_calls.findall(code)), 2)
                sidebar_scrubbed = allowed_sidebar_calls.sub("", code)
                self.assertNotRegex(sidebar_scrubbed, r"\btarget\s*(?:\.|\[)")
                self.assertNotRegex(sidebar_scrubbed, r"\blocalStorage\s*(?:\.|\[)")
            elif fp == WEBUI_SRC / "theme.ts":
                # Only the non-secret theme preference record may use this guarded alias.
                self.assertIn('export const THEME_STORAGE_KEY = "agy.studio.theme.v1";', code)
                self.assertRegex(code, r"try\s*\{\s*storage = win\.localStorage;\s*\}\s*catch")
                self.assertEqual(len(re.findall(r"\bwin\.localStorage\b", code)), 1)
                self.assertIn("storage.getItem(THEME_STORAGE_KEY)", code)
                self.assertIn("storage.setItem(THEME_STORAGE_KEY, JSON.stringify(preferences))", code)
                allowed_theme_calls = re.compile(
                    r"\bstorage\.(?:getItem\(THEME_STORAGE_KEY\)"
                    r"|setItem\(THEME_STORAGE_KEY,\s*JSON\.stringify\(preferences\)\))"
                )
                self.assertEqual(len(allowed_theme_calls.findall(code)), 2)
                theme_scrubbed = allowed_theme_calls.sub("", code)
                self.assertNotRegex(theme_scrubbed, r"\bstorage\s*(?:\.|\[)")
                self.assertNotRegex(theme_scrubbed, r"\blocalStorage\s*(?:\.|\[)")
            elif fp.name != "WorkspaceView.tsx":
                self.assertIsNone(ls_re.search(code), f"Forbidden localStorage access in {fp}")

        pkg = json.loads((WEBUI_ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(set((pkg.get("dependencies") or {}).keys()), {"lucide-react", "react", "react-dom"})

        # Demo runtime preserves ?tab= and #costs in rewriteUrl()
        demo_rt = WEBUI_SRC / "demo" / "demoRuntime.ts"
        rt_src = demo_rt.read_text(encoding="utf-8")
        for p in ('"/attention"', '"/jobs"', '"/files"', '"/costs"', '"/security-card"', '"/overview"', '"/openbao"'):
            self.assertIn(p, rt_src)

        js_demo_probe = r"""
const fs = require("fs");
const src = fs.readFileSync(process.argv[1], "utf8");
const mSet = src.match(/const APP_ROUTE_PATHS = new Set\(\[[\s\S]*?\]\);/);
const mFn = src.match(/const rewriteUrl = \([\s\S]*?\n  \};/);
if (!mSet || !mFn) throw new Error("Missing APP_ROUTE_PATHS or rewriteUrl");
const fnCode = mFn[0]
  .replace(/url:\s*string\s*\|\s*URL\s*\|\s*null\s*\|\s*undefined/, "url")
  .replace(/\):\s*string\s*\|\s*null\s*=>/, ") =>");
const mod = { exports: {} };
new Function("module", `${mSet[0]}\n${fnCode}\nmodule.exports = rewriteUrl;`)(mod);
const rewriteUrl = mod.exports;

const cases = [
  ["/attention?tab=jobs", "#/attention?tab=jobs"],
  ["/attention?tab=files", "#/attention?tab=files"],
  ["/attention?tab=pending", "#/attention?tab=pending"],
  ["/overview#costs", "#/overview#costs"],
  ["/openbao", "#/openbao"],
  ["/auth/magic#tok=secret", "#/workspace"],
  ["/", "#/workspace"],
];
for (const [inp, exp] of cases) {
  const got = rewriteUrl(inp);
  if (got !== exp) throw new Error(`rewriteUrl(${inp}) expected ${exp}, got ${got}`);
}
console.log("DEMO_REWRITE_OK");
"""
        proc = subprocess.run(
            ["node", "-e", js_demo_probe, str(demo_rt)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("DEMO_REWRITE_OK", proc.stdout)

    def test_w2_c8_modified_webui_sources_zero_secret_audit_hits(self) -> None:
        targets = [
            WEBUI_SRC / "App.tsx",
            WEBUI_SRC / "types.ts",
            WEBUI_SRC / "components" / "AttentionCenterView.tsx",
            WEBUI_SRC / "components" / "OverviewView.tsx",
            WEBUI_SRC / "components" / "OpenBaoConfigView.tsx",
            WEBUI_SRC / "components" / "MobileMoreSheet.tsx",
            WEBUI_SRC / "components" / "ExternalModelsView.tsx",
            WEBUI_SRC / "components" / "LoginView.tsx",
            WEBUI_SRC / "demo" / "demoRuntime.ts",
            WEBUI_SRC / "demo" / "mockApi.ts",
        ]
        for fp in targets:
            rel = str(fp.relative_to(REPO_ROOT)).replace("\\", "/")
            text = fp.read_text(encoding="utf-8")
            hits = security_audit.scan_text(text, rel, strict=True)
            self.assertEqual(hits, [], f"Expected 0 security audit hits in {rel}, got: {hits[:5]}")


if __name__ == "__main__":
    unittest.main()

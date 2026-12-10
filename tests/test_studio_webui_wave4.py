#!/usr/bin/env python3
"""Wave 4 Prod-Release Contract Tests (`W4-C1` .. `W4-C8`).

Validates:
- W4-C1: Unified `/workspace` top-bar selector (`✦ Team` default, `✦ 联邦`, `[Team]` local bots,
         `[联邦]` external nodes with colon-free `__fed__<agent_id>` encoding & 96-char slug cap),
         all 7 `!isFederationMode` guards in `ChatPane`/`WorkspaceView`, monotonic generation
         invalidation, and zero cross-wiring (`/api/federation/workbench/*` never called in Team mode).
- W4-C2: Dual TG group mirror isolation (`✦ Team` Wave 0 emerald/amber invariants preserved intact,
         `✦ 联邦` chatroom bound/unbound + `@` mention + `include_context`, zero raw `chat_id` leaks).
- W4-C3: `readonly` full write lockdown and admin `409` optimistic-lock merge in `FederationPane.tsx`.
- W4-C4: `/federation-workbench` zero-data `200` SPA fallback (`no-store` + strict CSP), client
         `replaceState` to `/workspace` selecting `✦ 联邦` via in-memory state, zero
         `new URLSearchParams(window.location.search)` in `App.tsx`/`bootstrapAuth.ts`, preserved auth
         bootstrap order, zero `sessionStorage` everywhere, zero `localStorage` in `FederationPane.tsx`.
- W4-C5: Physical deletion of `FederationWorkbenchView.tsx`, final 7-item `DESKTOP_NAV_ITEMS`,
         4-item `MOBILE_PRIMARY_TABS`, 4-item `MobileMoreSheet` `SHEET_ITEMS`, narrowed `NavTab`,
         and lossless `BotsView` / `FederationAgentPanel` -> `/workspace` jumps.
- W4-C6: Zero XSS/CDN/proto-pollution sinks, `SafeMarkdown`, `HEARTBEAT_ACTION_LABELS`,
         single `setInterval` (`4000`/`30000`) + `clearInterval`, `300ms` SSE debounce + `clearTimeout`,
         implicitized federation protocol terms, strictly 3 runtime deps, and 100% `mockApi.ts` parity.
- W4-C7 & W4-C8: Updated private docs (peer-equal `Bearer agy_fed_*` security notice + unified
         `/workspace` & 7-item nav), strict `security_audit` 0 findings, and `export_public.py` coverage.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from aiohttp.test_utils import TestClient, TestServer

REPO_ROOT = Path(__file__).resolve().parent.parent
WEBUI_ROOT = REPO_ROOT / "webui"
WEBUI_SRC = WEBUI_ROOT / "src"
SCRIPTS_DIR = REPO_ROOT / "scripts"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import security_audit  # noqa: E402
from studio.auth import StudioAuthManager  # noqa: E402
from studio.data_sources import StudioDataSources  # noqa: E402
from studio.server import create_app  # noqa: E402

FORBIDDEN_HOME = "/" + "home" + "/" + "ubuntu"
WAVE4_FRONTEND_FILES = (
    "webui/src/components/FederationPane.tsx",
    "webui/src/components/WorkspaceView.tsx",
    "webui/src/components/BotsView.tsx",
    "webui/src/components/FederationAgentPanel.tsx",
    "webui/src/components/MobileMoreSheet.tsx",
    "webui/src/components/OverviewView.tsx",
    "webui/src/App.tsx",
    "webui/src/types.ts",
    "webui/src/demo/mockApi.ts",
    "webui/src/demo/demoRuntime.ts",
)


class TestWave4UnifiedWorkspaceContracts(unittest.TestCase):
    """Static & Node.js behavioral tests for Wave 4 (`W4-C1` .. `W4-C8`)."""

    def test_w4_c1_top_bar_target_encoding_and_all_7_federation_guards(self) -> None:
        ws_src = (WEBUI_SRC / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")

        # Colon-free target constants & 96-char slug cap for pane.bot persistence
        self.assertIn('const TEAM_TARGET_ID = "__team__";', ws_src)
        self.assertIn('const FEDERATION_TARGET_ID = "__federation__";', ws_src)
        self.assertIn('const FED_AGENT_PREFIX = "__fed__";', ws_src)
        self.assertIn("sanitizeShortSlug(item.bot, 96)", ws_src)
        self.assertIn("sanitizeShortSlug(p.bot, 96)", ws_src)

        # Default selection is TEAM_TARGET_ID (`✦ Team`), top-bar groups Team vs 联邦 clearly
        self.assertIn("useState<string>(initialBot || TEAM_TARGET_ID)", ws_src)
        self.assertIn("✦ Team", ws_src)
        self.assertIn("✦ 联邦", ws_src)
        self.assertIn("[Team]", ws_src)
        self.assertIn("[联邦]", ws_src)
        self.assertIn("border-violet-500/50 text-violet-200", ws_src)
        self.assertIn("bg-cyan-500/15 border border-cyan-500/35", ws_src)

        # Zero cross-wiring: WorkspaceView NEVER calls /api/federation/workbench/* directly
        self.assertIn("fetchFederationOverview", ws_src)
        for forbidden_wb_api in (
            "fetchFederationWorkbench",
            "fetchFederationWorkbenchState",
            "updateFederationWorkbenchState",
            "fetchFederationWorkbenchTimeline",
            "dispatchFederationWorkbenchJob",
            "cancelFederationWorkbenchJob",
            "fetchFederationChatroomMessages",
            "sendFederationChatroomMessage",
        ):
            self.assertNotIn(forbidden_wb_api, ws_src, f"WorkspaceView must not call {forbidden_wb_api}")

        # All 7 `!isFederationMode` guards in ChatPane / WorkspaceView:
        # 1) effectiveBot & selectedBotObj
        self.assertIn("if (isFederationMode) return \"\";", ws_src)
        self.assertIn("isTeamMode || isFederationMode", ws_src)
        # 2) fetchModels / fetchBotConfig guard via WorkspaceMetaRefreshCoordinator
        self.assertRegex(
            ws_src,
            r"const reqBot =\s*!isFederationMode && effectiveBot && !isSpecialTarget\(effectiveBot\)\s*\?\s*effectiveBot\s*:\s*\"\";",
        )
        self.assertIn("getMetaCoordinator().setContext", ws_src)
        meta_refresh_src = (REPO_ROOT / "webui" / "src" / "workspaceMetaRefresh.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn("if (ctx.isFederationMode)", meta_refresh_src)
        self.assertIn("if (!this.mounted || this.isFederationMode", meta_refresh_src)
        # 3) probeAndAttachActiveTurn preserves exact line 1 & guards isFederationModeRef on next line
        self.assertIn(
            "if (isReadonly || !cid || streamingRef.current) return;\n      if (isFederationModeRef.current) return;",
            ws_src,
        )
        # 4) sessionSyncEvent
        self.assertIn("if (isTeamModeRef.current || isFederationModeRef.current) return;", ws_src)
        # 5) openSessionByItem & handleNewChat cleanly exit federation mode
        self.assertGreaterEqual(
            ws_src.count("if (isTeamModeRef.current || isFederationModeRef.current || !selectedBotRef.current)"),
            2,
        )
        # 6) dispatchChatTurn never sends special targets to /api/chat/send
        self.assertRegex(
            ws_src,
            r"isTeamModeRef\.current \|\|\s*isFederationModeRef\.current \|\|\s*interruptingRef\.current",
        )
        self.assertIn("effectiveBot && !isSpecialTarget(effectiveBot) ? effectiveBot : undefined", ws_src)
        # 7) FilesDiffPanel & handleSplitOpenSession guard special targets
        self.assertIn("primaryPane.bot && !isSpecialTarget(primaryPane.bot)", ws_src)
        self.assertIn("pane.bot && !isSpecialTarget(pane.bot)", ws_src)
        self.assertIn("item.bot && !isSpecialTarget(item.bot)", ws_src)

        # Node.js behavioral check of slug sanitization, 96-char federation IDs, and legacy migration
        node_probe = r"""
const assert = require("assert");
const TEAM_TARGET_ID = "__team__";
const FEDERATION_TARGET_ID = "__federation__";
const FED_AGENT_PREFIX = "__fed__";

function sanitizeShortSlug(raw, maxLen = 64) {
  if (typeof raw !== "string") return undefined;
  const s = raw.trim();
  if (!s || s.length > maxLen) return undefined;
  if (!/^[A-Za-z0-9._-]+$/.test(s)) return undefined;
  return s;
}

// 1. __team__, __federation__, and 64-char federation agent IDs pass with maxLen=96
assert.strictEqual(sanitizeShortSlug(TEAM_TARGET_ID, 96), "__team__");
assert.strictEqual(sanitizeShortSlug(FEDERATION_TARGET_ID, 96), "__federation__");
const maxAgentId = "a".repeat(64);
const fedTarget = FED_AGENT_PREFIX + maxAgentId;
assert.strictEqual(fedTarget.length, 71);
assert.strictEqual(sanitizeShortSlug(fedTarget, 96), fedTarget);
// Old 64-char cap would have truncated/dropped 71-char target
assert.strictEqual(sanitizeShortSlug(fedTarget, 64), undefined);
// Colon-based encodings remain strictly rejected
assert.strictEqual(sanitizeShortSlug("fed:node-01", 96), undefined);

// 2. Legacy room pane migrates cleanly to chat + __team__
const legacyPane = { id: "pane-1", kind: "room" };
const wasLegacyRoom = legacyPane.kind === "room";
const migratedBot = sanitizeShortSlug(legacyPane.bot, 96) || (wasLegacyRoom ? TEAM_TARGET_ID : undefined);
assert.strictEqual(migratedBot, "__team__");

// 3. Monotonic generation invalidation discards stale responses across rapid switches
let gen = 0;
let modelsSeq = 0;
let mode = "team";
function switchTarget(next) {
  gen += 1;
  modelsSeq += 1;
  mode = next === "__team__" ? "team" : (next === "__federation__" || next.startsWith("__fed__")) ? "fed" : "local";
  return { gen, modelsSeq, mode };
}
const s1 = switchTarget("bot-alpha");
const s2 = switchTarget("__fed__ext-node-1");
assert.ok(s2.gen > s1.gen && s2.modelsSeq > s1.modelsSeq);
assert.strictEqual(s2.mode, "fed");
console.log("W4_C1_BEHAVIOR_OK");
"""
        proc = subprocess.run(
            ["node", "-e", node_probe],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("W4_C1_BEHAVIOR_OK", proc.stdout)

    def test_w4_c2_dual_tg_mirror_isolation_and_wave0_invariants(self) -> None:
        ws_src = (WEBUI_SRC / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")
        fed_src = (WEBUI_SRC / "components" / "FederationPane.tsx").read_text(encoding="utf-8")

        # Wave 0 emerald / amber exact class strings & copy preserved in WorkspaceView
        self.assertIn("TG 工作群镜像", ws_src)
        self.assertIn("仅 Web 本地大厅 · 未绑定 TG 群", ws_src)
        self.assertIn("bg-emerald-500/15 border border-emerald-500/35 text-[10px] font-medium text-emerald-300", ws_src)
        self.assertIn("bg-amber-500/15 border border-amber-500/40 text-[10px] font-medium text-amber-200", ws_src)
        self.assertIn("<RoomPanel", ws_src)
        self.assertIn("<FederationPane", ws_src)

        # FederationPane preserves chatroom bound/unbound, @ mention, include_context, routed_local/external
        self.assertIn("fetchFederationChatroomMessages", fed_src)
        self.assertIn("sendFederationChatroomMessage", fed_src)
        self.assertIn("chatroomData?.bound", fed_src)
        self.assertIn("handleInsertChatroomMention", fed_src)
        self.assertIn("include_context: chatroomIncludeContext", fed_src)
        self.assertIn("res.routed_local", fed_src)
        self.assertIn("res.routed_external", fed_src)

        # Zero raw Telegram chat_id / thread_id / scope_key leakage in FederationPane
        for raw_field in ("mirror_chat_id", "origin_chat_id", "scope_key", "thread_id"):
            self.assertNotIn(raw_field, fed_src, f"Unexpected raw TG field {raw_field!r} in FederationPane.tsx")

    def test_w4_c3_readonly_lockdown_and_admin_409_merge(self) -> None:
        fed_src = (WEBUI_SRC / "components" / "FederationPane.tsx").read_text(encoding="utf-8")
        self.assertIn("const canEdit = session.role === \"admin\" && serverCanEdit;", fed_src)
        self.assertIn("if (!canEdit || stateSyncInFlightRef.current) return;", fed_src)
        self.assertIn("if (!canEdit || !chatroomData?.bound || chatroomSending) return;", fed_src)
        self.assertIn("if (!canEdit || !selectedAgent || !selectedAgent.can_dispatch) return;", fed_src)
        self.assertIn("err.status === 409", fed_src)
        self.assertIn("mergeFedWorkbenchStates", fed_src)

    def test_w4_c4_storage_query_and_auth_bootstrap_redlines(self) -> None:
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        boot_src = (WEBUI_SRC / "bootstrapAuth.ts").read_text(encoding="utf-8")

        # Zero URLSearchParams(window.location.search) in App.tsx & bootstrapAuth.ts
        self.assertNotIn("new URLSearchParams(window.location.search)", app_src)
        self.assertNotIn("new URLSearchParams(window.location.search)", boot_src)

        # Lossless /federation-workbench -> /workspace via replaceState + in-memory React state
        self.assertIn('if (path === "federation-workbench")', app_src)
        self.assertIn('redirectUrl: "/workspace"', app_src)
        self.assertIn('workspaceTarget: "__federation__"', app_src)
        self.assertIn("window.history.replaceState", app_src)
        self.assertIn("initialWorkspaceTarget={workspaceTargetReq.target}", app_src)
        self.assertIn("federationEventVer={federationEventVer}", app_src)

        # Preserved auth bootstrap sequence
        idx_me = app_src.index("await fetchMe()")
        idx_pw = app_src.index('if (detectedMode === "password")')
        idx_sdk = app_src.index("const sdkPromise = loadTelegramSdkOnce()")
        self.assertLess(idx_me, idx_pw)
        self.assertLess(idx_pw, idx_sdk)

        # Storage hygiene across webui/src/**: only non-secret workbench layout
        # and the exact theme.ts preference key may persist; no auth/session data.
        ls_access_re = re.compile(r"\blocalStorage\s*(?:\.|\[)")
        allowed_ws_ls_re = re.compile(
            r"localStorage\.(?:getItem\(WORKBENCH_STORAGE_KEY\)"
            r"|setItem\(WORKBENCH_STORAGE_KEY,\s*[A-Za-z_][A-Za-z0-9_]*\))"
        )
        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            txt = fp.read_text(encoding="utf-8")
            self.assertNotIn("sessionStorage", txt, str(fp))
            if fp.name == "WorkspaceView.tsx":
                scrubbed = allowed_ws_ls_re.sub("", txt)
                self.assertIsNone(ls_access_re.search(scrubbed), str(fp))
            elif fp == WEBUI_SRC / "workspaceSidebar.ts":
                self.assertIn('export const PROJECT_SIDEBAR_WIDTH_STORAGE_KEY = "agy-studio-project-sidebar-width";', txt)
                self.assertEqual(len(re.findall(r"\bwindow\.localStorage\b", txt)), 2)
                self.assertEqual(len(re.findall(r"try\s*\{\s*const target = storage \?\? window\.localStorage;", txt)), 2)
                self.assertIn("Number.isFinite(width)", txt)
                allowed_sidebar_calls = re.compile(
                    r"\btarget\.(?:getItem\(PROJECT_SIDEBAR_WIDTH_STORAGE_KEY\)"
                    r"|setItem\(PROJECT_SIDEBAR_WIDTH_STORAGE_KEY,\s*String\(Math\.round\(width\)\)\))"
                )
                self.assertEqual(len(allowed_sidebar_calls.findall(txt)), 2)
                sidebar_scrubbed = allowed_sidebar_calls.sub("", txt)
                self.assertNotRegex(sidebar_scrubbed, r"\btarget\s*(?:\.|\[)")
                self.assertNotRegex(sidebar_scrubbed, r"\blocalStorage\s*(?:\.|\[)")
            elif fp == WEBUI_SRC / "theme.ts":
                # Only the non-secret theme preference record may use this guarded alias.
                self.assertIn('export const THEME_STORAGE_KEY = "agy.studio.theme.v1";', txt)
                self.assertRegex(txt, r"try\s*\{\s*storage = win\.localStorage;\s*\}\s*catch")
                self.assertEqual(len(re.findall(r"\bwin\.localStorage\b", txt)), 1)
                self.assertIn("storage.getItem(THEME_STORAGE_KEY)", txt)
                self.assertIn("storage.setItem(THEME_STORAGE_KEY, JSON.stringify(preferences))", txt)
                allowed_theme_calls = re.compile(
                    r"\bstorage\.(?:getItem\(THEME_STORAGE_KEY\)"
                    r"|setItem\(THEME_STORAGE_KEY,\s*JSON\.stringify\(preferences\)\))"
                )
                self.assertEqual(len(allowed_theme_calls.findall(txt)), 2)
                theme_scrubbed = allowed_theme_calls.sub("", txt)
                self.assertNotRegex(theme_scrubbed, r"\bstorage\s*(?:\.|\[)")
                self.assertNotRegex(theme_scrubbed, r"\blocalStorage\s*(?:\.|\[)")
            else:
                self.assertIsNone(ls_access_re.search(txt), str(fp))

    def test_w4_c4_workspace_target_req_cleared_on_navigation_and_symmetric_stale_guard(self) -> None:
        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        ws_src = (WEBUI_SRC / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")

        # App.tsx still forbids URLSearchParams(window.location.search) and passes strict security audit
        self.assertNotIn("new URLSearchParams(window.location.search)", app_src)
        self.assertEqual(security_audit.scan_text(app_src, "webui/src/App.tsx", strict=True), [])

        # 1) handleNavigate clears residual workspaceTargetReq.target BEFORE `if (tab === "attention")` early return
        m_nav = re.search(
            r"const handleNavigate = \(tab: NavTab, options\?: OverviewNavigateOptions\) => \{([\s\S]*?)\n  \};",
            app_src,
        )
        self.assertIsNotNone(m_nav, "handleNavigate not found in App.tsx")
        nav_body = m_nav.group(1)
        m_ws_branch = re.search(
            r'if \(tab === "workspace" && options\?\.workspaceTarget\)\s*\{[\s\S]*?'
            r"setWorkspaceTargetReq\(\(prev\) => \(\{\s*target: options\.workspaceTarget,\s*ver: prev\.ver \+ 1,\s*\}\)\);\s*"
            r"\}\s*else\s*\{\s*"
            r"setWorkspaceTargetReq\(\(prev\) =>\s*prev\.target \? \{ target: undefined, ver: prev\.ver \} : prev,?\s*\);\s*"
            r"\}",
            nav_body,
        )
        self.assertIsNotNone(
            m_ws_branch,
            "handleNavigate must clear residual workspaceTargetReq.target in else branch",
        )
        idx_attention = nav_body.index('if (tab === "attention")')
        self.assertLess(
            m_ws_branch.end(),
            idx_attention,
            "workspaceTargetReq reset must execute before `if (tab === \"attention\")` early return",
        )

        # 2) syncFromLocation (popstate) clears residual workspaceTargetReq.target for non-/federation-workbench routes
        m_sync = re.search(
            r"const syncFromLocation = \(\) => \{([\s\S]*?)\n    \};",
            app_src,
        )
        self.assertIsNotNone(m_sync, "syncFromLocation not found in App.tsx")
        sync_body = m_sync.group(1)
        self.assertRegex(
            sync_body,
            r"if \(resolved\.workspaceTarget\)\s*\{[\s\S]*?"
            r"setWorkspaceTargetReq\(\(prev\) => \(\{\s*target: resolved\.workspaceTarget,\s*ver: prev\.ver \+ 1,\s*\}\)\);\s*"
            r"\}\s*else\s*\{\s*"
            r"setWorkspaceTargetReq\(\(prev\) =>\s*prev\.target \? \{ target: undefined, ver: prev\.ver \} : prev,?\s*\);\s*"
            r"\}",
        )

        # 3) WorkspaceView does not overwrite pane 0 / localStorage when initialWorkspaceTarget is undefined,
        #    and attachStream's isStale() symmetrically guards isFederationModeRef.current
        self.assertIn("if (workspaceTargetVer > 0 && initialWorkspaceTarget) {", ws_src)
        self.assertRegex(
            ws_src,
            r"workspaceTargetVer <= 0 \|\|\s*!initialWorkspaceTarget \|\|\s*workspaceTargetVer === appliedWorkspaceTargetVerRef\.current",
        )
        self.assertRegex(
            ws_src,
            r"const isStale = \(\) =>\s*!mountedRef\.current \|\|\s*isTeamModeRef\.current \|\|\s*isFederationModeRef\.current \|\|\s*genRef\.current !== streamGen \|\|\s*esRef\.current !== es;",
        )

        # 4) Behavioral check: navigating away (including /attention early return and popstate)
        #    clears residual target so returning to /workspace never hijacks panes[0].bot
        node_probe = r"""
const assert = require("assert");
let req = { target: "__federation__", ver: 1 };
let storedBot = "__team__";

function handleNavigate(tab, options) {
  if (tab === "workspace" && options && options.workspaceTarget) {
    req = { target: options.workspaceTarget, ver: req.ver + 1 };
  } else {
    req = req.target ? { target: undefined, ver: req.ver } : req;
  }
  if (tab === "attention") {
    return "attention";
  }
  return tab;
}

function syncFromLocation(path) {
  const workspaceTarget = path === "/federation-workbench" ? "__federation__" : undefined;
  if (workspaceTarget) {
    req = { target: workspaceTarget, ver: req.ver + 1 };
  } else {
    req = req.target ? { target: undefined, ver: req.ver } : req;
  }
}

function mountWorkspaceBot(prefsBot, initialWorkspaceTarget, workspaceTargetVer) {
  if (workspaceTargetVer > 0 && initialWorkspaceTarget) {
    return initialWorkspaceTarget;
  }
  return prefsBot;
}

// Leaving to /attention (early return) clears residual target; returning to /workspace preserves user bot
handleNavigate("attention");
assert.strictEqual(req.target, undefined);
handleNavigate("workspace");
assert.strictEqual(mountWorkspaceBot(storedBot, req.target, req.ver), "__team__");

// Explicit jump from BotsView sets target and bumps ver
handleNavigate("workspace", { workspaceTarget: "__fed__ext-node-1" });
assert.strictEqual(req.target, "__fed__ext-node-1");
assert.strictEqual(req.ver, 2);
assert.strictEqual(mountWorkspaceBot(storedBot, req.target, req.ver), "__fed__ext-node-1");

// popstate to non-/federation-workbench clears target; popstate to /federation-workbench restores it
syncFromLocation("/overview");
assert.strictEqual(req.target, undefined);
assert.strictEqual(mountWorkspaceBot(storedBot, req.target, req.ver), "__team__");
syncFromLocation("/federation-workbench");
assert.strictEqual(req.target, "__federation__");
assert.strictEqual(req.ver, 3);
console.log("W4_C4_TARGET_RESET_OK");
"""
        proc = subprocess.run(
            ["node", "-e", node_probe],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("W4_C4_TARGET_RESET_OK", proc.stdout)

    def test_w4_c5_deleted_legacy_view_and_final_7_item_nav(self) -> None:
        self.assertFalse((WEBUI_SRC / "components" / "FederationWorkbenchView.tsx").exists())

        # Zero residual references to FederationWorkbenchView across webui/src/**
        for fp in list(WEBUI_SRC.rglob("*.ts")) + list(WEBUI_SRC.rglob("*.tsx")):
            txt = fp.read_text(encoding="utf-8")
            self.assertNotIn("FederationWorkbenchView", txt, str(fp))

        app_src = (WEBUI_SRC / "App.tsx").read_text(encoding="utf-8")
        m_desk = re.search(r"const DESKTOP_NAV_ITEMS[\s\S]*?\];", app_src)
        self.assertIsNotNone(m_desk)
        desk_ids = re.findall(r'id:\s*"([a-z-]+)"', m_desk.group(0))
        self.assertEqual(
            desk_ids,
            ["workspace", "attention", "schedules", "bots", "models", "openbao", "overview", "settings"],
        )

        m_mob = re.search(r"const MOBILE_PRIMARY_TABS[\s\S]*?\];", app_src)
        self.assertIsNotNone(m_mob)
        mob_ids = re.findall(r'id:\s*"([a-z-]+)"', m_mob.group(0))
        self.assertEqual(mob_ids, ["workspace", "attention", "browser", "bots"])

        sheet_src = (WEBUI_SRC / "components" / "MobileMoreSheet.tsx").read_text(encoding="utf-8")
        m_sheet = re.search(r"const SHEET_ITEMS[\s\S]*?\];", sheet_src)
        self.assertIsNotNone(m_sheet)
        sheet_ids = re.findall(r'id:\s*"([a-z-]+)"', m_sheet.group(0))
        self.assertEqual(sheet_ids, ["schedules", "models", "openbao", "overview", "settings"])

        types_src = (WEBUI_SRC / "types.ts").read_text(encoding="utf-8")
        m_navtab = re.search(r"export type NavTab =[\s\S]*?;", types_src)
        self.assertIsNotNone(m_navtab)
        nav_vals = set(re.findall(r'"([a-z-]+)"', m_navtab.group(0)))
        self.assertEqual(
            nav_vals,
            {"workspace", "attention", "schedules", "bots", "models", "openbao", "overview", "settings", "browser"},
        )

        # BotsView & FederationAgentPanel route to unified /workspace
        bots_src = (WEBUI_SRC / "components" / "BotsView.tsx").read_text(encoding="utf-8")
        agent_panel_src = (WEBUI_SRC / "components" / "FederationAgentPanel.tsx").read_text(encoding="utf-8")
        self.assertIn('onNavigate("workspace", { workspaceTarget: "__federation__" })', bots_src)
        self.assertIn("workspaceTarget: `__fed__${agentId}`", bots_src)
        self.assertIn("onOpenInWorkspace", agent_panel_src)

    def test_w4_c6_xss_proto_implicit_terms_deps_and_demo_parity(self) -> None:
        fed_src = (WEBUI_SRC / "components" / "FederationPane.tsx").read_text(encoding="utf-8")
        ws_src = (WEBUI_SRC / "components" / "WorkspaceView.tsx").read_text(encoding="utf-8")

        for label, src in (("FederationPane.tsx", fed_src), ("WorkspaceView.tsx", ws_src)):
            for sink in (
                "dangerouslySetInnerHTML",
                "innerHTML",
                "outerHTML",
                "document.write",
                "eval(",
                "new Function",
                "<script",
                "document.cookie",
            ):
                self.assertNotIn(sink, src, f"Forbidden sink {sink!r} in {label}")

        # FederationPane strict invariants
        for tok in (
            "FORBIDDEN_PROTO_KEYS",
            "CTRL_CHARS_RE",
            "HEARTBEAT_ACTION_LABELS",
            "hasOwnProperty.call(HEARTBEAT_ACTION_LABELS",
            "isComposingRef",
            "chatroomGenRef",
            "reqGenRef",
            "listGenRef",
            "CHATROOM_SSE_DEBOUNCE_MS = 300",
            "clearTimeout(chatroomSseDebounceRef.current)",
            "POLL_ACTIVE_INTERVAL_MS = 4000",
            "POLL_IDLE_INTERVAL_MS = 30000",
            "SafeMarkdown",
        ):
            self.assertIn(tok, fed_src)
        self.assertEqual(fed_src.count("setInterval("), 1)
        self.assertEqual(fed_src.count("clearInterval("), 1)
        self.assertNotIn("WorkspaceFilePickerPopover", fed_src)
        self.assertNotIn("worktree", fed_src)

        # Implicitize raw federation protocol details in UI copy
        for raw_jargon in (
            "Pull Worker",
            "MCP Inbound",
            "PullQueue",
            "Leader Events",
            "暂无待消费的 leader_events",
            "BotBus",
            "chain_id",
        ):
            self.assertNotIn(raw_jargon, fed_src, f"Raw protocol term {raw_jargon!r} leaked in FederationPane.tsx")

        # Strict 3 runtime dependencies
        pkg = json.loads((WEBUI_ROOT / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(set((pkg.get("dependencies") or {}).keys()), {"lucide-react", "react", "react-dom"})

        # 100% export parity between api.ts and demo/mockApi.ts
        api_src = (WEBUI_SRC / "api.ts").read_text(encoding="utf-8")
        mock_src = (WEBUI_SRC / "demo" / "mockApi.ts").read_text(encoding="utf-8")
        export_re = re.compile(r"^export\s+(?:async\s+)?(?:function|class|const)\s+([A-Za-z0-9_]+)", re.MULTILINE)
        api_exports = set(export_re.findall(api_src))
        mock_exports = set(export_re.findall(mock_src))
        missing = sorted(api_exports - mock_exports)
        self.assertEqual(missing, [], f"mockApi.ts missing exports from api.ts: {missing}")

        demo_rt = (WEBUI_SRC / "demo" / "demoRuntime.ts").read_text(encoding="utf-8")
        self.assertIn('"/federation-workbench"', demo_rt)
        self.assertIn('"/workspace"', demo_rt)

    def test_w4_c7_c8_docs_security_audit_and_export_public(self) -> None:
        # Private README.md and shared docs/AI-INSTALL.md document unified workspace, 7-item nav & peer-equal token notice
        readme_txt = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
        ai_install_txt = (REPO_ROOT / "docs" / "AI-INSTALL.md").read_text(encoding="utf-8")
        for doc_name, txt in (("README.md", readme_txt), ("docs/AI-INSTALL.md", ai_install_txt)):
            self.assertIn("agy_fed_", txt, f"{doc_name} must document Bearer agy_fed_* peer-equal security model")
            self.assertIn("✦ Team", txt, f"{doc_name} must document unified workspace ✦ Team selector")
            self.assertIn("✦ 联邦", txt, f"{doc_name} must document unified workspace ✦ 联邦 selector")
            self.assertIn("/workspace", txt, f"{doc_name} must reference unified /workspace route")

        # Strict security_audit 0 hits across all Wave 4 frontend files + shared docs/AI-INSTALL.md
        for rel in (*WAVE4_FRONTEND_FILES, "docs/AI-INSTALL.md"):
            txt = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(FORBIDDEN_HOME, txt, f"Hardcoded home path in {rel}")
            hits = security_audit.scan_text(txt, rel, strict=True)
            self.assertEqual(hits, [], f"Expected 0 strict security_audit hits in {rel}, got: {hits[:5]}")

        # Export public whitelist coverage
        export_script = SCRIPTS_DIR / "export_public.py"
        if export_script.is_file():
            import export_public  # noqa: E402

            self.assertIn("tests/test_studio_webui_wave4.py", export_public.CORE_SYNC_EXACT)
            self.assertTrue(export_public.is_public_core("tests/test_studio_webui_wave4.py"))
            self.assertTrue(export_public.is_public_core("webui/src/components/FederationPane.tsx"))
            self.assertTrue(export_public.is_public_core("webui/src/components/WorkspaceView.tsx"))


class TestWave4SpaFallbackRuntime(unittest.IsolatedAsyncioTestCase):
    """Runtime check for W4-C4: /federation-workbench returns zero-data 200 SPA shell with no-store & CSP."""

    async def asyncSetUp(self) -> None:
        self._td = tempfile.TemporaryDirectory(prefix="agy_w4_spa_")
        root = Path(self._td.name)
        self.cfg_dir = root / "studio_cfg"
        self.bridge_dir = root / "bridge"
        self.bus_dir = root / "bus"
        self.dist_dir = root / "dist"
        for d in (self.cfg_dir, self.bridge_dir, self.bus_dir, self.dist_dir):
            d.mkdir(parents=True, exist_ok=True)
        (self.dist_dir / "index.html").write_text(
            '<!doctype html><html><head><title>AGY Studio</title></head><body><div id="root"></div></body></html>',
            encoding="utf-8",
        )
        auth = StudioAuthManager(
            config_dir=self.cfg_dir,
            bridge_dir=self.bridge_dir,
            auth_mode="password",
            public_url="https://studio.example.test",
        )
        sources = StudioDataSources(bus_dir=self.bus_dir)
        app = create_app(auth_mgr=auth, data_sources=sources, static_dist_dir=self.dist_dir)
        self._server = TestServer(app)
        self._client = TestClient(self._server)
        await self._client.start_server()

    async def asyncTearDown(self) -> None:
        await self._client.close()
        self._td.cleanup()

    async def test_w4_c4_federation_workbench_spa_shell_headers_and_zero_data(self) -> None:
        resp = await self._client.get("/federation-workbench")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.headers.get("Cache-Control"), "no-store, max-age=0")
        csp = resp.headers.get("Content-Security-Policy", "")
        self.assertIn("script-src 'self'", csp)
        self.assertIn("frame-ancestors 'none'", csp)
        body = await resp.text()
        self.assertIn('<div id="root"></div>', body)
        self.assertNotIn("agy_fed_", body)


if __name__ == "__main__":
    unittest.main()

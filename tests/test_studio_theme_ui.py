#!/usr/bin/env python3
"""Theme T1–T7 contract coverage: deterministic store behavior and served Vite assets.

Run with the studio venv for HTTP coverage. AGY_THEME_TEST_DIST can point at an
isolated preview build; by default this inspects the normal webui/dist output.
No browser, real credentials, live data paths, or running Studio service are used.
"""

from __future__ import annotations

from html.parser import HTMLParser
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from urllib.parse import urlsplit

try:
    from aiohttp.test_utils import TestClient, TestServer

    HAS_AIOHTTP = True
except ImportError:  # pragma: no cover - system Python without the Studio venv
    HAS_AIOHTTP = False

REPO_ROOT = Path(__file__).resolve().parents[1]
WEBUI_ROOT = REPO_ROOT / "webui"
WEBUI_SRC = WEBUI_ROOT / "src"
DIST_ROOT = Path(os.environ.get("AGY_THEME_TEST_DIST", str(WEBUI_ROOT / "dist"))).resolve()
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

if HAS_AIOHTTP:
    from studio.auth import StudioAuthManager  # noqa: E402
    from studio.data_sources import StudioDataSources  # noqa: E402
    from studio.server import create_app  # noqa: E402


class _EntryHtmlParser(HTMLParser):
    """Track all scripts, event attributes, and executable inline script data."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[dict[str, str | None]] = []
        self.inline_events: list[tuple[str, str]] = []
        self.inline_script_data: list[str] = []
        self.in_script = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        for name, _value in attrs:
            if name.lower().startswith("on"):
                self.inline_events.append((tag, name))
        if tag.lower() == "script":
            self.scripts.append(dict(attrs))
            self.in_script = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script":
            self.in_script = False

    def handle_data(self, data: str) -> None:
        if self.in_script and data.strip():
            self.inline_script_data.append(data)


def _source(name: str) -> str:
    return (WEBUI_SRC / name).read_text(encoding="utf-8")


def _css_variables(block: str) -> dict[str, str]:
    return dict(re.findall(r"(--[a-z0-9-]+)\s*:\s*([^;]+);", block))


def _contrast_ratio(first: str, second: str, alpha: float = 1.0) -> float:
    def channels(color: str) -> list[float]:
        return [int(color[index:index + 2], 16) / 255 for index in (1, 3, 5)]

    def luminance(values: list[float]) -> float:
        linear = [value / 12.92 if value <= 0.04045 else ((value + 0.055) / 1.055) ** 2.4 for value in values]
        return sum(value * weight for value, weight in zip(linear, (0.2126, 0.7152, 0.0722)))

    background = channels(second)
    composite = [foreground * alpha + surface * (1 - alpha) for foreground, surface in zip(channels(first), background)]
    dark, light = sorted((luminance(composite), luminance(background)))
    return (light + 0.05) / (dark + 0.05)


class TestStudioThemeContracts(unittest.TestCase):
    def test_t1_source_entry_has_no_inline_script_or_event_handler(self) -> None:
        parser = _EntryHtmlParser()
        parser.feed((WEBUI_ROOT / "index.html").read_text(encoding="utf-8"))
        self.assertTrue(parser.scripts, "The source entry must retain its external Vite module")
        self.assertEqual(parser.inline_events, [])
        self.assertEqual(parser.inline_script_data, [])
        self.assertTrue(all(script.get("src") for script in parser.scripts))

    def test_t1_theme_initializes_after_magic_scrub_before_first_render(self) -> None:
        main = _source("main.tsx")
        capture = main.index("captureAndScrubMagicFragment();")
        initialize = main.index("initTheme();")
        render = main.index("createRoot(")
        self.assertLess(capture, initialize)
        self.assertLess(initialize, render)
        self.assertIn('from "./theme"', main)

    def test_t7_login_and_settings_reuse_one_accessible_non_submit_switcher(self) -> None:
        for name in ("components/LoginView.tsx", "components/SettingsView.tsx"):
            source = _source(name)
            self.assertRegex(source, r"import\s*\{\s*ThemeSwitcher\s*\}\s*from")
            self.assertRegex(source, r"<ThemeSwitcher(?:\s|/|>)")
        switcher = _source("components/ThemeSwitcher.tsx")
        self.assertIn("export function ThemeSwitcher", switcher)
        self.assertIn("useTheme()", switcher)
        self.assertIn("aria-pressed=", switcher)
        self.assertIn("aria-expanded=", switcher)
        self.assertIn('type="time"', switcher)
        for mode in ("light", "dark", "auto"):
            self.assertRegex(switcher, rf'value:\s*["\']{mode}["\']')
        buttons = re.findall(r"<button\b", switcher)
        self.assertTrue(buttons)
        self.assertEqual(len(buttons), len(re.findall(r'\btype=["\']button["\']', switcher)))
        self.assertNotRegex(switcher, r"<form\b|authLogin|authLogout|window\.history|window\.location|fetch\s*\(")
        self.assertNotRegex(switcher, r'from\s*["\'][^"\']*(?:/api|bootstrapAuth)["\']')
        self.assertNotIn("localStorage", switcher)
        self.assertNotIn("sessionStorage", switcher)
        theme_source = _source("theme.ts")
        self.assertIn("useSyncExternalStore", theme_source)
        self.assertRegex(theme_source, r"export function useTheme\(")

    def test_c4_c5_settings_navigation_and_account_consolidation(self) -> None:
        app = _source("App.tsx")
        settings = _source("components/SettingsView.tsx")
        sheet = _source("components/MobileMoreSheet.tsx")
        self.assertIn('| "settings"', _source("types.ts"))
        self.assertIn('{ id: "settings", label: "设置", icon: Settings }', app)
        self.assertIn('path === "settings"', app)
        self.assertIn('activeTab === "settings"', app)
        self.assertIn('window.addEventListener("popstate"', app)
        self.assertIn('window.history.pushState({}, "", `/${tab}`)', app)
        self.assertRegex(app, r'activeTab === "overview" \|\|\s*activeTab === "settings"')
        for marker in ("accountLabel={accountLabel}", "isPasswordTrack={isPasswordTrack}",
                       "onOpenPasswordModal={() => setPasswordModalOpen(true)}",
                       "onLogout={() => void handleLogout()}"):
            self.assertIn(marker, app)
        sidebar = app.split("{/* Desktop Left Sidebar", 1)[1].split("</aside>", 1)[0]
        for removed in ("accountLabel", "session.role", "ThemeSwitcher", "修改密码", "退出登录"):
            self.assertNotIn(removed, sidebar)
            self.assertNotIn(removed, sheet)
        self.assertIn('id: "settings", label: "设置"', sheet)
        self.assertIn(">更多</span>", sheet)
        self.assertRegex(sheet, r"onNavigate\(item.id\);\s*onClose\(\);")
        for marker in ("账号设置", "外观颜色", "登录方式", "{session.role}", "{accountLabel}",
                       "{isPasswordTrack && (", "onClick={onOpenPasswordModal}", "onClick={onLogout}"):
            self.assertIn(marker, settings)
        self.assertNotRegex(settings, r"fetch\s*\(|localStorage|sessionStorage|authLogout|authChangePassword")
        self.assertIn("session.must_change_password", app)
        self.assertIn("passwordModalOpen && isPasswordTrack", app)

    def test_c1_c2_c3_sidebar_separator_wiring_and_safe_lifecycle(self) -> None:
        workspace = _source("components/WorkspaceView.tsx")
        hook = _source("workspaceSidebar.ts")
        for marker in ('role="separator"', 'aria-orientation="vertical"',
                       'aria-label="调整项目栏宽度"', "tabIndex={0}",
                       "aria-valuemin=", "aria-valuemax=", "aria-valuenow=",
                       "style={{ width: projectSidebar.width }}", "{...projectSidebar.separatorProps}"):
            self.assertIn(marker, workspace)
        self.assertIn("useState(defaultSidebarOpen)", workspace)
        self.assertIn("defaultSidebarOpen={!compactMode && isDesktopViewport}", workspace)
        self.assertIn("defaultSidebarOpen={false}", workspace)
        for marker in ("onPointerDown", "setPointerCapture", "onPointerMove", "onPointerUp",
                       "onPointerCancel", "onLostPointerCapture", "onDoubleClick", "ArrowLeft",
                       "ArrowRight", "ResizeObserver", 'window.removeEventListener("resize", measure)',
                       'window.removeEventListener("blur", finishDrag)', "active.unlock()"):
            self.assertIn(marker, hook)
        css = _source("index.css")
        divider = re.search(r"\.project-sidebar-separator\s*\{([^{}]*)\}", css)
        self.assertIsNotNone(divider)
        self.assertIn("width: 14px", divider.group(1))
        self.assertIn("touch-action: none", divider.group(1))
        self.assertIn("html.studio-sidebar-resizing *", css)
        self.assertIn("user-select: none !important", css)

    def test_l1_collapsed_nav_restores_inline_or_in_normal_flow_on_every_page(self) -> None:
        app = _source("App.tsx")
        workspace = _source("components/WorkspaceView.tsx")
        for marker in ('useState(readNavCollapsed)', 'writeLayoutPreference(NAV_COLLAPSED_KEY, collapsed)',
                       '!compactMode && !navCollapsed', 'aria-label="折叠导航栏"',
                       'PanelLeftClose', 'PanelLeftOpen', 'activeTab !== "workspace" && navRestoreBar',
                       'navRestoreBar={navRestoreBar}', 'hidden md:flex shrink-0 h-8'):
            self.assertIn(marker, app)
        self.assertLess(app.index('? "LIVE"', app.index('Desktop Left Sidebar')), app.index('aria-label="折叠导航栏"'))
        self.assertLess(workspace.index('aria-label="展开导航栏"'), workspace.index('>工作台分屏<'))
        self.assertIn('!multiPaneEnabled && navRestoreBar', workspace)
        self.assertIn('compactMode ? "flex" : "flex md:hidden"', app)

    def test_l2_l3_l4_all_split_edges_use_one_accessible_cancel_safe_handle(self) -> None:
        app = _source("App.tsx")
        workspace = _source("components/WorkspaceView.tsx")
        handle = _source("components/SplitHandle.tsx")
        for marker in ('调整导航栏宽度', '调整实时浏览器宽度', 'onDelta={(delta) => browserWidth.move(-delta)}'):
            self.assertIn(marker, app)
        for marker in ('调整文件抽屉宽度', 'useSplitRatios("agy-studio-split-2", 2',
                       'useSplitRatios("agy-studio-split-3", 3', 'useSplitRatios("agy-studio-split-4-columns", 2',
                       'useSplitRatios("agy-studio-split-4-rows", 2', 'axis="horizontal"',
                       'gridTemplateColumns: tracks(columns.ratios)', 'gridTemplateRows:',
                       'key={pane.id}', 'onDelta={(delta) => filesWidth.move(-delta)}'):
            self.assertIn(marker, workspace)
        self.assertNotRegex(workspace, r'key=\{[^}]*ratios')
        for marker in ('role="separator"', 'tabIndex={0}', 'aria-orientation={axis}',
                       'aria-valuemin={min}', 'aria-valuemax={max}', 'aria-valuenow=',
                       'setPointerCapture', 'releasePointerCapture', 'onPointerCancel={end}',
                       'onLostPointerCapture={end}', 'onDoubleClick={onReset}', 'ArrowLeft', 'ArrowUp',
                       'window.removeEventListener("blur", finish)', 'document.removeEventListener("visibilitychange", visibility)',
                       'ResizeObserver', 'drag.unlock()'):
            self.assertIn(marker, handle)
        css = _source("index.css")
        divider = re.search(r"\.studio-split-handle\s*\{([^{}]*)\}", css)
        self.assertIsNotNone(divider)
        self.assertIn("width: 14px", divider.group(1))
        self.assertIn("touch-action: none", divider.group(1))
        self.assertIn('studio-split-resizing-y', css)

    def test_c6_theme_is_single_row_minimal_and_reset_uses_exported_defaults(self) -> None:
        switcher = _source("components/ThemeSwitcher.tsx")
        self.assertIn("grid grid-cols-3", switcher)
        self.assertIn("flex-nowrap whitespace-nowrap", switcher)
        for text in ("界面外观", "本机偏好", "跟随设备本地时间", "· 当前", "浅色时段"):
            self.assertNotIn(text, switcher)
        self.assertIn("DEFAULT_THEME_PREFERENCES.lightStart", switcher)
        self.assertIn("DEFAULT_THEME_PREFERENCES.lightEnd", switcher)
        self.assertNotIn('"07:00"', switcher)
        self.assertNotIn('"19:00"', switcher)
        self.assertIn("重置", switcher)
        self.assertIn("应用", switcher)
        self.assertRegex(_source("index.css"), r"\.theme-segment\s*\{[^{}]*white-space: nowrap;")

    def test_t2_t3_palette_maps_both_surfaces_and_ink_without_global_inversion(self) -> None:
        css = re.sub(r"/\*[\s\S]*?\*/", "", _source("index.css"))
        light_match = re.search(r"html\.light\s*\{([^{}]*)\}", css)
        self.assertIsNotNone(light_match, "Light palette must be scoped to the root light class")
        assert light_match is not None
        light = _css_variables(light_match.group(1))
        for name in ("canvas", "panel", "surface", "border", "foreground", "text-100", "text-400"):
            self.assertIn(f"--studio-{name}", light)
        for role in ("background-color", "border-color", "text-color"):
            self.assertRegex(css, rf"--{role}-slate-\d+:\s*var\(--studio-")
        accent_families = ("sky", "emerald", "amber", "rose", "violet", "indigo", "cyan", "red", "teal", "orange", "purple", "blue", "yellow")
        foregrounds = [f"--studio-text-{step}" for step in (100, 200, 300, 400)]
        foregrounds += [f"--studio-{family}-text-{step}" for family in accent_families for step in (200, 300, 400)]
        for foreground in foregrounds:
            for background in ("--studio-canvas", "--studio-panel", "--studio-surface"):
                with self.subTest(foreground=foreground, background=background):
                    self.assertGreaterEqual(_contrast_ratio(light[foreground], light[background]), 4.5)
        # Referenced alpha utilities can fail AA even when the full-opacity ink passes.
        # Test the rendered sRGB composite, not the unblended palette token.
        alpha_re = re.compile(r"\btext-(" + "|".join(accent_families) + r")-(200|300|400)/(\d{1,3})(?!\d)")
        alpha_variants = {
            variant
            for path in WEBUI_SRC.rglob("*.ts*")
            for variant in alpha_re.findall(path.read_text(encoding="utf-8"))
        }
        self.assertIn(("amber", "300", "70"), alpha_variants, "The low-opacity regression must not become vacuous")
        for family, step, percent in sorted(alpha_variants):
            foreground = f"--studio-{family}-text-{step}"
            alpha = int(percent) / 100
            self.assertGreater(alpha, 0)
            self.assertLessEqual(alpha, 1)
            for background in ("--studio-canvas", "--studio-panel", "--studio-surface"):
                with self.subTest(alpha_text=f"text-{family}-{step}/{percent}", background=background):
                    self.assertGreaterEqual(_contrast_ratio(light[foreground], light[background], alpha), 4.5)
        self.assertNotRegex(css, r"--(?:color|text-color|background-color)-(?:white|black)\s*:")
        self.assertNotRegex(css, r"(?:^|[;{}])\s*(?:-webkit-)?filter\s*:")
        self.assertNotRegex(css, r"html\.light\s+\.(?:text-white|bg-black)\s*\{")

    def test_t3_dark_browser_stage_and_markdown_keep_paired_readable_surfaces(self) -> None:
        browser = _source("components/BrowserView.tsx")
        self.assertRegex(browser, r'data-theme-preserve=["\']dark["\'][\s\S]{0,400}<canvas\b')
        css = _source("index.css")
        preserve = re.search(r'\[data-theme-preserve=["\']dark["\']\]\s*\{([^{}]*)\}', css)
        self.assertIsNotNone(preserve)
        assert preserve is not None
        dark = _css_variables(preserve.group(1))
        self.assertEqual(dark.get("--studio-canvas"), "#020617")
        self.assertIn("--studio-text-100", dark)
        markdown = _source("components/SafeMarkdown.tsx")
        for marker in ("markdown-code-block", "markdown-code-header"):
            self.assertIn(marker, markdown)
            self.assertRegex(css, rf"html\.light\s+\.{marker}\s*\{{[^{{}}]*background:")
        self.assertRegex(css, r"html\.light\s+\.markdown-code-block\s+pre\s*\{[^{}]*color:")
        self.assertIn('data-theme-preserve="dark"', _source("components/ComposerAttachments.tsx"))

    def test_t2_t4_t5_t6_t7_real_theme_module_node_regressions(self) -> None:
        node = shutil.which("node")
        if not node:
            self.skipTest("Node is required for the frontend regression suite")
        if not (WEBUI_ROOT / "node_modules" / "typescript").is_dir():
            self.skipTest("Installed frontend TypeScript is required for in-memory transpilation")
        result = subprocess.run(
            [node, "--test", *map(str, sorted((WEBUI_ROOT / "tests").glob("*.test.mjs")))],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?:#|ℹ)\s+fail\s+0\b")


class TestStudioThemeBuiltAssets(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        if not HAS_AIOHTTP:
            self.skipTest("aiohttp required for isolated Studio HTTP coverage")
        if not (DIST_ROOT / "index.html").is_file():
            if os.environ.get("AGY_THEME_TEST_DIST"):
                self.fail("Build the frontend before the served-dist regression")
            self.skipTest("webui/dist not built; run npm run build in webui/ for served-dist HTTP regression")
        self._tmp = tempfile.TemporaryDirectory(prefix="agy-theme-http-")
        self.addCleanup(self._tmp.cleanup)
        root = Path(self._tmp.name)
        users_path = root / "users.json"
        users_path.write_text("{}", encoding="utf-8")
        env_patch = mock.patch.dict(os.environ, {
            "AGY_STUDIO_AUTH_MODE": "password",
            "AGY_STUDIO_PUBLIC_URL": "",
            "AGY_STUDIO_ALLOWED_ORIGINS": "",
            "AGY_STUDIO_CONFIG_DIR": str(root / "auth"),
            "AGY_STUDIO_USERS_FILE": str(users_path),
            "AGY_STUDIO_SECRET_FILE": str(root / "studio.secret"),
            "AGY_STUDIO_SECRETS_CONFIG": str(root / "secrets-config.json"),
            "AGY_STUDIO_GATEWAY_SECRETS_FILE": str(root / "gateway-secrets.json"),
            "OPENBAO_CONFIG_PATH": str(root / "openbao" / "card.json"),
            "BAO_ADDR": "",
            "VAULT_ADDR": "",
            "BAO_TOKEN": "",
            "VAULT_TOKEN": "",
            "AGY_STUDIO_EGRESS_AUDIT_LOG": str(root / "egress-audit.jsonl"),
            "AGY_STUDIO_BROWSER_AUDIT_LOG": str(root / "browser-audit.jsonl"),
        }, clear=False)
        self._env_patch = env_patch
        env_patch.start()
        self.addCleanup(env_patch.stop)
        auth = StudioAuthManager(
            auth_mode="password", config_dir=root / "auth", bridge_dir=root / "bridge",
            users_file=users_path, public_url="", allowed_origins=(),
        )
        sources = StudioDataSources(
            bus_dir=root / "bus", schedules_file=root / "schedules.json",
            cost_ledger_file=root / "cost-ledger.json", cost_config_file=root / "cost-config.json",
            quota_cache_file=root / "quota.json", brain_root=root / "brain",
            summaries_db=root / "summaries.db", meta_file=root / "meta.json",
            projects_dir=root / "projects", google_accounts_dir=root / "accounts",
            live_browser_config_dir=root / "live-browser", live_browser_url="http://127.0.0.1:1",
        )
        self.app = create_app(
            auth_mgr=auth, data_sources=sources, static_dist_dir=DIST_ROOT,
            audit_log_path=root / "audit.jsonl", workbench_state_path=root / "workbench.json",
            google_accounts_root_dir=root / "accounts",
            google_accounts_audit_log_path=root / "accounts-audit.jsonl",
            federation_workbench_state_path=root / "federation.json",
        )
        # The general app has a host metadata discovery service. Keep even that
        # read-only path isolated when this fixture is reused for UI/API smoke.
        from studio.server import SECRETS_CONFIG_KEY

        self.app[SECRETS_CONFIG_KEY].host_openbao_dir = root / "openbao"
        self.client = TestClient(TestServer(self.app))
        self.addAsyncCleanup(self.client.close)
        await self.client.start_server()

    async def asyncTearDown(self) -> None:
        # Also usable by explicit standalone UI smoke scripts outside unittest.
        await self.client.close()
        self._env_patch.stop()
        self._tmp.cleanup()

    async def test_t1_actual_built_html_and_every_script_are_csp_safe_and_byte_exact(self) -> None:
        expected_html = (DIST_ROOT / "index.html").read_bytes()
        for route in ("/", "/workspace", "/browser", "/settings"):
            with self.subTest(route=route):
                response = await self.client.get(route)
                self.assertEqual(response.status, 200)
                self.assertIn("text/html", response.headers.get("Content-Type", ""))
                self.assertEqual(await response.read(), expected_html)
                directives = [part.strip() for part in response.headers.get("Content-Security-Policy", "").split(";")]
                self.assertIn("script-src 'self'", directives)
                self.assertEqual([item for item in directives if item.startswith("script-src ")], ["script-src 'self'"])
                self.assertIn("no-store", response.headers.get("Cache-Control", ""))
        bundle = "\n".join(path.read_text(encoding="utf-8") for path in (DIST_ROOT / "assets").glob("*.js"))
        for marker in ("折叠导航栏", "展开导航栏", "调整导航栏宽度", "调整文件抽屉宽度", "调整实时浏览器宽度", "agy-studio-split-4-rows"):
            self.assertIn(marker, bundle)
        for href in re.findall(r'<link[^>]+href="([^"#?]+\.css)"', expected_html.decode("utf-8")):
            response = await self.client.get(href)
            self.assertEqual(response.status, 200)
            css_path = DIST_ROOT / href.lstrip("/")
            self.assertEqual(await response.read(), css_path.read_bytes())
            self.assertIn("studio-split-handle", css_path.read_text(encoding="utf-8"))
        parser = _EntryHtmlParser()
        parser.feed(expected_html.decode("utf-8"))
        self.assertEqual(parser.inline_events, [])
        self.assertEqual(parser.inline_script_data, [])
        self.assertTrue(parser.scripts, "Actual Vite build must have at least one external module")
        for script in parser.scripts:
            src = script.get("src") or ""
            parsed = urlsplit(src)
            self.assertEqual(parsed.scheme, "")
            self.assertEqual(parsed.netloc, "")
            self.assertEqual(parsed.query, "")
            self.assertEqual(parsed.fragment, "")
            self.assertTrue(parsed.path.startswith("/assets/"), src)
            self.assertTrue(parsed.path.endswith(".js"), src)
            path = (DIST_ROOT / parsed.path.lstrip("/")).resolve()
            self.assertTrue(path.is_relative_to(DIST_ROOT))
            response = await self.client.get(src)
            self.assertEqual(response.status, 200, src)
            self.assertIn("javascript", response.headers.get("Content-Type", "").lower(), src)
            self.assertEqual(await response.read(), path.read_bytes(), src)
            directives = [part.strip() for part in response.headers.get("Content-Security-Policy", "").split(";")]
            self.assertIn("script-src 'self'", directives)


if __name__ == "__main__":
    unittest.main()

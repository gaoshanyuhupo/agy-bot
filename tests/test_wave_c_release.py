"""WC8: release inventory and permanent gate coverage (no public copy)."""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import verify_gate  # noqa: E402

if (ROOT / "scripts" / "export_public.py").is_file():
    import export_public  # noqa: E402
else:
    export_public = None


_owned_browser_finder = None


def setUpModule():
    """Guard test execution without leaking a finder during discovery imports."""
    global _owned_browser_finder
    if any(finder is _owned_browser_finder for finder in sys.meta_path):
        return
    _owned_browser_finder = None
    already_installed = any(isinstance(finder, verify_gate.NoRealBrowserFinder) for finder in sys.meta_path)
    if not already_installed:
        _owned_browser_finder = verify_gate.install_no_real_browser_hook()


def tearDownModule():
    """Remove only the exact finder installed by this module, never an outer guard."""
    global _owned_browser_finder
    if _owned_browser_finder is not None:
        for index, finder in enumerate(sys.meta_path):
            if finder is _owned_browser_finder:
                del sys.meta_path[index]
                break
        _owned_browser_finder = None


class WaveCReleaseTests(unittest.TestCase):
    @unittest.skipIf(export_public is None, "scripts/export_public.py is private-repo-only")
    def test_wc8_new_runtime_and_tests_are_explicitly_exportable(self):
        files = ["bridge/team_mirrors.py", "bridge/team_mirror_runtime.py", "studio/team_mirror_service.py"]
        files.extend(str(path.relative_to(ROOT)) for path in sorted((ROOT / "tests").glob("test_wave_c*.py")))
        self.assertGreaterEqual(len(files), 4)
        for rel in files:
            with self.subTest(path=rel):
                self.assertTrue(export_public.is_public_core(rel))
                self.assertFalse(export_public.is_preview_held(rel))
                self.assertFalse(export_public.security_audit.is_host_private(rel))

    def test_wc8_studio_and_security_gates_execute_every_wave_c_suite(self):
        expected = {str(path.relative_to(ROOT)) for path in (ROOT / "tests").glob("test_wave_c*.py")}
        for scope in ("studio", "security"):
            plan = verify_gate.collect_scope_unittest_plan(ROOT, scope, system_py=sys.executable, camoufox_py="")
            with self.subTest(scope=scope):
                self.assertTrue(expected.issubset({path for _, path in plan}))
                self.assertTrue(expected.issubset(set(verify_gate.collect_scope_py_files(ROOT, scope))))

    def test_wc8_bridge_gate_executes_policy_and_bridge_contracts(self):
        plan = verify_gate.collect_scope_unittest_plan(ROOT, "bridge", system_py=sys.executable, camoufox_py="")
        selected = {path for _, path in plan}
        for rel in ("tests/test_wave_c_config.py", "tests/test_wave_c_bridge.py"):
            self.assertIn(rel, selected)


if __name__ == "__main__":
    unittest.main()

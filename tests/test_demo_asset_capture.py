"""Offline capture contracts plus real browser failure injection when available."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts import capture_demo_assets as capture


class CaptureContracts(unittest.TestCase):
    def test_output_boundary(self):
        for value in ('../images', '/tmp/images', str(capture.ROOT / 'docs/../docs/images')):
            with self.assertRaises(ValueError):
                capture.output_path(value)

    def test_path_rejection_nonzero(self):
        result = subprocess.run([sys.executable, str(capture.ROOT / 'scripts/capture_demo_assets.py'), '--output', '../images'], capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('traversal', result.stderr)

    def test_missing_dependency_fails_before_build(self):
        import builtins
        original = builtins.__import__
        def guarded(name, *args, **kwargs):
            if name.startswith('camoufox'):
                raise ModuleNotFoundError('injected missing browser dependency')
            return original(name, *args, **kwargs)
        with patch('builtins.__import__', guarded), patch('subprocess.run') as build:
            with self.assertRaises(ModuleNotFoundError):
                capture.capture(type('Args', (), {'output': str(capture.ROOT / 'docs/images'), 'inject': None})())
            build.assert_not_called()

    def test_real_missing_dependency_exit(self):
        code = '''import builtins,runpy
original=builtins.__import__
def blocked(name,*a,**k):
 if name.startswith('camoufox'): raise ModuleNotFoundError('missing browser dependency')
 return original(name,*a,**k)
builtins.__import__=blocked
runpy.run_path('scripts/capture_demo_assets.py',run_name='__main__')'''
        result = subprocess.run([sys.executable, '-c', code], cwd=capture.ROOT, capture_output=True, text=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('missing browser dependency', result.stderr)

    def test_committed_webp_assets_magic_and_budget_stdlib(self):
        total = 0
        for scene in capture.SCENES:
            path = capture.ROOT / 'docs/images' / f'demo-{scene}.webp'
            self.assertTrue(path.is_file(), f'missing asset: {path}')
            data = path.read_bytes()
            self.assertGreater(len(data), 12)
            self.assertEqual(data[:4], b'RIFF')
            self.assertEqual(data[8:12], b'WEBP')
            self.assertLessEqual(len(data), 500 * 1024)
            total += len(data)
        self.assertLessEqual(total, 3 * 1024 * 1024)

    def test_webp_budget_dimensions_and_metadata(self):
        if importlib.util.find_spec('PIL') is None:
            self.skipTest('Pillow required for WebP decoder tests')
        from PIL import Image
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'test.webp'
            Image.new('RGB', (10, 20)).save(path, 'WEBP')
            self.assertGreater(capture.validate_webp(path, (10, 20)), 0)
            with self.assertRaises(ValueError):
                capture.validate_webp(path, (20, 10))
            path.write_bytes(b'invalid')
            with self.assertRaises(ValueError):
                capture.validate_webp(path, (10, 20))

    def test_export_contract(self):
        if not (capture.ROOT / 'scripts/export_public.py').is_file():
            self.skipTest('private export_public.py not present in public checkout')
        from scripts.export_public import CORE_SYNC_EXACT
        self.assertIn('scripts/capture_demo_assets.py', CORE_SYNC_EXACT)
        self.assertIn('tests/test_demo_asset_capture.py', CORE_SYNC_EXACT)

    def test_real_failures_nonzero_and_no_publish(self):
        if importlib.util.find_spec('camoufox') is None:
            self.skipTest('real browser tests require camoufox Python')
        import hashlib
        files = list((capture.ROOT / 'docs/images').glob('demo-*.webp'))
        before = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
        for fault in ('overflow', 'image', 'javascript'):
            with self.subTest(fault=fault):
                result = subprocess.run([sys.executable, 'scripts/capture_demo_assets.py', '--inject', fault], cwd=capture.ROOT, capture_output=True, text=True, timeout=180)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn('page validation failed', result.stderr)
                print(f'INJECTION {fault}: exit={result.returncode}; validator rejected; existing assets unchanged', flush=True)
                self.assertEqual(before, {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in files})



class ReadmeContracts(unittest.TestCase):
    def test_bilingual_relative_images_and_anchors(self):
        import re
        import unicodedata
        root = capture.ROOT if (capture.ROOT / 'README.en.md').is_file() else capture.ROOT.parent / 'agy-bot'
        if not root.is_dir():
            self.skipTest('custom public checkout not present')
        image_sets = []
        for filename in ('README.md', 'README.en.md'):
            text = (root / filename).read_text()
            images = re.findall(r'!\[[^\]]*\]\(([^)]+)\)', text)
            image_sets.append(set(images))
            for image in images:
                if not image.startswith('http'):
                    self.assertTrue((capture.ROOT / image).is_file(), image)
            anchors = set()
            for heading in re.findall(r'^#{1,6} (.+)$', text, re.M):
                slug = re.sub(r'[^\w\- ]', '', heading.replace('`','').lower(), flags=re.UNICODE).replace(' ', '-')
                anchors.add(unicodedata.normalize('NFC', slug))
            for anchor in re.findall(r'\]\(#([^)]+)\)', text):
                self.assertIn(anchor, anchors)
            for scene in capture.SCENES:
                self.assertIn(f'docs/images/demo-{scene}.webp', text)
            for label in ('L1', 'L2', 'L3', 'Wave 1', 'Wave 2', 'seq', 'epoch', 'OpenBao', 'Canvas', 'STT'):
                self.assertIn(label, text)
            self.assertIn('https://aibigbigworld.com/agy-bot/demo/', text)
        self.assertEqual(image_sets[0], image_sets[1])

if __name__ == '__main__':
    unittest.main()

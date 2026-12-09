#!/usr/bin/env python3
"""Capture synthetic Demo assets with an isolated sandboxed Firefox context.

Run with a Python containing camoufox and Pillow. No existing browser profiles,
backend connections, proxies, or credentials are used. Failure never publishes
staged captures; a successful JSON receipt is the only freshness indicator.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SCENES = {
    'workbench-dark': (1440, 900), 'workbench-light': (1440, 900),
    'annotator': (1440, 900), 'mobile': (390, 844), 'stt-settings': (1440, 900),
}


def output_path(value):
    path = Path(value)
    if '..' in path.parts or path.is_symlink():
        raise ValueError('output path traversal/symlink rejected')
    if path.resolve() != (ROOT / 'docs/images').resolve():
        raise ValueError('output must be repository docs/images')
    return path.resolve()


def validate_webp(path, size):
    from PIL import Image
    data = path.read_bytes()
    if data[:4] != b'RIFF' or data[8:12] != b'WEBP' or len(data) > 500 * 1024:
        raise ValueError('invalid WebP magic or size budget')
    with Image.open(path) as image:
        image.load()
        if image.format != 'WEBP' or image.size != size or any(k in image.info for k in ('exif', 'xmp', 'icc_profile')):
            raise ValueError('WebP dimensions/metadata invalid')
    return len(data)


def validate_page(page, errors, blocked):
    page.evaluate('document.fonts.ready')
    result = page.evaluate('''() => ({overflow:document.documentElement.scrollWidth > document.documentElement.clientWidth,
      broken:[...document.images].filter(i=>i.getClientRects().length && getComputedStyle(i).visibility!=="hidden").some(i=>!i.complete || i.naturalWidth===0),
      text:document.body.innerText})''')
    if result['overflow'] or result['broken'] or errors or blocked:
        raise ValueError(f'page validation failed: overflow={result["overflow"]}, broken={result["broken"]}, errors={errors}, blocked={blocked}')
    if not result['text'].strip():
        raise ValueError('empty page')
    if '/home/' in result['text'] or '/Users/' in result['text']:
        raise ValueError('absolute user path in capture')


class StaticHandler(SimpleHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        if urlsplit(self.path).path not in ('/', '/index.html'):
            self.send_error(404)
            return
        super().do_GET()


@contextmanager
def static_server(directory):
    server = ThreadingHTTPServer(('127.0.0.1', 0), partial(StaticHandler, directory=str(directory)))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f'http://127.0.0.1:{server.server_port}'
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def inject(page, fault):
    if fault == 'overflow':
        page.evaluate('''() => {let e=document.createElement('div'); e.style.cssText='position:absolute;left:0;top:0;width:9999px;height:10px'; document.body.append(e)}''')
    elif fault == 'image':
        page.evaluate('''() => {let e=new Image(); e.src='data:image/png;base64,AAAA'; e.style.cssText='width:100px;height:100px';document.body.append(e)}''')
        page.wait_for_function('document.images[document.images.length-1].complete')
    elif fault == 'javascript':
        page.evaluate('''() => {console.error('injected capture error');setTimeout(()=>{throw new Error('injected pageerror')},0)}''')
        page.wait_for_timeout(100)


def capture(args):
    destination = output_path(args.output)
    # Fail before building or changing output if browser/decoder dependencies are absent.
    from camoufox.sync_api import Camoufox
    from PIL import Image
    # Only explicit minimal runtime variables survive into the browser child.
    clean = {k: v for k, v in os.environ.items() if k in ('PATH', 'HOME', 'LANG', 'TMPDIR', 'XDG_RUNTIME_DIR')}
    original = dict(os.environ)
    os.environ.clear()
    os.environ.update(clean)
    try:
        with tempfile.TemporaryDirectory(prefix='agy-demo-capture-') as temporary:
            temporary = Path(temporary)
            build = temporary / 'build'
            subprocess.run(['npx', '--no-install', 'vite', 'build', '--config', 'vite.demo.config.ts', '--outDir', str(build)], cwd=ROOT / 'webui', check=True, timeout=120, stdout=sys.stderr, stderr=sys.stderr)
            html = (build / 'index.html').read_text()
            if '交互演示版' not in html or 'demo_offline_guard' not in html or '演示模式：仅本地模拟' not in html or '<script type="module" src=' in html:
                raise ValueError('not a verified standalone Demo build')
            reports = []
            with static_server(build) as origin:
                with Camoufox(headless=True, canvas_noise=False, persistent_context=True, user_data_dir=str(temporary / 'profile'), firefox_user_prefs={'network.proxy.type': 0}) as browser:
                    for name, size in SCENES.items():
                        page = browser.new_page()
                        page.set_viewport_size({'width': size[0], 'height': size[1]})
                        errors, blocked, requests = [], [], []
                        page.on('pageerror', lambda error: errors.append(str(error)))
                        page.on('console', lambda message: errors.append(message.text) if message.type == 'error' else None)
                        def route(request_route):
                            url = request_route.request.url
                            allowed = url in (origin + '/', origin + '/index.html')
                            requests.append({'url': url, 'allowed': allowed})
                            if allowed:
                                request_route.continue_()
                            else:
                                blocked.append(url)
                                request_route.abort()
                        page.route('**/*', route)
                        page.route_web_socket('**/*', lambda ws: (blocked.append(ws.url), ws.close()))
                        mode = 'light' if name == 'workbench-light' else 'dark'
                        page.add_init_script('localStorage.setItem("agy.studio.theme.v1",'+json.dumps(json.dumps({'mode': mode, 'lightStart': '07:00', 'lightEnd': '19:00'}))+');')
                        page.goto(origin + '/', wait_until='networkidle', timeout=30000)
                        page.wait_for_function('document.querySelector("#root")?.innerText.length > 100')
                        if name == 'stt-settings':
                            page.get_by_role('button', name='设置', exact=True).click()
                            page.locator('#stt-settings-title').wait_for(state='visible')
                            page.locator('#stt-settings-title').scroll_into_view_if_needed()
                        if name == 'annotator':
                            fixture = io.BytesIO()
                            image = Image.new('RGB', (900, 460), '#dbeafe')
                            from PIL import ImageDraw
                            draw = ImageDraw.Draw(image)
                            draw.rounded_rectangle((60, 70, 840, 380), radius=20, fill='#ffffff', outline='#2563eb', width=4)
                            draw.text((100, 120), 'SYNTHETIC DEMO - Review this layout', fill='#0f172a', font_size=30)
                            image.save(fixture, format='PNG')
                            page.locator('input[type=file]').first.set_input_files({'name': 'synthetic-demo.png', 'mimeType': 'image/png', 'buffer': fixture.getvalue()})
                            page.get_by_role('button', name='标注 synthetic-demo.png', exact=True).click(timeout=15000)
                            canvas = page.get_by_label('图片标注画布', exact=True)
                            canvas.wait_for(state='visible')
                            before_annotation = canvas.evaluate('(c) => c.toDataURL()')
                            box = canvas.bounding_box()
                            page.mouse.move(box['x']+100, box['y']+100)
                            page.mouse.down()
                            page.mouse.move(box['x']+350, box['y']+220, steps=15)
                            page.mouse.up()
                            if canvas.evaluate('(c) => c.toDataURL()') == before_annotation:
                                raise ValueError('annotation did not change real canvas pixels')
                        if args.inject:
                            inject(page, args.inject)
                        validate_page(page, errors, blocked)
                        png = page.screenshot(animations='disabled')
                        target = temporary / f'demo-{name}.webp'
                        with Image.open(io.BytesIO(png)) as image:
                            image.convert('RGB').save(target, 'WEBP', quality=82, method=6)
                        count = validate_webp(target, size)
                        reports.append({'scene': name, 'status': 'pass', 'resolution': list(size), 'bytes': count, 'requests': requests, 'request_count': len(requests), 'blocked': blocked, 'errors': errors})
                        page.close()
            if sum(r['bytes'] for r in reports) > 3 * 1024 * 1024:
                raise ValueError('group budget exceeded')
            destination.mkdir(parents=True, exist_ok=True)
            if any((destination / f'demo-{name}.webp').is_symlink() for name in SCENES):
                raise ValueError('output asset symlink rejected')
            # Stage on the destination filesystem; all captures validate before any replacement.
            with tempfile.TemporaryDirectory(prefix='.capture-', dir=destination) as stage:
                for report in reports:
                    filename = f'demo-{report["scene"]}.webp'
                    staged = Path(stage) / filename
                    staged.write_bytes((temporary / filename).read_bytes())
                for report in reports:
                    filename = f'demo-{report["scene"]}.webp'
                    os.replace(Path(stage) / filename, destination / filename)
            return {'status': 'pass', 'synthetic_only': True, 'scenes': reports}
    finally:
        os.environ.clear()
        os.environ.update(original)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', default=str(ROOT / 'docs/images'))
    parser.add_argument('--inject', choices=['overflow', 'image', 'javascript'], help='Regression-only real browser failure injection; never publishes output')
    args = parser.parse_args()
    try:
        print(json.dumps(capture(args), ensure_ascii=False, indent=2))
        return 0
    except Exception as error:
        print(json.dumps({'status': 'fail', 'error': f'{type(error).__name__}: {error}'}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())

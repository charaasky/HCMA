import io
import os
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

DASHBOARD = Path(__file__).resolve().parents[1] / 'architecture' / 'dashboard'
sys.path.insert(0, str(DASHBOARD))

# The dashboard imports psutil for system metrics; static asset routing does not use it.
try:
    import psutil  # noqa: F401
except ImportError:
    sys.modules['psutil'] = types.ModuleType('psutil')

with tempfile.TemporaryDirectory() as temp, patch.dict(os.environ, {'HCMA_DASH_TELEMETRY_DB': str(Path(temp) / 'telemetry.db')}):
    import app


class DashboardAssetTests(unittest.TestCase):
    def request(self, path):
        handler = app.Handler.__new__(app.Handler)
        handler.path = path
        handler.wfile = io.BytesIO()
        handler.headers_sent = {}
        handler.send_response = lambda status: setattr(handler, 'status', status)
        handler.send_header = lambda name, value: handler.headers_sent.__setitem__(name, value)
        handler.end_headers = lambda: None
        handler._authorized = lambda: False
        handler.do_GET()
        return handler

    def test_page_assets_are_public_and_match_files(self):
        for url, (filename, content_type) in app.STATIC_ASSETS.items():
            with self.subTest(url=url):
                handler = self.request(url + '?version=1')
                self.assertEqual(handler.status, 200)
                self.assertEqual(handler.headers_sent['Content-Type'], content_type)
                self.assertEqual(handler.headers_sent['X-Content-Type-Options'], 'nosniff')
                self.assertEqual(handler.wfile.getvalue(), (DASHBOARD / 'assets' / filename).read_bytes())

    def test_index_loads_catalog_before_dashboard_script(self):
        handler = self.request('/')
        self.assertEqual(handler.status, 200)
        html = handler.wfile.getvalue().decode('utf-8')
        self.assertIn('href="/assets/dashboard.css"', html)
        self.assertLess(html.index('src="/assets/catalogs.js"'),
                        html.index('src="/assets/dashboard.js"'))

    def test_unlisted_paths_do_not_bypass_authentication(self):
        for path in ('/assets/../app.py', '/assets/unknown.js', '/assets/%2e%2e/app.py'):
            with self.subTest(path=path):
                handler = self.request(path)
                self.assertFalse(hasattr(handler, 'status'))
                self.assertEqual(handler.wfile.getvalue(), b'')


if __name__ == '__main__':
    unittest.main()

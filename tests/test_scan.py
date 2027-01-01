"""Lock file scanner."""
import http.server
import tempfile
import threading
import unittest
import urllib.error
from pathlib import Path

from threatbot import feeds, scan


class RequestsWithKeys(unittest.TestCase):
    """The Slack buttons and AI rewording send a key, so they use the opener that won't follow a redirect."""

    def server(self, status, body=b"", location=None):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(status)
                if location:
                    self.send_header("Location", location)
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{server.server_port}/"

    def test_a_request_with_a_key_gets_its_answer(self):
        url = self.server(200, b'{"ok": true}')
        self.assertEqual(feeds.http_json(url, headers={"Authorization": "fake"}, tries=1), {"ok": True})

    def test_a_key_never_follows_a_redirect(self):
        url = self.server(302, location="http://127.0.0.1:9/")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            feeds.http_json(url, headers={"Authorization": "fake"}, tries=1)
        self.assertEqual(caught.exception.code, 302)
        caught.exception.close()


class Scanner(unittest.TestCase):
    def test_lock_files(self):
        with tempfile.TemporaryDirectory() as d:
            files = {
                "a/composer.lock": '{"packages":[{"name":"x/y","version":"v1.2.0"},{"name":"x/z","version":"dev-main"}],'
                                   '"packages-dev":[{"name":"phpunit/phpunit","version":"4.8.0"}]}',
                "b/composer.lock": '{"packages":[{"name":"x/y","version":"1.2.0"}]}',
                "b/package-lock.json": '{"packages":{"":{"version":"1.0.0"},"node_modules/a/node_modules/@s/b":{"version":"2.0.0"}}}',
                "c/app.csproj": '<PackageReference Include="N" Version="3.1.0" />',
                "c/requirements.txt": "flask==2.0.1\nrequests>=2\n",
                "d/composer.json": "{}",
                "a/vendor/q/composer.lock": '{"packages":[{"name":"no/no","version":"1"}]}'}
            for name, text in files.items():
                path = Path(d, name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            found, _, problems = scan.scan(d)
        self.assertEqual(set(found), {("Packagist", "x/y", "1.2.0"), ("Packagist", "phpunit/phpunit", "4.8.0"),
                                      ("npm", "@s/b", "2.0.0"), ("NuGet", "N", "3.1.0"), ("PyPI", "flask", "2.0.1")})
        self.assertEqual(found["Packagist", "x/y", "1.2.0"], {"a/composer.lock", "b/composer.lock"})
        text = " ".join(problems)
        for missing in ("x/z", "requests", "d/composer.json"):
            self.assertIn(missing, text)

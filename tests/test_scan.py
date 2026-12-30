"""Lock file scanner."""
import tempfile
import unittest
from pathlib import Path

from threatbot import scan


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

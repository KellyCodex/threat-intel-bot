"""Reads the package list of a GitHub repo. Read-only: it never changes anything.

GitHub builds the list (an SBOM) in the background: one request starts it, the next
ones fetch it. If a repo's dependency graph is off, this reads its lock files instead.
"""
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from . import scan

API = "https://api.github.com"
REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+")
ECOSYSTEMS = {"npm": "npm", "pypi": "PyPI", "maven": "Maven", "composer": "Packagist", "nuget": "NuGet",
              "golang": "Go", "gem": "RubyGems", "cargo": "crates.io"}
MAX_WAIT = 90        # seconds to wait for GitHub to build one list
MAX_LOCK_FILES = 40  # read per repo when there is no SBOM


class ScanError(Exception):
    """A repo that couldn't be read, with a reason someone can act on."""


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None  # handled below, so the token is never sent to another host


def get(url, token="", accept="application/vnd.github+json"):
    """Returns (status, headers, body). Redirects come back as a 302, not followed."""
    headers = {"User-Agent": "threatbot/2.0", "Accept": accept}
    if token and url.startswith(API + "/"):
        headers["Authorization"] = f"Bearer {token}"
    try:
        with urllib.request.build_opener(NoRedirect).open(urllib.request.Request(url, headers=headers), timeout=60) as r:
            return r.status, r.headers, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.headers, e.read()


def packages(repo, token=""):
    """Returns (exact packages as {(ecosystem, name, version)}, names listed without an exact version)."""
    if not REPO.fullmatch(repo):
        raise ScanError("isn't in the form owner/name")
    status, headers, body = get(f"{API}/repos/{repo}", token)
    if status == 401:
        raise ScanError("GitHub rejected the token. It may have expired")
    if status == 404:
        raise ScanError("not found, or the token can't read it")
    if status in (403, 429):
        limited = headers.get("X-RateLimit-Remaining") == "0"
        raise ScanError("GitHub's hourly limit was reached" if limited else "GitHub refused access")
    if status != 200:
        raise ScanError(f"GitHub answered {status}")
    document = sbom(repo, token)
    found = read_sbom(document, repo) if document else (set(), set())
    return found if found[0] else lock_files(repo, token, json.loads(body)["default_branch"])


def sbom(repo, token):
    """The SPDX document, or None if GitHub doesn't offer one for this repo."""
    status, _, body = get(f"{API}/repos/{repo}/dependency-graph/sbom/generate-report", token)
    if status != 201:
        return None
    url = json.loads(body)["sbom_url"]
    if not url.startswith(f"{API}/repos/"):
        return None
    deadline, wait = time.monotonic() + MAX_WAIT, 1
    while time.monotonic() < deadline:
        status, headers, _ = get(url, token)
        if status == 302:
            target = headers.get("Location", "")
            if not target.startswith("https://"):
                return None
            status, _, body = get(target)  # a signed link, so no token
            document = json.loads(body) if status == 200 else None
            return document.get("sbom", document) if document else None
        if status != 202:
            return None
        time.sleep(wait)
        wait = min(wait * 2, 10)
    return None


def read_sbom(document, repo):
    exact, loose = set(), set()
    for package in document.get("packages", []):
        for ref in package.get("externalRefs", []):
            m = re.fullmatch(r"pkg:([a-z]+)/([^@?#]+)(?:@([^?#]*))?(?:[?#].*)?", ref.get("referenceLocator", ""))
            ecosystem = ECOSYSTEMS.get(m[1]) if m else None
            if not ecosystem:
                continue
            name = urllib.parse.unquote(m[2])
            if ecosystem == "Maven":
                name = name.replace("/", ":")
            version = urllib.parse.unquote(m[3] or package.get("versionInfo") or "")
            if re.match(r"v?\d", version) and not re.search(r"[\s,<>=^~*|]", version):
                exact.add((ecosystem, name, version if ecosystem != "Go" else version.lstrip("v")))
            else:
                loose.add(name)
    return exact, loose


def lock_files(repo, token, branch):
    status, _, body = get(f"{API}/repos/{repo}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1", token)
    if status != 200:
        raise ScanError("its files couldn't be listed")
    tree = json.loads(body)
    paths = [f["path"] for f in tree.get("tree", []) if f.get("type") == "blob"
             and scan.reader(f["path"].rsplit("/", 1)[-1]) and not scan.SKIP & set(f["path"].split("/"))]
    if not paths:
        raise ScanError("no package list found. Turn on its dependency graph in GitHub, or commit lock files")
    exact, loose = set(), set()
    for path in paths[:MAX_LOCK_FILES]:
        status, _, body = get(f"{API}/repos/{repo}/contents/{urllib.parse.quote(path)}", token, "application/vnd.github.raw+json")
        if status != 200:
            raise ScanError(f"{path} couldn't be read")
        for ecosystem, name, version, _ in scan.reader(path.rsplit("/", 1)[-1])(body.decode("utf-8-sig")):
            if re.match(r"\d", version):
                exact.add((ecosystem, name, version))
            else:
                loose.add(name)
    if len(paths) > MAX_LOCK_FILES or tree.get("truncated"):
        loose.add("(some files were skipped because the repo is very large)")
    return exact, loose

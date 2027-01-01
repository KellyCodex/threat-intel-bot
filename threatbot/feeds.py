"""Public data feeds: CISA KEV, CVE records, new CVEs, OSV and EPSS."""
import datetime as dt
import io
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import safety

KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
]
CVE_URL = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"
OSV = "https://api.osv.dev/v1"
EPSS = "https://api.first.org/data/v1/epss"
CACHE = Path(".threatbot/cve")
DAILY = "https://github.com/CVEProject/cvelistV5/releases/download/cve_{day}_{tag}/{day}_delta_CVEs_at_{part}.zip"
RECENT = Path(".threatbot/new-cves.json")
LOOK_BACK = 30  # days of new CVEs loaded on the first run
KEEP = 90       # days of new CVEs kept after that


def http_json(url, body=None, headers=None, tries=3):
    data = json.dumps(body).encode() if body is not None else None
    head = {"User-Agent": "threatbot/2.0", "Content-Type": "application/json", **(headers or {})}
    for attempt in range(tries):
        try:
            opener = safety.direct.open if headers else urllib.request.urlopen  # headers can hold keys
            with opener(urllib.request.Request(url, data, head), timeout=60) as r:
                raw = r.read().decode()
                return json.loads(raw) if raw.startswith(("{", "[")) else raw
        except Exception:
            if attempt == tries - 1:
                raise
            time.sleep(2 ** attempt)


def get_kev():
    error = None
    for url in KEV_URLS:
        try:
            return http_json(url, tries=1)
        except Exception as e:
            error = e
    raise error


def get_cve(cve):
    """Official CVE record, cached for a day."""
    path = CACHE / f"{cve}.json"
    if path.exists() and time.time() - path.stat().st_mtime < 86400:
        return json.loads(path.read_text(encoding="utf-8"))
    _, year, num = cve.split("-")
    record = http_json(CVE_URL.format(year=year, bucket=num[:-3] + "xxx", cve=cve))
    CACHE.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(record), encoding="utf-8")
    return record


def get_epss(cves):
    scores = {}
    cves = sorted(cves)
    for i in range(0, len(cves), 80):
        query = urllib.parse.urlencode({"cve": ",".join(cves[i:i + 80]), "limit": 100})
        for row in http_json(f"{EPSS}?{query}")["data"]:
            scores[row["cve"]] = float(row["epss"])
    return scores


# ---------- newly published CVEs ----------

def get_day(day, part="end_of_day"):
    """Every CVE added or changed on one day, as {id: [published, [[vendor, product], ...]]}."""
    url = DAILY.format(day=day, part=part, tag="at_end_of_day" if part == "end_of_day" else part)
    request = urllib.request.Request(url, headers={"User-Agent": "threatbot/2.0"})
    with urllib.request.urlopen(request, timeout=120) as r:
        archive = zipfile.ZipFile(io.BytesIO(r.read()))
    out = {}
    for name in archive.namelist():
        if not name.endswith(".json"):
            continue
        record = json.loads(archive.read(name))
        meta = record.get("cveMetadata") or {}
        if meta.get("state") != "PUBLISHED":
            continue
        products = {(str(a.get("vendor", "")), str(a.get("product", "")))
                    for c in [record["containers"].get("cna", {}), *record["containers"].get("adp", [])]
                    for a in c.get("affected", [])}
        out[meta["cveId"]] = [meta.get("datePublished", "")[:10], sorted(products)]
    return out


def get_today(now):
    """Today's file is rebuilt every hour, so this takes the newest one that exists."""
    for hour in range(now.hour, -1, -1):
        try:
            return get_day(now.date().isoformat(), f"{hour:02d}00Z")
        except urllib.error.HTTPError as e:
            if e.code != 404:
                raise
    return {}


def get_new_cves(now=None):
    """Returns (CVEs published lately, first day covered, days that couldn't be loaded)."""
    now = now or dt.datetime.now(dt.timezone.utc)
    saved = json.loads(RECENT.read_text(encoding="utf-8")) if RECENT.exists() else {"days": [], "cves": {}}
    days = [(now.date() - dt.timedelta(days=n)).isoformat() for n in range(1, LOOK_BACK + 1)]
    todo, failed = [d for d in days if d not in saved["days"]], []
    if len(todo) > 5:
        print(f"Downloading the last {len(todo)} days of new CVEs. This happens once and can take a few minutes.",
              file=sys.stderr)

    def load(day):
        try:
            return day, get_day(day) if day != "today" else get_today(now)
        except Exception as e:
            print(f"New CVEs for {day}: {e}", file=sys.stderr)
            return day, None

    with ThreadPoolExecutor(4) as pool:
        for day, found in pool.map(load, [*sorted(todo), "today"]):  # oldest first, so later changes win
            if found is None:
                failed.append(day)
                continue
            saved["cves"].update(found)
            if day != "today":
                saved["days"].append(day)
    oldest = (now.date() - dt.timedelta(days=KEEP)).isoformat()
    saved["days"] = sorted(d for d in saved["days"] if d >= oldest)
    first = min([*saved["days"], now.date().isoformat()])
    saved["cves"] = {k: v for k, v in saved["cves"].items() if v[0] >= oldest}
    RECENT.parent.mkdir(parents=True, exist_ok=True)
    RECENT.write_text(json.dumps(saved), encoding="utf-8")
    return {k: v for k, v in saved["cves"].items() if v[0] >= first}, first, failed

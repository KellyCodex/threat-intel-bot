"""Matches a tech stack against the feeds. Rules only, no AI."""
import json
import re
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import feeds
from .versions import AFFECTED, CONFIRM, SAFE, check_versions, fix_key, includes_fix, package_status, release_key


def words(text):
    return " " + " ".join(re.findall(r"[a-z0-9]+", str(text).lower())) + " "


def same_product(row, theirs):
    """Does a product name in a CVE record mean this product?

    The full product name may sit inside a longer one ("NetScaler ADC 13.1"). An alias has to be
    the whole name, or one entry in a list, so "NetScaler" doesn't also match "NetScaler Console".
    """
    full, vendor = words(theirs), words(row.get("vendor", ""))
    if words(row["product"]) in full or full.replace(" ", "") == words(row["product"]).replace(" ", ""):
        return True
    parts = {words(p).replace(vendor, " ") if words(p) != vendor else words(p)
             for p in re.split(r"[,;/&]|\band\b", str(theirs), flags=re.I)}
    return any(alias in parts for alias in names(row)[1:])


def names(row):
    return [words(n) for n in [row["product"], *row["aliases"].split(";")] if n.strip()]


def check_record(row, record):
    """Check a row against a CVE record, then make sure the record agrees with itself.

    Some records list 1.2.3 as the fix while their description says "1.2.3 and
    earlier" are affected. The cautious reading wins.
    """
    status, fix, named = compare_record(row, record)
    text = " ".join(d.get("value", "") for d in record.get("containers", {}).get("cna", {}).get("descriptions", []))

    def still_affected(version):
        return re.search(rf"(?<![\d.]){re.escape(version)} and (?:earlier|prior|below)\b", text, re.I)

    if status == AFFECTED and fix and not fix.startswith("after") and still_affected(fix):
        fix = f"after {fix}"
    if status == SAFE and row["version"] and still_affected(row["version"]):
        status = CONFIRM
    return status, fix, named


def compare_record(row, record):
    """Check a row against the vendor's own data, then CISA's added data."""
    containers = record.get("containers", {})
    cna = containers.get("cna", {}).get("affected", [])
    adp = [a for c in containers.get("adp", []) for a in c.get("affected", [])]
    named = False
    for source in (cna, adp):
        real = [a for a in source if str(a.get("product", "n/a")).lower() not in ("n/a", "")]
        named = named or bool(real)
        exact = [a for a in real if words(row["product"]) in words(a["product"])]
        for hits in (exact, [a for a in real if same_product(row, a["product"])]):
            # One product can be split over many entries, one per release line
            merged = {}
            for a in hits:
                m = merged.setdefault(words(a["product"]),
                                      {"defaultStatus": a.get("defaultStatus"), "versions": []})
                m["versions"] += a.get("versions", [])
            results = [check_versions(row["version"], a) for a in merged.values()]
            for wanted in (AFFECTED, SAFE):
                found = [r for r in results if r[0] == wanted]
                if found and (wanted == AFFECTED or len(found) == len(results)):
                    return max(found, key=lambda r: fix_key(r[1] or "0")) + (named,)
    return CONFIRM, None, named


def match_products(rows, kev):
    """Firewalls, servers, apps: KEV gives the product, the CVE record gives versions."""
    pairs = []
    for row in rows:
        vendor = words(row["vendor"])
        for item in kev["vulnerabilities"]:
            theirs = words(item["vendorProject"])
            if vendor not in theirs and theirs not in vendor:
                continue
            text = words(item["product"] + " " + item["vulnerabilityName"])
            multiple = "multiple" in words(item["product"])
            if multiple or any(n in text for n in names(row)):
                pairs.append((row, item, multiple))

    cves = sorted({item["cveID"] for _, item, _ in pairs})
    failed = []

    def load(cve):
        try:
            return cve, feeds.get_cve(cve)
        except Exception:
            failed.append(cve)
            return cve, None

    with ThreadPoolExecutor(8) as pool:
        records = dict(pool.map(load, cves))

    findings = []
    for row, item, multiple in pairs:
        record = records[item["cveID"]]
        result = check_record(row, record) if record else (CONFIRM, None, False)
        status, fix = result[:2]
        if status == CONFIRM and multiple:
            listed = json.dumps(record["containers"]) if record else ""
            if record and result[2] and not any(n in words(listed) for n in names(row)):
                status = SAFE
        findings.append(finding(row, item["cveID"], status, fix,
                                item["vulnerabilityName"], cvss(record), "", record))
    return findings, failed


def match_new(rows, recent, known):
    """Firewalls, servers and apps against every newly published CVE, exploited or not.

    `known` holds the (asset, CVE) pairs the exploited list already covered.
    """
    index = {}
    for cve, (_, products) in recent.items():
        for vendor, product in products:
            index.setdefault(words(vendor), []).append((cve, product))
    pairs = []
    for row in rows:
        vendor, terms = words(row["vendor"]), names(row)
        found = set()
        for theirs, items in index.items():
            # Some vendors file CVEs under a product's name, such as NetScaler for Citrix
            if theirs.strip() and (vendor in theirs or theirs in vendor or theirs in terms):
                found |= {cve for cve, product in items if same_product(row, product)}
        pairs += [(row, cve) for cve in sorted(found) if (row["asset"], cve) not in known]

    def load(cve):
        try:
            return cve, feeds.get_cve(cve)
        except Exception:
            return cve, None

    with ThreadPoolExecutor(8) as pool:
        records = dict(pool.map(load, sorted({cve for _, cve in pairs})))
    findings = []
    for row, cve in pairs:
        record = records[cve]
        if record is None:
            continue
        status, fix, _ = check_record(row, record)
        score = cvss(record)
        # Unclear and minor is noise. Unclear and serious is worth a look.
        new = finding(row, cve, status, fix, title(record, cve), score, "", record)
        if status == AFFECTED or status == CONFIRM and (score or 0) >= 7 or status == SAFE and new["has_fix"]:
            findings.append(new)
    return findings, sum(r is None for r in records.values())


def title(record, cve):
    cna = record.get("containers", {}).get("cna", {})
    text = cna.get("title") or next((d["value"] for d in cna.get("descriptions", []) if d.get("value")), cve)
    text = " ".join(text.split())
    return text if len(text) <= 160 else text[:157] + "..."


def cisa_view(record):
    """CISA's own assessment (SSVC): attacks seen, whether they can be automated, and how much control they give.

    Returns {} when CISA hasn't assessed the CVE.
    """
    options = {}
    for c in (record or {}).get("containers", {}).get("adp", []):
        for m in c.get("metrics", []):
            other = m.get("other", {})
            if other.get("type") == "ssvc":
                for o in other.get("content", {}).get("options", []):
                    options.update({k.lower(): str(v).lower() for k, v in o.items()})
    return options


def rate(f, record):
    """Adds CISA's assessment to a finding, and a CVSS score if it has none."""
    view = cisa_view(record)
    f["cisa_attacks"] = view.get("exploitation")  # none, poc, active, or nothing if not assessed
    f["active"] = f["cisa_attacks"] == "active"
    f["easy"] = view.get("automatable") == "yes" and view.get("technical impact") == "total"
    f["cvss"] = f["cvss"] or cvss(record)
    return f


def rate_packages(findings, exploited):
    """OSV has no CISA data, so this looks up the CVE record of each package flaw that could be urgent."""
    todo = [f for f in findings if f["ecosystem"] and f["cve"].startswith("CVE-")
            and (f["severity"] in ("critical", "high") or f["cve"] in exploited)]

    def load(cve):
        try:
            return cve, feeds.get_cve(cve)
        except Exception:
            return cve, None

    with ThreadPoolExecutor(8) as pool:
        records = dict(pool.map(load, sorted({f["cve"] for f in todo})))
    for f in todo:
        if records[f["cve"]]:
            rate(f, records[f["cve"]])


def match_packages(rows):
    """Open source packages: OSV does the version matching itself."""
    if not rows:
        return []
    findings, ids = [], {}
    for start in range(0, len(rows), 500):
        part = rows[start:start + 500]
        queries = [{"package": {"name": r["product"], "ecosystem": r["ecosystem"]},
                    "version": r["version"]} for r in part]
        pending = list(range(len(part)))
        while pending:
            results = feeds.http_json(f"{feeds.OSV}/querybatch", {"queries": [queries[i] for i in pending]})["results"]
            more = []
            for i, res in zip(pending, results):
                ids.setdefault(start + i, []).extend(x["id"] for x in res.get("vulns", []))
                if res.get("next_page_token"):
                    queries[i]["page_token"] = res["next_page_token"]
                    more.append(i)
            pending = more
    unique = sorted({i for found in ids.values() for i in found})
    with ThreadPoolExecutor(8) as pool:
        details = dict(zip(unique, pool.map(
            lambda i: feeds.http_json(f"{feeds.OSV}/vulns/{urllib.parse.quote(i)}"), unique)))
    for n, row in enumerate(rows):
        best = {}
        for vid in ids.get(n, []):
            vuln = details[vid]
            if vuln.get("withdrawn"):
                continue
            cve = next((a for a in [vid, *vuln.get("aliases", [])] if a.startswith("CVE-")), vid)
            severity = str(vuln.get("database_specific", {}).get("severity", "")).lower()
            new = finding(row, cve, AFFECTED, osv_fix(vuln, row),
                          vuln.get("summary") or cve, None, severity,
                          published=vuln.get("published"))
            old = best.get(cve)
            if old:  # same CVE from two databases: keep the fuller answer
                new["fix"] = new["fix"] or old["fix"]
                new["severity"] = new["severity"] or old["severity"]
                new["title"] = old["title"] if new["title"] == cve else new["title"]
            best[cve] = new
        findings += best.values()
    return findings


def match_packages_local(rows, folder):
    """Same job as match_packages, from a downloaded copy of GitHub's advisory database.

    The client's package list never leaves this computer. Names are compared
    without upper/lower case, because advisories spell some of them both ways.
    """
    def key(ecosystem, name):
        name = name.lower()
        return ecosystem.lower(), re.sub(r"[-_.]+", "-", name) if ecosystem.lower() == "pypi" else name

    root = Path(folder) / "advisories" / "github-reviewed"
    files = list(root.rglob("*.json"))
    if not files:
        raise FileNotFoundError(f"no advisories under {root}")
    wanted = {}
    for row in rows:
        if release_key(row["version"]) is None:
            raise ValueError(f"can't read version {row['version']!r} of {row['product']}")
        wanted.setdefault(key(row["ecosystem"], row["product"]), []).append(row)
    best = {}
    for path in files:
        vuln = json.loads(path.read_text(encoding="utf-8"))
        if vuln.get("withdrawn"):
            continue
        cve = next((a for a in vuln.get("aliases", []) if a.startswith("CVE-")), vuln["id"])
        for a in vuln.get("affected", []):
            for row in wanted.get(key(a["package"]["ecosystem"], a["package"]["name"]), []):
                hit, fix = package_status(a, row["version"])
                if hit:
                    best[id(row), cve] = finding(row, cve, AFFECTED, fix, vuln.get("summary") or cve, None,
                                                 str(vuln["database_specific"].get("severity", "")).lower(),
                                                 published=vuln.get("published"))
    return list(best.values())


def match_php(rows, folder, already):
    """Second PHP source: github.com/FriendsOfPHP/security-advisories.

    It often has PHP CVEs that GitHub's reviewed list doesn't have yet.
    """
    rows = [r for r in rows if r["ecosystem"].lower() == "packagist"]
    if rows and not (Path(folder) / "symfony").is_dir():
        raise FileNotFoundError(f"no PHP advisories in {folder}")
    compare = {"<": lambda a, b: a < b, "<=": lambda a, b: a <= b, ">": lambda a, b: a > b,
               ">=": lambda a, b: a >= b, "=": lambda a, b: a == b, "==": lambda a, b: a == b}
    findings = []
    for row in rows:
        name, v = row["product"].lower(), release_key(row["version"])
        known = [f for f in already if f["product"].lower() == name and f["version"] == row["version"]
                 and f["asset"] == row["asset"]]
        for path in sorted((Path(folder) / name).glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            title = re.search(r"^title:\s*(.+)$", text, re.M)
            title = title[1].strip().strip("'\"") if title else path.stem
            cve = re.search(r"^cve:\s*['\"]?(CVE-\d{4}-\d+)", text, re.M)
            fix, hit = None, False
            for versions in re.findall(r"versions:\s*(\[.*?\]|(?:\n\s+-\s.+)+)", text, re.S):
                rules = re.findall(r"(<=|>=|==|<|>|=)\s*([\w.\-]+)", versions)
                if rules and all(compare[op](v, release_key(x)) for op, x in rules):
                    hit = True
                    fix = next((x for op, x in rules if op == "<"), None)
            if not hit:
                continue
            if cve and any(f["cve"] == cve[1] for f in known):
                continue
            if not cve:  # no CVE number, so compare titles to avoid listing it twice
                mine = set(words(title).split())
                if any(len(mine & set(words(f["title"]).split())) >= 0.6 * len(mine) for f in known):
                    continue
            findings.append(finding(row, cve[1] if cve else f"{name} {path.stem}", AFFECTED, fix,
                                    re.sub(r"^CVE-\S+\s*", "", title), None))
    return findings


def osv_fix(vuln, row):
    if release_key(row["version"]) is None:
        return None
    for a in vuln.get("affected", []):
        if a.get("package", {}).get("name", "").lower() == row["product"].lower():
            hit, fix = package_status(a, row["version"])
            if hit and fix:
                return fix
    return None


def cvss(record):
    containers = (record or {}).get("containers", {})
    scores = [m[k]["baseScore"] for c in [containers.get("cna", {}), *containers.get("adp", [])]
              for m in c.get("metrics", []) for k in m
              if k.startswith("cvss") and isinstance(m[k], dict) and "baseScore" in m[k]]
    return max(scores) if scores else None


def finding(row, cve, status, fix, title, score, severity="", record=None, published=None):
    published = published or ((record or {}).get("cveMetadata") or {}).get("datePublished") or ""
    if not severity and score:
        severity = "critical" if score >= 9 else "high" if score >= 7 else "moderate" if score >= 4 else "low"
    return rate({"client": row["client"], "asset": row["asset"], "product": row["product"],
            "version": row["version"], "internet_facing": row["internet_facing"],
            "exposure_known": row.get("exposure_known", True),
            "ecosystem": row.get("ecosystem", ""), "repo": row.get("repo", ""),
            "owner": row["owner"], "used_for": row.get("used_for", ""),
            "data": row.get("data", ""), "if_down": row.get("if_down", ""), "cve": cve, "status": status, "fix": fix,
            "title": title, "cvss": score,
            "severity": severity, "published": published[:10], "has_fix": any(same_product(row, a.get("product", "")) and includes_fix(row["version"], a)
                           for a in ((record or {}).get("containers", {}).get("cna") or {}).get("affected", []))}, record)

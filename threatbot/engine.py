"""Runs one check: load the stack, query the feeds, rank, and build the report."""
import csv
import datetime as dt
import json
import re
import sys
from pathlib import Path

from . import feeds, github, matching, status
from .versions import AFFECTED, CONFIRM, SAFE, fix_key, parse

STATE = Path(".threatbot/seen.json")
EPSS_HIGH = 0.10  # 10% chance of exploitation in the next 30 days
OLD = "older than this version"
OLD_DAYS = 365   # how much older an unclear CVE must be before it is set aside
SEVERITY = {"critical": 0, "high": 1, "moderate": 2, "medium": 2, "low": 3}
PRIORITIES = {
    "P1": "Known to be exploited, and either internet-facing or used in ransomware attacks",
    "P2": "Known to be exploited, or critical severity, or at least a 10% EPSS score, or internet-facing with a flaw "
          "that CISA says can be attacked automatically for full control",
    "P3": "Affected, with none of the above",
}


class StackError(Exception):
    """The stack CSV has a problem the user can fix."""


def priority(f):
    """The ranking rule. Change it here to match your own policy."""
    if f["exploited"] and (f["internet_facing"] or f["ransomware"]):
        return "P1"
    if f["exploited"] or (f["epss"] or 0) >= EPSS_HIGH or f["severity"] == "critical" \
            or f["easy"] and f["internet_facing"]:
        return "P2"
    return "P3"


def read_stack(path):
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = [{k.strip().lower(): (v or "").strip() for k, v in r.items() if k} for r in csv.DictReader(fh)]
    rows = [r for r in rows if any(r.values())]
    needed = {"client", "vendor", "product", "version"}
    if not rows or needed - rows[0].keys():
        raise StackError(f"{path} needs at least one row and these columns: {', '.join(sorted(needed))}")
    for n, r in enumerate(rows, 2):
        for k in ("asset", "ecosystem", "aliases", "owner", "internet_facing", "managed",
                  "used_for", "data", "if_down", "repo"):
            r.setdefault(k, "")
        r["repo"] = re.sub(r"^https?://github\.com/|\.git$|/$", "", r["repo"])
        if not (r["client"] and (r["vendor"] and r["product"] or r["repo"])):
            raise StackError(f"{path}, row {n}: fill in client, vendor and product. A row with only a repo needs "
                             "client and repo")
        if r["repo"] and not github.REPO.fullmatch(r["repo"]):
            raise StackError(f"{path}, row {n}: write the repo as owner/name")
        r["asset"] = r["asset"] or r["product"] or r["repo"]
        r["exposure_known"] = bool(r["internet_facing"])
        for k in ("internet_facing", "managed"):
            r[k] = r[k].lower() in ("yes", "y", "true", "1")
    return rows


def run(rows, advisories=None, php=None, today=None):
    """Returns the finished report as plain data. Every output format is built from it."""
    today = today or dt.date.today()
    rows = status.with_versions([r for r in rows if r["product"]])
    active = [r for r in rows if not r["managed"]]
    findings, gaps, kev, blind = collect(active, advisories, php)
    since = add_new(active, findings, gaps)
    add_epss(findings, gaps)
    set_aside_old(findings)
    enrich(findings, kev)
    state = load_state()
    mark_age(findings, state, today)
    clients = [build_client(name, rows, findings) for name in dict.fromkeys(r["client"] for r in rows)]
    mark_cleared(clients, state, today, blind)
    save_state(state)
    status.attach(clients, today, tidy=not blind)
    return {
        "date": today.isoformat(), "gaps": gaps, "blind": blind, "clients": clients, "findings": findings,
        "checked": len(active), "kev_version": kev.get("catalogVersion"), "kev_count": kev.get("count", 0), "since": since,
    }


def recheck(row, version, worst="P1", advisories=None, php=None):
    """Checks one system at a new version. Returns (urgent CVEs left, CVEs that can't be settled, whether it ran)."""
    changed, gaps = [{**row, "version": version}], []
    findings, _, kev, blind = collect(changed, advisories, php)
    if worst != "P1":
        add_new(changed, findings, gaps)
        blind = blind or bool(gaps)
    add_epss(findings, gaps)
    enrich(findings, kev)
    left = [f for f in findings if f["status"] == AFFECTED and f["priority"] <= worst]
    return left, [f for f in findings if f["status"] == CONFIRM], not blind


def enrich(findings, kev):
    """Adds what CISA knows about each CVE, then the priority."""
    listed = {i["cveID"]: i for i in kev["vulnerabilities"]}
    matching.rate_packages(findings, listed)
    for f in findings:
        item = listed.get(f["cve"], {})
        f["exploited"] = bool(item) or f["active"]
        f["ransomware"] = item.get("knownRansomwareCampaignUse") == "Known"
        f["listed_on"] = item.get("dateAdded")
        f["cisa_due"] = item.get("dueDate")
        f["cisa_triage"] = item.get("forensicTriage") == "Yes"
        f["advisory"] = advisory_link(item, f["cve"])
        f["priority"] = priority(f)


def set_aside_old(findings):
    """Stops asking people to check unclear CVEs that are much older than the version in use.

    If a version already contains a fix from 2025, it was released after a flaw from 2018. The
    vendor's record for that flaw is just too vague to compare. These are listed, not hidden.
    """
    built = {}
    for f in findings:
        if f["has_fix"] and f["published"]:
            k = (f["client"], f["asset"], f["product"])
            built[k] = max(built.get(k, ""), f["published"])
    for f in findings:
        after = built.get((f["client"], f["asset"], f["product"]))
        if f["status"] == CONFIRM and after and f["published"]:
            gap = dt.date.fromisoformat(after) - dt.date.fromisoformat(f["published"])
            if gap.days >= OLD_DAYS:
                f["status"] = OLD


def add_epss(findings, gaps):
    """Adds how likely each matching CVE is to be exploited soon."""
    hit = {f["cve"] for f in findings if f["status"] == AFFECTED and f["cve"].startswith("CVE-")}
    try:
        scores = feeds.get_epss(hit)
    except Exception as e:
        print(f"Feed problem: {e}", file=sys.stderr)
        scores = {}
        gaps.append("EPSS couldn't be reached. Priorities don't include exploit likelihood.")
    for f in findings:
        f["epss"] = scores.get(f["cve"])


def add_new(rows, findings, gaps):
    """Adds newly published CVEs for firewalls, servers and apps. Returns the first day covered."""
    products = [r for r in rows if not r["ecosystem"]]
    if not products:
        return None
    try:
        recent, since, failed = feeds.get_new_cves()
    except Exception as e:
        print(f"Feed problem: {e}", file=sys.stderr)
        gaps.append("The list of new CVEs couldn't be loaded. Only exploited CVEs were checked for products.")
        return None
    if failed:
        gaps.append(f"New CVEs from {plural(len(failed), 'day')} couldn't be loaded.")
    found, missing = matching.match_new(products, recent, {(f["asset"], f["cve"]) for f in findings})
    if missing:
        gaps.append(f"{plural(missing, 'new CVE record')} couldn't be loaded.")
    findings += found
    return since


def scan_code(rows, token="", advisories=None, php=None, today=None):
    """Checks the packages in every repo named in the stack file.

    Returns the same shape as run(), plus what happened with each repo. Findings carry
    the system's name, owner and data from the stack row, so they read like the alert.
    """
    today = today or dt.date.today()
    repos, code = [], []
    for row in rows:
        if not row["repo"]:
            continue
        entry = {"repo": row["repo"], "client": row["client"], "asset": row["asset"], "error": None,
                 "packages": 0, "loose": 0, "versions": {}}
        repos.append(entry)
        try:
            exact, loose = github.packages(row["repo"], token)
        except github.ScanError as e:
            entry["error"] = str(e)
            continue
        except Exception as e:
            print(f"GitHub problem: {e}", file=sys.stderr)
            entry["error"] = "GitHub couldn't be reached"
            continue
        entry["packages"], entry["loose"] = len(exact), len(loose)
        for ecosystem, name, version in sorted(exact):
            entry["versions"].setdefault(name.lower(), []).append(version)
            code.append({**row, "vendor": name, "product": name, "version": version, "ecosystem": ecosystem,
                         "aliases": "", "managed": False})
    findings, gaps, blind = [], [], False
    if code:
        findings, gaps, kev, blind = collect(code, advisories, php)
        add_epss(findings, gaps)
        enrich(findings, kev)
        for f in findings:
            f["new"], f["first_seen"] = False, today.isoformat()
    names = dict.fromkeys(e["client"] for e in repos)
    return {"date": today.isoformat(), "gaps": gaps, "blind": blind or any(e["error"] for e in repos),
            "repos": repos, "clients": [build_client(n, [], findings) for n in names]}


def combine(report, scanned):
    """The advisory report with the code findings added to each client."""
    extra = {c["name"]: c["items"] for c in scanned["clients"]} if scanned else {}
    clients = [{**c, "items": c["items"] + extra.pop(c["name"], [])} for c in report["clients"]]
    blank = {"older": [], "unclear": [], "ruled_out": [], "managed": [], "not_listed": [], "cleared": [], "first_run": False}
    clients += [{"name": name, "items": items, **blank} for name, items in extra.items()]
    gaps = report["gaps"] + (scanned["gaps"] if scanned else [])
    gaps += [f"{e['repo']} couldn't be scanned." for e in (scanned or {"repos": []})["repos"] if e["error"]]
    return {**report, "clients": clients, "gaps": gaps}


def by_system(items):
    """One entry per system, for readers who don't need every package. The worst case wins."""
    out = {}
    for i in items:
        s = out.setdefault(i["asset"], dict(i))
        s["priority"] = min(s["priority"], i["priority"])
        s["exploited"] = max(s["exploited"], i["exploited"])
        for k in ("ransomware", "internet_facing"):
            s[k] = s[k] or i[k]
        s["triage"] = s["triage"] or i["triage"]
        s["status"] = s.get("status") or i.get("status")
    return sorted(out.values(), key=lambda i: i["priority"])


def collect(rows, advisories, php):
    """Queries every feed. A feed that fails becomes a gap in the report, never a silent all-clear."""
    findings, gaps, blind = [], [], []

    def attempt(work, gap, essential=False):
        try:
            return work()
        except Exception as e:
            print(f"Feed problem: {e}", file=sys.stderr)
            gaps.append(gap)
            blind.append(essential)

    kev = attempt(feeds.get_kev, "CISA's exploited list couldn't be reached. Products were not checked.", True)
    kev = kev or {"vulnerabilities": []}
    found, failed = matching.match_products([r for r in rows if not r["ecosystem"]], kev)
    findings += found
    if failed:
        gaps.append(f"{plural(len(failed), 'CVE record')} couldn't be loaded. Those CVEs need a manual check.")
        blind.append(True)

    packages = [r for r in rows if r["ecosystem"]]
    blank = [r["asset"] for r in packages if not r["version"]]
    if blank:
        gaps.append(f"No version given, so not checked: {', '.join(blank)}.")
    packages = [r for r in packages if r["version"]]
    source = "The advisory folder couldn't be read" if advisories else "OSV couldn't be reached"
    findings += attempt(
        lambda: matching.match_packages_local(packages, advisories) if advisories
        else matching.match_packages(packages),
        f"{source}. Open source packages were not checked: {', '.join(r['asset'] for r in packages)}.", True) or []
    if any(r["ecosystem"].lower() == "packagist" for r in packages):
        if php:
            findings += attempt(lambda: matching.match_php(packages, php, findings),
                                "The PHP advisory folder couldn't be read. PHP had one source instead of two.") or []
        else:
            gaps.append("PHP packages were checked against one source. Add --php-advisories for the second.")

    return findings, gaps, kev, any(blind)


def advisory_link(item, cve):
    """The vendor's advisory when CISA lists one, otherwise the public CVE page."""
    for url in re.findall(r"https://[^\s;]+", item.get("notes", "")):
        if "nvd.nist.gov" not in url and "cisa.gov" not in url:
            return url
    return cve_link(cve)


def cve_link(cve):
    if cve.startswith("CVE-"):
        return f"https://www.cve.org/CVERecord?id={cve}"
    if cve.startswith("GHSA-"):
        return f"https://github.com/advisories/{cve}"
    return None


def load_state():
    if STATE.exists():
        state = json.loads(STATE.read_text(encoding="utf-8"))
        if state.get("format") == 2:
            return state
    return {"format": 2, "clients": {}, "seen": {}, "open": {}}


def save_state(state):
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state), encoding="utf-8")


def mark_age(findings, state, today):
    """Records when each match was first seen. A client's first day is its baseline, so nothing is new."""
    day = today.isoformat()
    for name in {f["client"] for f in findings}:
        state["clients"].setdefault(name, day)
    for f in findings:
        f["new"], f["first_seen"] = False, None
        if f["status"] == AFFECTED:
            f["first_seen"] = state["seen"].setdefault("|".join((f["client"], f["asset"], f["cve"])), day)
            f["new"] = f["first_seen"] == day and state["clients"][f["client"]] != day


def mark_cleared(clients, state, today, blind):
    """Lists urgent assets that were flagged on an earlier day and aren't now.

    If a feed failed, nothing is called cleared: a missing answer isn't a fix.
    Running twice in a day still compares with the day before.
    """
    day = today.isoformat()
    for c in clients:
        now = [i["asset"] for i in c["items"] if i["priority"] == "P1"]
        last = state["open"].get(c["name"], {"date": day, "assets": [], "before": []})
        before = last["before"] if last["date"] == day else last["assets"]
        c["cleared"] = [] if blind else [a for a in before if a not in now]
        c["first_run"] = state["clients"].get(c["name"], day) == day
        kept = [a for a in before if a not in now] if blind else []
        state["open"][c["name"]] = {"date": day, "assets": now + kept, "before": before}


# ---------- grouping ----------

def build_client(name, rows, findings):
    ours = [r for r in rows if r["client"] == name]
    mine = [f for f in findings if f["client"] == name]
    items = [build_item(g) for g in group(f for f in mine if f["status"] == AFFECTED)]
    items.sort(key=lambda i: (i["priority"], i["triage"] != "required", not i["new"], not i["internet_facing"],
                              -i["epss"], i["worst"], -len(i["cves"])))
    unclear = []
    for g in group(f for f in mine if f["status"] == CONFIRM):
        g.sort(key=lambda f: (f["exploited"], [int(n) for n in re.findall(r"\d+", f["cve"])]), reverse=True)
        f = g[0]
        unclear.append({**{k: f[k] for k in ("asset", "product", "version", "owner")}, "cves": g,
                        "why": "The vendor's records don't settle this version." if f["version"]
                        else "No version in the stack file."})
    matched = {f["asset"] for f in mine}
    return {
        "name": name, "items": items, "unclear": unclear,
        "ruled_out": [f for f in mine if f["status"] == SAFE and f["exploited"]],
        "older": [f for f in mine if f["status"] == OLD],
        "managed": [r["asset"] for r in ours if r["managed"]],
        "not_listed": [r["asset"] for r in ours
                       if not r["managed"] and not r["ecosystem"] and r["asset"] not in matched],
    }


def group(findings):
    out = {}
    for f in findings:
        out.setdefault((f["asset"], f["product"], f["version"]), []).append(f)
    return list(out.values())


def build_item(cves):
    """One thing to do: a single asset with every CVE its upgrade would fix."""
    cves = sorted(cves, key=lambda f: f["published"] or "", reverse=True)  # newest first within each priority
    cves.sort(key=lambda f: (f["priority"], not f["new"]))
    f = cves[0]
    exploited = [c for c in cves if c["exploited"]]
    triage = "required" if any(c["cisa_triage"] for c in cves) else \
        "advised" if exploited and f["internet_facing"] else None
    return {
        **{k: f[k] for k in ("client", "asset", "product", "version", "owner", "used_for", "data", "if_down",
                           "internet_facing", "exposure_known", "priority", "ecosystem", "repo")},
        "action": upgrade(cves), "triage": triage, "cves": cves, "exploited": len(exploited),
        "ransomware": any(c["ransomware"] for c in cves), "new": sum(c["new"] for c in cves),
        "first_seen": min(c["first_seen"] for c in cves),
        "epss": max(c["epss"] or 0 for c in cves),
        "cisa": cisa_facts(exploited or [c for c in cves if c["priority"] == f["priority"]]),
        "worst": min(SEVERITY.get(c["severity"], 4) for c in cves),
        "exploited_since": min((c["listed_on"] for c in exploited if c["listed_on"]), default=None),
    }


def cisa_facts(cves):
    """What CISA says about the CVEs that set the priority, plus the highest CVSS score."""
    attacks = [c["cisa_attacks"] for c in cves]
    dated = sorted(((c["listed_on"], c["cisa_due"]) for c in cves if c["listed_on"] and c["cisa_due"]), reverse=True)
    return {
        "listed": dated[0][0] if dated else None, "active": any(c["exploited"] for c in cves),
        "due": dated[0][1] if dated else None,  # the newest listing, so the two dates belong together
        "older_due": [due for _, due in dated[1:]],
        "triage": any(c["cisa_triage"] for c in cves), "ransomware": any(c["ransomware"] for c in cves),
        "assessed": any(attacks), "poc": "poc" in attacks, "easy": any(c["easy"] for c in cves),
        "cvss": max((c["cvss"] or 0 for c in cves), default=0),
    }


def upgrade(cves):
    """One upgrade target that covers every CVE on the asset."""
    known = [f["fix"] for f in cves if f["fix"]]
    if not known:
        return "Find the fixed version in the vendor advisory"
    best = max(known, key=fix_key)
    if parse(best.split()[-1]) is None:  # fixed in a test build such as 3.6.28.dev2: name the real release
        best = re.sub(r"[-.]?(dev|a|b|rc|alpha|beta|preview).*$", "", best)
    text = f"Upgrade to a release {best}" if best.startswith("after") else f"Upgrade to {best} or later"
    return text + (". Some CVEs list no fix, so check the advisory" if len(known) < len(cves) else "")


def reasons(item):
    total, hit, out = len(item["cves"]), item["exploited"], []
    if hit:
        out.append("Exploited in the wild" if total == 1 else
                   f"{'Both' if total == 2 else f'All {total}'} CVEs exploited in the wild" if hit == total else
                   f"{hit} of {total} CVEs exploited in the wild")
    if item["ransomware"]:
        out.append("used in ransomware attacks")
    if item["internet_facing"]:
        out.append("internet-facing")
    if item["epss"] >= EPSS_HIGH:
        out.append(f"{item['epss']:.0%} chance of exploitation in 30 days")
    if not hit and any(c["severity"] == "critical" for c in item["cves"]):
        out.append("critical severity")
    if not hit and any(c["easy"] for c in item["cves"]):
        out.append("can be attacked automatically")
    text = ", ".join(out) or "Affected version"
    return text[0].upper() + text[1:]


TRIAGE = {
    "required": "CISA calls for forensic triage. Save logs and check for compromise before you patch.",
    "advised": "Exploited and internet-facing. Save logs and check for compromise before you patch.",
}


def counts(clients):
    items = [i for c in clients for i in c["items"]]
    out = {p: sum(i["priority"] == p for i in items) for p in PRIORITIES}
    out["check"] = sum(len(c["unclear"]) for c in clients)
    return out


def plural(n, word):
    return f"{n} {word}{'' if n == 1 else 's'}"

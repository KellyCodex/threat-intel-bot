"""Two made-up companies that never go stale.

Each run builds them around whatever CISA listed and vendors published most recently.
The CVEs, dates and fixes are real. The companies are not, and their versions are picked
to be just old enough to be affected.
"""
import csv
import datetime as dt
import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import engine, feeds, matching, status
from .versions import AFFECTED, parse

A, B = "Company A (demo)", "Company B (demo)"
SAVED = Path("output/demo-stack.csv")
WINDOW = 45    # days back to look for exploited CVEs
MAX_AGE = 120  # skip older CVEs that CISA only just listed
FIELDS = ["client", "asset", "vendor", "product", "version", "internet_facing", "owner", "used_for", "data", "if_down",
          "repo", "ecosystem", "managed", "aliases"]
NONE = "None stored, but it could be a way into other systems"

# asset, vendor, product, aliases, internet_facing, owner, used_for, data, if_down
EDGE = [
    ("Operator remote access", "SonicWall", "SMA1000", "SMA1000 Appliances", "yes", "Network lead",
     "Lets operators sign in from off site", "Operator sign-in details", "On-call operators can't connect remotely"),
    ("Remote access gateway", "Citrix", "NetScaler ADC", "NetScaler;ADC", "yes", "Network lead",
     "Lets operators sign in from off site", "Operator sign-in details", "On-call operators can't connect remotely"),
    ("Remote access VPN", "Ivanti", "Connect Secure", "", "yes", "Network lead",
     "Lets operators sign in from off site", "Operator sign-in details", "On-call operators can't connect remotely"),
    ("Control center firewall", "Palo Alto Networks", "PAN-OS", "", "yes", "Network lead",
     "Separates power and water controls from the internet", "None stored, but it could be a way into control systems",
     "Operators can't watch power and water service to base customers"),
    ("Branch firewall", "Fortinet", "FortiOS", "", "yes", "Network lead", "Connects remote pump and power stations", NONE,
     "Operators lose sight of remote stations"),
    ("Web application firewall", "Fortinet", "FortiWeb", "", "yes", "Network lead", "Shields public websites from attacks",
     NONE, "Base customers lose access to public sites"),
    ("Firewall management", "Fortinet", "FortiManager", "", "yes", "Network lead", "Controls every firewall", NONE,
     "Firewall changes stop"),
    ("Device management server", "Fortinet", "FortiClientEMS", "FortiClient EMS", "yes", "IT lead", "Manages staff laptops",
     "Staff device details", "Laptop updates stop"),
    ("Email security gateway", "Barracuda Networks", "Email Security Gateway", "Email Security Gateway (ESG)", "yes", "IT lead",
     "Filters email before it reaches staff", "Staff email, including controlled defense information", "Email to staff stops"),
    ("Mobile device server", "Ivanti", "Endpoint Manager Mobile", "EPMM", "yes", "IT lead", "Manages staff phones",
     "Staff contact details and device locations", "Staff phones lose access to email"),
    ("Application gateway", "F5", "BIG-IP", "", "yes", "Network lead", "Directs traffic to public systems", NONE,
     "Base customers lose access to public sites"),
    ("Virtual server manager", "Broadcom", "VMware vCenter Server", "vCenter Server", "no", "IT lead",
     "Runs the control center's servers", "None stored, but it could be a way into control systems",
     "Servers can't be managed or recovered"),
    ("Contractor remote support", "ConnectWise", "ScreenConnect", "", "yes", "Field services lead",
     "Lets repair contractors reach site equipment", "Site diagrams and controlled defense information",
     "Repairs need someone on site"),
    ("Backup manager", "Veeam", "Service Provider Console", "", "yes", "IT lead", "Manages backups", NONE,
     "Backups can't be checked or restored"),
]
WEB = [
    ("Company website", "Drupal", "Drupal core", "Core", "yes", "Web team", "The public website and customer forms",
     "Customer contact forms", "Customers can't reach the website"),
    ("Partner portal", "PHP Group", "PHP", "", "yes", "Web team", "Where business partners manage their accounts",
     "Partner contacts and customer requests", "Partners stop receiving customer requests"),
    ("Build server", "JetBrains", "TeamCity", "", "yes", "Platform team", "Builds and releases our software",
     "Source code and system passwords", "Software releases stop"),
    ("Source code server", "GitLab", "GitLab", "", "yes", "Platform team", "Stores our software", "Source code and passwords",
     "Software releases stop"),
    ("File transfer", "Progress", "MOVEit Transfer", "", "yes", "IT lead", "Sends files to partners",
     "Customer files and bank details", "Files stop reaching partners"),
    ("Partner message queue", "RabbitMQ", "rabbitmq-server", "", "no", "Platform team", "Sends customer requests to partners",
     "Customer requests", "Requests stop reaching partners"),
    ("Customer database", "MongoDB", "MongoDB Server", "", "no", "Data platform team", "Stores customer profiles",
     "Customer names, addresses and preferences", "Customers can't sign in"),
    ("Session cache", "Redis", "redis", "", "no", "Platform team", "Keeps customers signed in", "Customer sign-in sessions",
     "Customers are signed out of the site"),
    ("Dashboards", "Grafana", "Grafana", "", "yes", "Platform team", "Shows the health of our systems", "System details",
     "The team can't see outages"),
    ("Web server", "Apache Software Foundation", "Apache HTTP Server", "HTTP Server", "yes", "Web team",
     "Delivers the customer website", NONE, "Customers can't reach the website"),
    ("Application server", "Apache Software Foundation", "Apache Tomcat", "Tomcat", "yes", "Web team",
     "Runs customer applications", "Customer account details", "Customers can't use the app"),
]
CLOUD = [("AWS", "Cloud team"), ("Azure", "Cloud team"), ("Snowflake", "Data team"), ("Okta", "IT security"),
         ("CrowdStrike", "IT security"), ("Datadog", "Platform team"), ("Google Workspace", "IT"), ("Jira", "IT"),
         ("Confluence", "IT"), ("NetSuite", "Finance"), ("Stripe", "Finance"), ("Zendesk", "Customer Success")]


def make(client, system, version):
    asset, vendor, product, aliases, net, owner, use, data, down = system
    return {**dict.fromkeys(FIELDS, ""), "client": client, "asset": asset, "vendor": vendor, "product": product,
            "version": version, "aliases": aliases, "internet_facing": net, "owner": owner, "used_for": use, "data": data,
            "if_down": down}


def one_less(version):
    """The version just before a fix: 11.5.1 gives 11.5.0, 9.4.0.033 gives 9.4.0.032. None if it ends in zero."""
    m = re.fullmatch(r"(.*?)(\d+)", version.strip())
    if not m or int(m[2]) == 0:
        return None
    return m[1] + str(int(m[2]) - 1).zfill(len(m[2]))


def affected_version(row, record, older=()):
    """The newest version this record calls affected that isn't also hit by an older exploited CVE."""
    options = set()
    for a in record.get("containers", {}).get("cna", {}).get("affected", []):
        if not matching.same_product(row, a.get("product", "")):
            continue
        for item in a.get("versions", []):
            raw, less, upto = str(item.get("version", "")), item.get("lessThan"), item.get("lessThanOrEqual")
            patch = str(item.get("versionType")).lower() == "patch" and parse(raw) and raw != "0"
            tidy = lambda x: f"{raw}-{x}" if patch and "-" not in x else x
            for bound in str(less or "").split(","):
                options.add(one_less(tidy(bound.strip())) if bound.strip() else None)
            options |= {one_less(x) for x in re.findall(r"<\s*([\d.\-h]+)", raw)}
            options.add(tidy(str(upto)) if upto else None)
            if not less and not upto:
                m = re.match(r"v?([\d.\-h]+)(?:$| \(|\s+and)", raw)
                options.add(m[1] if m else None)
    good = [v for v in options if v and parse(v) and matching.check_record({**row, "version": v}, record)[0] == AFFECTED]
    for version in sorted(good, key=parse, reverse=True):
        if not any(matching.check_record({**row, "version": version}, r)[0] == AFFECTED for r in older):
            return version
    return None


def reset():
    """Forgets the demo companies' history, so every demo opens as a first look."""
    with status.lock:
        data = status.load()
        for part in ("systems", "versions"):
            data[part] = {k: v for k, v in data[part].items() if k.split("|")[0] not in (A, B)}
        status.save(data)
    state = engine.load_state()
    for part in ("clients", "open", "seen"):
        state[part] = {k: v for k, v in state[part].items() if k.split("|")[0] not in (A, B)}
    engine.save_state(state)


def newest(systems, client, kev, recent, today):
    """For each system: its newest exploited CVE, else its newest critical one. Newest first."""
    since = (today - dt.timedelta(days=WINDOW)).isoformat()
    listed = sorted(kev["vulnerabilities"], key=lambda i: i["dateAdded"], reverse=True)

    def load(cve):
        try:
            return feeds.get_cve(cve) or {}
        except Exception:
            return {}

    def find(system):
        row = make(client, system, "")
        vendor = matching.words(row["vendor"])
        hits = [(True, i["dateAdded"], i["cveID"]) for i in listed
                if (vendor in matching.words(i["vendorProject"]) or matching.words(i["vendorProject"]) in vendor)
                and any(n in matching.words(i["product"] + " " + i["vulnerabilityName"]) for n in matching.names(row))]
        older = [load(cve) for _, day, cve in hits if day < since]
        hits = [h for h in hits if h[1] >= since]
        fresh = sorted(((False, day, cve) for cve, (day, products) in recent.items()
                        if any((vendor in matching.words(v) or matching.words(v) in vendor) and v.strip()
                               and matching.same_product(row, p) for v, p in products)), reverse=True)
        for exploited, day, cve in hits[:4] + fresh[:25]:
            record = load(cve)
            published = ((record.get("cveMetadata") or {}).get("datePublished") or "")[:10]
            if published < (today - dt.timedelta(days=MAX_AGE)).isoformat():
                continue
            if not exploited and (matching.cvss(record) or 0) < 9:
                continue
            version = affected_version(row, record, older)
            if version:
                return exploited, day, make(client, system, version)
        return None

    with ThreadPoolExecutor(6) as pool:
        found = [f for f in pool.map(find, systems) if f]
    return sorted(found, key=lambda f: f[:2], reverse=True)


def rows(today=None):
    """The demo stack for today, also saved to output/demo-stack.csv."""
    today = today or dt.date.today()
    kev = feeds.get_kev()
    recent, _, _ = feeds.get_new_cves()
    web, edge = newest(WEB, A, kev, recent, today), newest(EDGE, B, kev, recent, today)
    out = [f[2] for f in web[:5]] + \
        [{**dict.fromkeys(FIELDS, ""), "client": A, "asset": n, "vendor": n, "product": n, "owner": o, "managed": "yes"}
         for n, o in CLOUD] + [f[2] for f in edge[:4]]
    if not web and not edge:
        raise RuntimeError("no recent CVEs fit the demo systems")
    SAVED.parent.mkdir(exist_ok=True)
    with open(SAVED, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, FIELDS)
        w.writeheader()
        w.writerows(out)
    return out

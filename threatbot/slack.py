"""Slack alert: one message a day, written for the people doing the work.

It leads with what changed since the last day, then lists what's still open. The
report file stays on the computer that ran the check, so the message carries
everything someone needs to start.
"""
import datetime as dt
import re

from . import feeds
from .engine import counts, cve_link, plural
from .status import quiet

WEBHOOK = re.compile(r"https://hooks\.slack\.com/services/\w+/\w+/\w+")
MAX_ITEMS = 5     # urgent items listed per client
MAX_FRESH = 3     # systems with new, serious CVEs listed per client
FRESH_DAYS = 30   # how long a newly published CVE counts as new
MAX_CLIENTS = 20  # Slack allows 50 blocks in a message
LIMIT = 2900      # Slack allows 3,000 characters in a block


def clean(text):
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def section(text):
    return {"type": "section", "text": {"type": "mrkdwn", "text": text}}


def context(text):
    return {"type": "context", "elements": [{"type": "mrkdwn", "text": text[:LIMIT]}]}


def urgent(client):
    """P1 systems, with anything new to the client first, then CISA's most recent additions."""
    items = [i for i in client["items"] if i["priority"] == "P1"]
    items.sort(key=lambda i: (i.get("cisa") or {}).get("listed") or "", reverse=True)
    return sorted(items, key=lambda i: not i["new"])


def fresh(i, today):
    """True for a serious but not yet exploited system whose CVE is new to the world or new to this client."""
    if i["priority"] != "P2":
        return False
    limit = (dt.date.fromisoformat(today) - dt.timedelta(days=FRESH_DAYS)).isoformat()
    return any(f["priority"] == "P2" and (f["new"] or f["published"] >= limit) for f in i["cves"])


def urgency(i, today):
    """Why this matters, in one line: CISA's view first, then the CVSS score."""
    c, facts = i.get("cisa"), []
    if not c:
        return ""  # an alert saved by an older version
    if c["active"]:
        facts.append("*CISA: being exploited*" + (f" (listed {short(c['listed'], today)})" if c["listed"] else ""))
        if c["due"]:
            late = (dt.date.fromisoformat(today) - dt.date.fromisoformat(c["due"])).days
            when = f"{plural(late, 'day')} past" if late > 0 else "today" if late == 0 else f"{plural(-late, 'day')} left"
            missed = sum(d < today for d in c["older_due"])
            older = f", plus {plural(missed, 'older missed deadline')}" if missed else ""
            facts.append(f"*deadline {short(c['due'], today)} ({when})*{older}")
        if c["ransomware"]:
            facts.append("used in ransomware")
        if c["triage"]:
            facts.append("forensic check required")
    elif c["assessed"]:
        facts.append("*CISA: no attacks seen yet*" + (", but attack code is public" if c["poc"] else ""))
    else:
        facts.append("Not rated by CISA yet")
    if c["easy"]:
        facts.append("attacks can be automated and give full control")
    if c["cvss"]:
        facts.append(f"CVSS {c['cvss']:g}")
    return "      " + " | ".join(facts)


def fresh_text(i, today):
    f = i["cves"][0]
    link = f"<{cve_link(f['cve'])}|{f['cve']}>" if cve_link(f["cve"]) else clean(f["cve"])
    day = f", published {short(f['published'])}" if f["published"] else ""
    action = clean(i["action"])
    return (f":large_orange_circle: `NEW CVE` *{clean(i['asset'])}*: {action[:1].lower() + action[1:]} "
            f"({clean(i['owner'] or 'No owner')}, {link}, {f['severity'] or 'unrated'}{day})\n{urgency(i, today)}")


def short(iso, today=None):
    """Jan 5, with the year when it's more than six months from today."""
    d = dt.date.fromisoformat(iso)
    far = today and abs((dt.date.fromisoformat(today) - d).days) > 183
    return f"{d:%b} {d.day}" + (f", {d.year}" if far else "")


def item_text(i, today, first_run, triage_all):
    """One line: what to do, who does it, how long it has been open, and where to read more."""
    s = i.get("status")
    fresh = first_run or i["new"] or s
    tag = "" if not i["new"] else "`NEW` " if i["first_seen"] == today else f"`{plural(i['new'], 'NEW CVE')}` "
    top = i["cves"][0]["cve"]
    link = f"<{cve_link(top)}|{top}>" if cve_link(top) else clean(top)
    days = (dt.date.fromisoformat(today) - dt.date.fromisoformat(i["first_seen"])).days
    facts = [clean(i["owner"] or "No owner")] + ([f"open {plural(days, 'day')}"] if days else [])
    facts.append(link + (f" +{len(i['cves']) - 1}" if len(i["cves"]) > 1 else ""))
    if i["triage"] and not triage_all:
        facts.append("*check for a break-in first*")
    action = clean(i["action"])
    again = f"\n      <@{s['user']}>, {s['again']}. If it's done, click *Update status* and pick *Fixed*. If not, update it." if s else ""
    return (f"{':red_circle:' if fresh else ':white_circle:'} {tag}*{clean(i['asset'])}*: "
            f"{action[:1].lower() + action[1:]} ({', '.join(facts)})\n{urgency(i, today)}{again}")


def status_text(i):
    """One short line for a system someone has already dealt with. Slack shows the @ as their display name."""
    s = i["status"]
    who, name = f"<@{s['user']}>", f"*{clean(i['asset'])}*"
    link = f", <{s['link']}|ticket>" if s["link"] else ""
    note = f": {clean(s['note'])}" if s["note"] else ""
    if s["kind"] == "working":
        check = f", next check {short(s['until'])}" if s["until"] else ""
        return f":wrench: {name}: {who} is on it since {short(s['date'])}{check}{link}{note}"
    if s["kind"] == "accepted":
        return f":memo: {name}: risk accepted until {short(s['until'])} ({who}{link}){note}"
    return f":white_check_mark: {name}: fixed ({who}{link}){note}"


def client_text(c, today, triage_all):
    items = urgent(c)
    raised, settled = [i for i in items if not quiet(i)], [i for i in items if quiet(i)]
    lines, size = [f"*{clean(c['name'])}*"], len(c["name"])
    shown = 0
    for i in raised[:MAX_ITEMS] + settled[:MAX_ITEMS]:
        text = status_text(i) if quiet(i) else item_text(i, today, c["first_run"], triage_all)
        if size + len(text) > LIMIT - 300:
            break
        lines.append(text)
        size, shown = size + len(text) + 1, shown + 1
    recent = [i for i in c["items"] if fresh(i, today)]
    for i in recent[:MAX_FRESH]:
        text = status_text(i) if quiet(i) else fresh_text(i, today)
        if size + len(text) > LIMIT - 300:
            break
        lines.append(text)
        size += len(text) + 1
    if len(recent) > MAX_FRESH:
        lines.append(f"and {plural(len(recent) - MAX_FRESH, 'more system')} with new CVEs")
    if len(items) > shown:
        lines.append(f"and {plural(len(items) - shown, 'more urgent item')}")
    if c["cleared"]:
        lines.append(f":white_check_mark: No longer flagged: {clean(', '.join(c['cleared']))[:250]}")
    return "\n".join(lines)


def headline(report):
    items = [i for c in report["clients"] for i in urgent(c)]
    partial = ", check incomplete" if report["blind"] else ""
    cleared = sum(len(c["cleared"]) for c in report["clients"])
    tracked = any(i.get("status") for i in items)
    if not tracked and all(c["first_run"] for c in report["clients"]):
        return (f"{plural(len(items), 'system')} to fix today" if items else "Nothing urgent found") + partial
    raised = [i for i in items if not quiet(i)]
    new = sum(bool(i["new"]) for i in raised)
    again = sum(bool(i.get("status")) and not i["new"] for i in raised)
    rest = len(raised) - new - again
    kinds = [i["status"]["kind"] for i in items if quiet(i)]
    if not tracked:
        parts = [f"{new} new" if new else "Nothing new", f"{rest} still open"]
    else:
        parts = [f"{n} {label}" for n, label in (
            (new, "new"), (rest, "unclaimed"), (again, "need an update" if again > 1 else "needs an update"),
            (kinds.count("working"), "in progress"),
            (kinds.count("fixed"), "fixed")) if n] or ["Nothing to pick up"]
    return ", ".join(parts + ([f"{cleared} no longer flagged"] if cleared else [])) + partial


def message(report):
    day = dt.date.fromisoformat(report["date"])
    title = f"{headline(report)} ({day:%a, %b} {day.day})"
    blocks = [{"type": "header", "text": {"type": "plain_text", "text": title[:150]}}]
    if report["gaps"]:
        blocks.append(section((":warning: *This check is incomplete.* " + clean(" ".join(report["gaps"])))[:LIMIT]))
    items = [i for c in report["clients"] for i in urgent(c) if not quiet(i)]
    triage_all = len(items) > 1 and all(i["triage"] for i in items)
    if triage_all:
        blocks.append(section("Before updating any of these, *save logs and check for a break-in*."))
    busy = [c for c in report["clients"] if urgent(c) or c["cleared"] or any(fresh(i, report["date"]) for i in c["items"])]
    busy.sort(key=lambda c: -sum(bool(i["new"]) for i in urgent(c)))
    blocks += [section(client_text(c, report["date"], triage_all)) for c in busy[:MAX_CLIENTS]]
    foot = []
    if len(busy) > MAX_CLIENTS:
        foot.append(f"{plural(len(busy) - MAX_CLIENTS, 'more client')} with urgent items not shown")
    calm = [c["name"] for c in report["clients"] if c not in busy]
    if calm:
        foot.append(f"Nothing urgent for {clean(', '.join(calm))}")
    n = counts(report["clients"])
    later = [f"{n['P2']} for this week"] * bool(n["P2"]) + [f"{n['P3']} for routine updates"] * bool(n["P3"]) \
        + [f"{n['check']} to check by hand"] * bool(n["check"])
    if later:
        foot.append("Not urgent: " + ", ".join(later))
    if any((i.get("cisa") or {}).get("due") for c in busy for i in urgent(c) if not quiet(i)):
        foot.append("CISA's deadlines are for federal agencies, and a good guide for everyone else")
    foot.append("Confirm the version in the vendor's advisory before updating")
    blocks.append(context(". ".join(foot) + "."))
    return {"text": title, "blocks": blocks, "unfurl_links": False}


def post(webhook, report):
    feeds.http_json(webhook, message(report), tries=1)


def test(webhook):
    feeds.http_json(webhook, {"text": "Threat Bot is connected to this channel."}, tries=1)

"""Who is working on what, kept beside the bot so it works with any ticketing tool.

A status quiets a system in the daily alert. It speaks up again when the status stops
being true: a new CVE, no update for a few days, or a date that has passed.
"""
import datetime as dt
import json
import threading
from pathlib import Path

FILE = Path(".threatbot/status.json")
STALE_DAYS = 3        # "working on it" needs an update after this long
MAX_ACCEPT_DAYS = 90  # longest a risk can be accepted before someone looks again
MAX_WORK_DAYS = 14    # longest someone can ask not to be checked on
KINDS = {"working": "Working on it", "fixed": "Fixed", "accepted": "Accept the risk"}
lock = threading.RLock()


def key(item):
    return "|".join((item["client"], item["asset"], item["product"]))


def load():
    if FILE.exists():
        data = json.loads(FILE.read_text(encoding="utf-8"))
        for s in data["systems"].values():
            s.pop("name", None)  # older versions saved the Slack username, which can come from an email address
        return data
    return {"systems": {}, "versions": {}}


def save(data):
    FILE.parent.mkdir(parents=True, exist_ok=True)
    FILE.write_text(json.dumps(data, indent=1), encoding="utf-8")


def urgent_cves(item):
    """The CVEs that made this system worth raising. A new one brings it back."""
    return sorted(f["cve"] for f in item["cves"] if f["priority"] <= item["priority"])


def record(item, kind, user, today, link="", note="", until=None):
    with lock:
        data = load()
        data["systems"][key(item)] = {"kind": kind, "user": user, "date": today.isoformat(), "link": link,
                                      "note": note, "until": until, "cves": urgent_cves(item)}
        save(data)


def record_version(item, version):
    """Remembers the version someone reported, until the stack file changes."""
    with lock:
        data = load()
        data["versions"][key(item)] = {"was": item["version"], "now": version}
        save(data)


def with_versions(rows):
    """The stack, using versions reported in Slack where the file hasn't caught up yet."""
    versions, out = load()["versions"], []
    for r in rows:
        v = versions.get(key(r))
        out.append({**r, "version": v["now"]} if v and r["version"] == v["was"] else r)
    return out


def attach(clients, today, tidy=False):
    """Adds each system's status. With tidy, forgets systems that are no longer flagged."""
    with lock:
        data = load()
        items = [i for c in clients for i in c["items"]]
        for i in items:
            s = data["systems"].get(key(i))
            i["status"] = {**s, "again": wake(i, s, today)} if s else None
        if tidy:
            flagged = {key(i) for i in items}
            kept = {k: s for k, s in data["systems"].items() if k in flagged}
            if kept != data["systems"]:
                save({**data, "systems": kept})


def wake(item, s, today):
    """Why a system should be raised again, or None while its status still holds."""
    new = set(urgent_cves(item)) - set(s["cves"])
    if new:
        return f"{len(new)} new CVE{'' if len(new) == 1 else 's'} since that update"
    if s["until"] and today.isoformat() >= s["until"]:
        return "the accepted risk has expired" if s["kind"] == "accepted" else "the check-back date is here"
    days = (today - dt.date.fromisoformat(s["date"])).days
    if s["kind"] == "working" and not s["until"] and days >= STALE_DAYS:
        return f"no update for {days} days"
    if s["kind"] == "fixed" and days >= 1:
        return "marked fixed, but still flagged"
    return None


def quiet(item):
    return bool(item.get("status")) and not item["status"]["again"]

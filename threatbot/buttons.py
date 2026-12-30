"""The Slack buttons: "Update status", "Scan GitHub" and "CISO summary".

The daily alert is posted with buttons on it. This module answers the clicks. It
connects out to Slack (Socket Mode), so there is no public website to host, but it
has to be running for the buttons to work.
"""
import datetime as dt
import json
import re
import threading
from pathlib import Path

from . import engine, executive, feeds, safety, slack, status
from .engine import plural
from .versions import release_key

ALERTS = Path(".threatbot/alerts")
KEEP_DAYS = 14
MAX_PACKAGES = 4  # listed per system in the thread
running, guard = set(), threading.Lock()


# ---------- saved alerts ----------

def save_alert(report, rows):
    """Keeps the alert on this computer so a later click can use it. Returns its id."""
    ALERTS.mkdir(parents=True, exist_ok=True)
    limit = dt.datetime.now().timestamp() - KEEP_DAYS * 86400
    for old in ALERTS.glob("*.json"):
        if old.stat().st_mtime < limit:
            old.unlink()
    key = f"{dt.datetime.now():%Y%m%d-%H%M%S}"
    write(key, "alert", {"report": report, "rows": rows})
    return key


def write(key, kind, data):
    (ALERTS / f"{key}.{kind}.json").write_text(json.dumps(data), encoding="utf-8")


def read(key, kind):
    path = ALERTS / f"{key}.{kind}.json"
    if not re.fullmatch(r"\d{8}-\d{6}", key) or not path.exists():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def call(token, method, **body):
    """One Slack API call. Slack reports most errors inside a normal reply."""
    reply = feeds.http_json(f"https://slack.com/api/{method}", body, {"Authorization": f"Bearer {token}"}, tries=1)
    if not reply.get("ok"):
        raise RuntimeError(reply.get("error", "unknown error"))
    return reply


def button(text, action, key, style=None):
    out = {"type": "button", "text": {"type": "plain_text", "text": text}, "action_id": action, "value": key}
    return {**out, "style": style} if style else out


def post_alert(token, channel, report, rows):
    key = save_alert(report, rows)
    call(token, "chat.postMessage", channel=channel, **alert_message(report, key))


def alert_message(report, key):
    message = slack.message(report)
    first = [button("Update status", "update_status", key, "primary")] if targets(report) else []
    message["blocks"].append({"type": "actions", "elements": first + [
        button("Scan GitHub", "scan_github", key), button("CISO summary", "ciso_summary", key)]})
    return message


# ---------- Update status ----------

TELL_ME = "This bot can't read your tickets. Tell it here when you're done."


def targets(report):
    """The systems a status can be set on, in a fixed order so the form can refer to them by number."""
    return [i for c in report["clients"] for i in c["items"] if i["priority"] == "P1" or slack.fresh(i, report["date"])][:100]


def option(text, value):
    return {"text": {"type": "plain_text", "text": text if len(text) <= 75 else text[:74] + "\u2026"}, "value": value}


def field(block, label, element, optional=False, hint=None):
    out = {"type": "input", "block_id": block, "optional": optional, "label": {"type": "plain_text", "text": label},
           "element": {**element, "action_id": "value"}}
    return {**out, "hint": {"type": "plain_text", "text": hint}} if hint else out


def status_form(report, meta, kind="working"):
    """The form. It only shows the questions that fit the chosen status."""
    systems = [option(f"{i['asset']} ({i['client']})", str(n)) for n, i in enumerate(targets(report))]
    kinds = [option(text, k) for k, text in status.KINDS.items()]
    next(k for k in kinds if k["value"] == "fixed")["description"] = {"type": "plain_text", "text": TELL_ME}
    note = {"type": "plain_text_input", "max_length": 200}
    link = field("link", "Ticket link", {"type": "url_text_input"}, True, "Any tool works. The link is for your team. This bot doesn't read tickets.")
    extra = {
        "working": [link, field("until", "Check back on", {"type": "datepicker"}, True,
                                f"Waiting on a vendor or a maintenance window? Pick a date up to {status.MAX_WORK_DAYS} "
                                f"days away. Otherwise the bot checks in after {status.STALE_DAYS} days."),
                    field("note", "Note", note, True)],
        "fixed": [field("version", "Version it runs now", {"type": "plain_text_input", "max_length": 60}, False,
                        "The bot checks this version before it marks the system fixed.")],
        "accepted": [field("until", "Look again on", {"type": "datepicker"}, False,
                           f"Up to {status.MAX_ACCEPT_DAYS} days from now."), field("note", "Why is this OK for now?", note), link],
    }[kind]
    choose = {"type": "input", "block_id": "kind", "dispatch_action": True,
              "label": {"type": "plain_text", "text": "Status"},
              "element": {"type": "radio_buttons", "action_id": "status_kind", "options": kinds,
                          "initial_option": next(k for k in kinds if k["value"] == kind)}}
    return {"type": "modal", "callback_id": "status_form", "private_metadata": json.dumps(meta),
            "title": {"type": "plain_text", "text": "Update status"}, "submit": {"type": "plain_text", "text": "Save"},
            "close": {"type": "plain_text", "text": "Cancel"},
            "blocks": [field("systems", "Systems", {"type": "multi_static_select", "options": systems}), choose, *extra]}


def on_status(web, body):
    """Opens the form."""
    channel, user, thread, key = click(body)
    alert = read(key, "alert")
    if not alert:
        return private(web, channel, user, "That alert is too old to update. Use the newest one.")
    web.views_open(trigger_id=body["trigger_id"],
                   view=status_form(alert["report"], {"key": key, "channel": channel, "ts": thread}))


def on_kind(web, body):
    """Shows the right questions when someone picks a different status."""
    view = body["view"]
    meta = json.loads(view["private_metadata"])
    alert = read(meta["key"], "alert")
    if alert:
        web.views_update(view_id=view["id"], hash=view["hash"],
                         view=status_form(alert["report"], meta, body["actions"][0]["selected_option"]["value"]))


def answers(view):
    values = view["state"]["values"]

    def get(block, part="value"):
        return ((values.get(block) or {}).get("value") or {}).get(part) or ""
    return {"kind": values["kind"]["status_kind"]["selected_option"]["value"],
            "systems": [int(o["value"]) for o in get("systems", "selected_options") or []],
            "link": get("link"), "note": get("note").strip(), "until": get("until", "selected_date") or None,
            "version": get("version").strip()}


def form_errors(a, user, allowed, today):
    """Problems to show in the form, as {field: message}."""
    if a["kind"] == "accepted" and allowed and user not in allowed:
        return {"kind": "Only the CISO can accept a risk."}
    if a["kind"] == "fixed" and len(a["systems"]) != 1:
        return {"systems": "Pick one system at a time, so its version can be checked."}
    if a["kind"] == "fixed" and release_key(a["version"]) is None:
        return {"version": "Enter the exact version, such as 10.2.18-h16."}
    if a["link"] and not re.fullmatch(r"https?://[^\s|<>]+", a["link"]):
        return {"link": "Enter a full web address."}
    if a["until"]:
        days = (dt.date.fromisoformat(a["until"]) - today).days
        if days < 1:
            return {"until": "Pick a date after today."}
        limit = status.MAX_ACCEPT_DAYS if a["kind"] == "accepted" else status.MAX_WORK_DAYS
        if days > limit:
            return {"until": f"Pick a date within {limit} days."}
    return {}


def on_submit(web, body, today=None, **sources):
    """Saves the status, says so in the thread, and redraws the alert."""
    today, meta, a = today or dt.date.today(), json.loads(body["view"]["private_metadata"]), answers(body["view"])
    user = body["user"]["id"]
    channel, ts = meta["channel"], meta["ts"]
    alert = read(meta["key"], "alert")
    if not alert:
        return private(web, channel, user, "That alert is too old to update. Use the newest one.")
    items = [targets(alert["report"])[n] for n in a["systems"]]
    try:
        if a["kind"] == "fixed":
            text = check_fix(items[0], a["version"], alert["rows"], user, today, sources)
        else:
            for i in items:
                status.record(i, a["kind"], user, today, a["link"], a["note"], a["until"])
            what = "is working on" if a["kind"] == "working" else f"accepted the risk until {slack.short(a['until'])} for"
            text = f"<@{user}> {what} *{slack.clean(', '.join(i['asset'] for i in items))}*." + \
                (f" {slack.clean(a['note'])}" if a["note"] else "") + (f" <{a['link']}|Ticket>" if a["link"] else "")
            if a["kind"] == "working":
                text += f" Next check {slack.short(a['until'])}." if a["until"] else ""
                text += "\nThis bot can't read tickets. When it's done, click *Update status* and pick *Fixed*."
        status.attach(alert["report"]["clients"], today)
        web.chat_postMessage(channel=channel, thread_ts=ts, text=text, unfurl_links=False)
        web.chat_update(channel=channel, ts=ts, **{k: v for k, v in alert_message(alert["report"], meta["key"]).items()
                                                   if k != "unfurl_links"})
    except Exception as e:
        print(f"Status update failed: {e}")
        private(web, channel, user, "That status update didn't fully go through. Check the alert, then try again.")


def check_fix(item, version, rows, user, today, sources):
    """Tests a claimed fix. The system is only marked fixed if the new version clears every urgent CVE."""
    label = f"*{slack.clean(item['asset'])}*"
    said = f"<@{user}> says {label} now runs {slack.clean(version)}."
    row = next(r for r in rows if status.key(r) == status.key(item))
    left, unsure, ran = engine.recheck(row, version, item["priority"], **sources)
    if not ran:
        return f"{said} The feeds couldn't be reached, so it stays open. Try again later."
    status.record_version(row, version)
    listed = {f["cve"] for f in item["cves"]}
    unsure = [f for f in unsure if f["cve"] in listed]
    if left or unsure:
        status.record(item, "working", user, today, note=f"now on {version}")
        cves = ", ".join(f["cve"] for f in (left or unsure)[:3])
        return f"{said} :warning: " + (f"That version still has {plural(len(left), 'serious CVE')}: {cves}. It stays open."
                                       if left else f"The records don't settle {cves} for that version. It stays open "
                                                    "until someone checks the vendor's advisory.")
    status.record(item, "fixed", user, today, note=f"now on {version}")
    return f"{said} :white_check_mark: Checked: that clears every serious CVE for this system."


# ---------- Scan GitHub ----------

def scan_text(report, scanned):
    """What the scan means for this alert, urgent first."""
    lines = []
    repo_of = {e["asset"]: e for e in scanned["repos"]}
    for c in scanned["clients"]:
        for asset in dict.fromkeys(i["asset"] for i in c["items"] if i["priority"] == "P1"):
            items = [i for i in c["items"] if i["asset"] == asset]
            hot = [i for i in items if i["priority"] == "P1"]
            lines.append(f":red_circle: *{slack.clean(asset)}* ({slack.clean(c['name'])}, `{repo_of[asset]['repo']}`)")
            for i in hot[:MAX_PACKAGES]:
                more = f" +{len(i['cves']) - 1}" if len(i["cves"]) > 1 else ""
                action = slack.clean(i["action"])
                lines.append(f"      • `{slack.clean(i['product'])}` {slack.clean(i['version'])}: "
                             f"{action[:1].lower() + action[1:]} ({i['cves'][0]['cve']}{more})")
            rest = len(items) - min(len(hot), MAX_PACKAGES)
            if rest:
                lines.append(f"      • and {plural(rest, 'other package')} to update")
    calm = [(c, a) for c in scanned["clients"] for a in dict.fromkeys(i["asset"] for i in c["items"])
            if not any(i["asset"] == a and i["priority"] == "P1" for i in c["items"])]
    if calm:
        lines.append(":large_yellow_circle: *Updates needed, none urgent:* " + ", ".join(
            f"{slack.clean(a)} ({plural(sum(i['asset'] == a for i in c['items']), 'package')})" for c, a in calm))
    flagged = {i["asset"] for c in scanned["clients"] for i in c["items"]}
    clear = [e for e in scanned["repos"] if not e["error"] and e["asset"] not in flagged]
    if clear and not scanned["gaps"]:
        lines.append(":white_check_mark: *No known flaws:* " + ", ".join(
            f"`{e['repo']}` ({plural(e['packages'], 'package')})" for e in clear))
    lines += compare(report, repo_of)
    failed = [e for e in scanned["repos"] if e["error"]]
    lines += [f":warning: Couldn't scan `{e['repo']}`: {slack.clean(e['error'])}." for e in failed]
    loose = sum(e["loose"] for e in scanned["repos"])
    if loose:
        lines.append(f":warning: {plural(loose, 'package')} had no exact version, so {'it was' if loose == 1 else 'they were'} "
                     "not checked.")
    lines += [f":warning: {slack.clean(g)}" for g in scanned["gaps"]]
    outside = [i["asset"] for c in report["clients"] for i in slack.urgent(c) if not i["ecosystem"]]
    if outside:
        lines.append(f"_Not code, so GitHub can't confirm them:_ {slack.clean(', '.join(dict.fromkeys(outside)))}")
    return "\n".join(lines)


def compare(report, repo_of):
    """Checks each package named in the alert against what its repo really uses."""
    lines = []
    for i in (i for c in report["clients"] for i in slack.urgent(c)):
        entry = repo_of.get(i["asset"])
        if not i["ecosystem"] or not entry or entry["error"]:
            continue
        there = entry["versions"].get(i["product"].lower(), [])
        if i["version"] in there:
            continue
        seen = f"uses {', '.join(there)}" if there else "doesn't list it"
        lines.append(f":grey_question: The alert says *{slack.clean(i['asset'])}* runs `{slack.clean(i['product'])}` "
                     f"{slack.clean(i['version'])}, but its repo {seen}. Check what's deployed.")
    return lines


def scan_blocks(report, scanned, key):
    done = [e for e in scanned["repos"] if not e["error"]]
    urgent = {i["asset"] for c in scanned["clients"] for i in c["items"] if i["priority"] == "P1"}
    title = f"GitHub scan: {len(done)} of {plural(len(scanned['repos']), 'repo')} checked, {len(urgent)} urgent"
    blocks = [slack.section(f"*{title}*")]
    chunk = ""
    for line in scan_text(report, scanned).split("\n"):
        if len(chunk) + len(line) > slack.LIMIT:
            blocks.append(slack.section(chunk))
            chunk = ""
        chunk += line[:slack.LIMIT] + "\n"
    blocks += [slack.section(chunk)] if chunk.strip() else []
    blocks = blocks[:47]
    blocks.append(slack.context("Based on what's in the code. The version running in production may differ."))
    blocks.append({"type": "actions", "elements": [button("CISO summary", "ciso_summary", key)]})
    return title, blocks


def on_scan(web, body, github_token, **sources):
    """Runs the scan and answers in the alert's thread."""
    channel, user, thread, key = click(body)

    def reply(text, **more):
        return web.chat_postMessage(channel=channel, thread_ts=thread, text=text, **more)

    alert = read(key, "alert")
    if not alert:
        return private(web, channel, user, "That alert is too old to scan from. Post a new one and use its button.")
    repos = [r["repo"] for r in alert["rows"] if r["repo"]]
    if not repos:
        return private(web, channel, user, "No repos are set up yet. Add them to the `repo` column of the stack file "
                                           "as `owner/name`, then post a new alert.")
    with guard:
        if key in running:
            return private(web, channel, user, "A scan of this alert is already running.")
        running.add(key)
    try:
        reply(f"<@{user}> started a GitHub scan of {plural(len(repos), 'repo')}. This can take a few minutes.")
        scanned = engine.scan_code(alert["rows"], github_token, **sources)
        write(key, "scan", scanned)
        title, blocks = scan_blocks(alert["report"], scanned, key)
        reply(title, blocks=blocks, unfurl_links=False)
    except Exception as e:
        print(f"Scan failed: {e}")
        reply("The GitHub scan failed, so treat these repos as not checked. Details are on the computer running the bot.")
    finally:
        with guard:
            running.discard(key)


# ---------- CISO summary ----------

def on_summary(web, body, allowed=()):
    """Sends the person who clicked a private brief for each client, built from the alert and the last scan."""
    channel, user, thread, key = click(body)
    if allowed and user not in allowed:
        return private(web, channel, user, "This button is only for the CISO.")
    alert = read(key, "alert")
    if not alert:
        return private(web, channel, user, "That alert is too old to summarize. Post a new one and use its button.")
    scanned = read(key, "scan")
    status.attach(alert["report"]["clients"], dt.date.today())
    report = engine.combine(alert["report"], scanned)
    try:
        dm = web.conversations_open(users=user)["channel"]["id"]
        basis = "the advisories and the GitHub scan" if scanned else \
            "the advisories only. Nobody has run the GitHub scan for this alert yet"
        web.chat_postMessage(channel=dm, text=f"Here are your briefs, one per client. They're based on {basis}.\n"
                                              "Open each file in your browser to edit it, save it as a PDF and copy the email.")
        used = set()
        for c in report["clients"]:
            brief = executive.build(c, report["gaps"], report["date"])
            text = f"*{slack.clean(c['name'])}: {brief['level']}*\n{slack.clean(brief['headline'])}. {slack.clean(brief['lead'])}"
            web.files_upload_v2(channel=dm, initial_comment=text, title=f"Risk brief: {c['name']}",
                                filename=executive.filename(c["name"], used), content=executive.html(c, report))
    except Exception as e:
        print(f"Summary failed: {e}")
        return private(web, channel, user, f"The summary couldn't be sent. Slack's reason: `{slack_reason(e)}`.")
    web.chat_postMessage(channel=channel, thread_ts=thread, text=f"<@{user}> was sent the CISO summary privately. Look for Threat Bot under Apps or Direct messages.")


def slack_reason(e):
    """Slack's short error code, or the kind of error if it came from somewhere else."""
    response = getattr(e, "response", None)
    return (response.get("error") if response is not None and hasattr(response, "get") else None) or type(e).__name__


def click(body):
    """Where the click came from. Replies go to the alert's own thread, even from a button inside it."""
    message = body["message"]
    return body["channel"]["id"], body["user"]["id"], message.get("thread_ts") or message["ts"], body["actions"][0]["value"]


def private(web, channel, user, text):
    web.chat_postEphemeral(channel=channel, user=user, text=text)


def listen(bot_token, app_token, github_token="", allowed=(), **sources):
    from slack_bolt import App
    from slack_bolt.adapter.socket_mode import SocketModeHandler
    app = App(token=bot_token)

    @app.middleware
    def stop_if_paused(next):
        if safety.paused():
            print("Paused, so that click was ignored.")
        else:
            next()

    @app.action("scan_github")
    def scan_clicked(ack, body, client):
        ack()  # Slack needs an answer within three seconds, so this comes first
        on_scan(client, body, github_token, **sources)

    @app.action("update_status")
    def status_clicked(ack, body, client):
        ack()
        on_status(client, body)

    @app.action("status_kind")
    def kind_picked(ack, body, client):
        ack()
        on_kind(client, body)

    @app.view("status_form")
    def status_saved(ack, body, client):
        errors = form_errors(answers(body["view"]), body["user"]["id"], allowed, dt.date.today())
        if errors:
            return ack(response_action="errors", errors=errors)
        ack()
        on_submit(client, body, **sources)

    @app.action("ciso_summary")
    def summary_clicked(ack, body, client):
        ack()
        on_summary(client, body, allowed)

    SocketModeHandler(app, app_token).start()

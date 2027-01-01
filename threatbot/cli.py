"""Command line. Run `python -m threatbot --help` for the options."""
import argparse
import base64
import json
import os
import re
import socket
import subprocess
import sys
import webbrowser
from pathlib import Path

from . import ai, buttons, demo, engine, executive, github, report, safety, scan, serve, slack

SETTINGS = Path(".env")
OUTPUT = Path("output")
STACKS = Path("stacks")
DEMO = Path("examples/demo-stack.csv")


def setting(name):
    """An environment variable, or the same name in the local .env file."""
    if os.environ.get(name):
        return os.environ[name]
    if SETTINGS.exists():
        for line in SETTINGS.read_text(encoding="utf-8-sig").splitlines():
            key, _, value = line.partition("=")
            if key.strip() == name:
                return value.strip().strip("\"'")
    return ""


def save_setting(name, value):
    lines = SETTINGS.read_text(encoding="utf-8-sig").splitlines() if SETTINGS.exists() else []
    lines = [x for x in lines if x.partition("=")[0].strip() != name] + [f"{name}={value}"]
    SETTINGS.touch()
    safety.private(SETTINGS)  # before the keys go in
    SETTINGS.write_text("\n".join(lines) + "\n", encoding="utf-8")


def setup(_):
    print("Paste your Slack webhook URL and press Enter.")
    print("Get it from api.slack.com/apps: your app, Incoming Webhooks, Copy.\n")
    url = input("Webhook URL: ").strip().strip("\"'")
    if not slack.WEBHOOK.fullmatch(url):
        sys.exit("\nThat isn't a full webhook URL. It looks like https://hooks.slack.com/services/T.../B.../...\n"
                 "Nothing was saved. Copy it again and rerun setup.")
    try:
        slack.test(url)
    except Exception as e:
        sys.exit(f"\nSlack rejected that URL ({e}). Nothing was saved.\n"
                 "Create a new webhook in your Slack app and rerun setup.")
    save_setting("SLACK_WEBHOOK_URL", url)
    print("\nConnected. A test message is in your channel, and the URL is saved in .env on this computer.")


def connect(_):
    """Saves the keys for the Slack buttons, after checking that each one works."""
    print("This connects the Slack buttons. The README shows where to find each value.\n")

    def ask(label, pattern, hint, check, optional=False):
        value = input(f"{label}{' (press Enter to skip)' if optional else ''}: ").strip()
        if optional and not value:
            return ""
        if not re.fullmatch(pattern, value):
            sys.exit(f"\n{hint} Nothing was saved.")
        try:
            check(value)
        except Exception as e:
            sys.exit(f"\nThat didn't work: {EXPLAIN.get(str(e), e)}. Nothing was saved.")
        return value

    def check_github(token):
        status = github.get(f"{github.API}/rate_limit", token)[0]
        if status != 200:
            raise RuntimeError(f"GitHub rejected the token ({status})")

    bot = ask("Bot token", r"xoxb-[\w-]+", "A bot token starts with xoxb-.", lambda v: buttons.call(v, "auth.test"))
    app = ask("App token", r"xapp-[\w-]+", "An app token starts with xapp-.",
              lambda v: buttons.call(v, "apps.connections.open"))
    channel = ask("Channel ID", r"[CG][A-Z0-9]+", "A channel ID starts with C, like C0123ABCD.",
                  lambda v: buttons.call(bot, "chat.postMessage", channel=v, text="Threat Bot is connected."))
    ciso = ask("CISO's Slack member ID", r"[UW][A-Z0-9]+(,\s*[UW][A-Z0-9]+)*", "A member ID starts with U.",
               lambda v: None, optional=True)
    token = ask("GitHub token", r"(github_pat_|gh[pous]_)\w+", "A GitHub token starts with github_pat_.", check_github,
                optional=True)
    for name, value in (("SLACK_BOT_TOKEN", bot), ("SLACK_APP_TOKEN", app), ("SLACK_CHANNEL", channel),
                        ("CISO_SLACK_IDS", ciso), ("GITHUB_TOKEN", token)):
        save_setting(name, value)
    print("\nConnected. The keys are saved in .env on this computer.")
    if not ciso:
        print("No CISO was set, so anyone in the channel can use the CISO summary button.")
    if not token:
        print("No GitHub token was set, so only public repos can be scanned.")


EXPLAIN = {
    "invalid_auth": "Slack doesn't recognize that token",
    "not_in_channel": "the bot isn't in that channel. In Slack, type /invite @Threat Bot there first",
    "channel_not_found": "Slack can't find that channel. If it's private, invite the bot first",
    "missing_scope": "the Slack app is missing a permission. Create it from slack-app-manifest.json",
}


def only_one():
    """Holds a local port while listening, so a second copy can tell the first is running."""
    lock = socket.socket()
    try:
        lock.bind(("127.0.0.1", 47653))
        return lock
    except OSError:
        lock.close()
        return None


DAILY = """@echo off
cd /d "%~dp0"
if not exist output mkdir output
start "Threat Bot is listening" /min python -m threatbot listen
python -m threatbot run --slack{demo} > output\\daily-log.txt 2>&1
"""
TASK = "Threat Bot daily alert"


def powershell(script):
    """Runs a script passed as encoded text, so folder names with spaces or quotes are safe."""
    code = base64.b64encode(("$ErrorActionPreference='Stop';" + script).encode("utf-16-le")).decode()
    return subprocess.run(["powershell", "-NoProfile", "-EncodedCommand", code], capture_output=True, text=True)


def on_windows():
    return os.name == "nt"


def schedule(a):
    """Has Windows post the alert every weekday morning."""
    if not on_windows():
        sys.exit("This sets up Windows Task Scheduler. On other systems, use cron to run: python -m threatbot run --slack")
    if a.off:
        done = powershell(f"Unregister-ScheduledTask -TaskName '{TASK}' -Confirm:$false")
        sys.exit("The daily alert was already off." if done.returncode else "The daily alert is off.")
    if not setting("SLACK_WEBHOOK_URL") and not setting("SLACK_BOT_TOKEN"):
        sys.exit("Set up Slack first, then run this again.")
    time = input("What time, on weekdays? Press Enter for 07:30: ").strip() or "07:30"
    if not re.fullmatch(r"([01]?\d|2[0-3]):[0-5]\d", time):
        sys.exit("Use 24-hour time, such as 07:30 or 16:00.")
    use_demo = input("Post the demo companies, refreshed with the newest CVEs? (y/n): ").strip().lower().startswith("y")
    folder = Path.cwd()
    Path("daily.bat").write_text(DAILY.format(demo=" --demo" if use_demo else "").replace("\n", "\r\n"), encoding="utf-8",
                                 newline="")
    quote = lambda x: str(x).replace("'", "''")
    done = powershell(
        f"$a=New-ScheduledTaskAction -Execute '{quote(folder / 'daily.bat')}' -WorkingDirectory '{quote(folder)}';"
        f"$t=New-ScheduledTaskTrigger -Weekly -DaysOfWeek Monday,Tuesday,Wednesday,Thursday,Friday -At '{time}';"
        "$s=New-ScheduledTaskSettingsSet -StartWhenAvailable -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries"
        " -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero);"
        f"Register-ScheduledTask -TaskName '{TASK}' -Action $a -Trigger $t -Settings $s -Force | Out-Null")
    if done.returncode:
        sys.exit(f"Windows didn't accept the schedule:\n{done.stderr.strip()[:600]}")
    print(f"\nSet. The alert posts every weekday at {time}, and the buttons turn on with it.")
    print("Stay signed in to Windows. If the computer is asleep or off, it posts when the computer is next on.")
    print("Don't move or rename this folder, or the schedule can't find it.")
    if input("\nPost one now to test it? (y/n): ").strip().lower().startswith("y"):
        done = powershell(f"Start-ScheduledTask -TaskName '{TASK}'")
        print("That didn't start. Try again from Windows Task Scheduler." if done.returncode else
              "Started. Check Slack in a minute or two. If nothing shows up, look in output\\daily-log.txt.")


def serve_all(_):
    buttons_on = bool(setting("SLACK_BOT_TOKEN") and setting("SLACK_APP_TOKEN"))
    if not setting("SLACK_WEBHOOK_URL") and not (setting("SLACK_BOT_TOKEN") and setting("SLACK_CHANNEL")):
        sys.exit("Slack isn't set up yet. Copy .env.example to .env and fill in the Slack lines.")
    serve.serve(setting("ALERT_TIME") or "07:30", setting("DEMO_ALERTS").lower() in ("1", "true", "yes"), buttons_on)


def health(_):
    ok, why = serve.health()
    print(why)
    sys.exit(0 if ok else 1)


def listen(a):
    bot, app = setting("SLACK_BOT_TOKEN"), setting("SLACK_APP_TOKEN")
    if not (bot and app):
        sys.exit("The buttons aren't set up yet. Run: python -m threatbot connect")
    allowed = [x for x in re.split(r"[,\s]+", setting("CISO_SLACK_IDS")) if x]
    lock = only_one()
    if not lock:
        sys.exit("The buttons are already on in another window.")
    print("Listening for button clicks. Leave this window open. Press Ctrl+C to stop.")
    try:
        buttons.listen(bot, app, setting("GITHUB_TOKEN"), allowed, advisories=a.advisories, php=a.php_advisories)
    except ImportError:
        sys.exit("One add-on is missing. Run: python -m pip install -r requirements-buttons.txt")
    except KeyboardInterrupt:
        print("Stopped.")


def run(a):
    files = [Path(p) for p in a.stack] or sorted(STACKS.glob("*.csv"))
    if a.demo:
        print("Building the demo companies from the newest CVEs...")
        try:
            demo.rows()
            demo.reset()
            files = [demo.SAVED]
        except Exception as e:
            print(f"That didn't work ({e}), so this uses the last saved demo companies.")
            files = [demo.SAVED if demo.SAVED.exists() else DEMO]
    if not files:
        files = [DEMO]
        print("No CSV files in the stacks folder yet, so this run uses the made-up demo companies.\n")
    webhook = setting("SLACK_WEBHOOK_URL")
    bot, channel = setting("SLACK_BOT_TOKEN"), setting("SLACK_CHANNEL")
    if a.slack and not webhook and not (bot and channel):
        sys.exit("Slack isn't set up yet. Run: python -m threatbot setup")
    if a.ai and not setting("ANTHROPIC_API_KEY"):
        sys.exit("Add a line to .env first: ANTHROPIC_API_KEY=your-key")
    try:
        rows = [row for path in files for row in engine.read_stack(path)]
    except (engine.StackError, OSError) as e:
        sys.exit(f"Couldn't use the stack file. {e}")
    print(f"Checking {engine.plural(len(rows), 'asset')} from {', '.join(p.name for p in files)}...")
    result = engine.run(rows, a.advisories, a.php_advisories)
    text = None
    if a.ai:
        try:
            text = ai.opening(result, setting("ANTHROPIC_API_KEY"))
        except Exception as e:
            result["gaps"].append(f"The AI summary was skipped: {e}.")

    OUTPUT.mkdir(exist_ok=True)
    page = OUTPUT / "report.html"
    write_executive(result)
    page.write_text(report.html(result, text), encoding="utf-8")
    (OUTPUT / "brief.md").write_text(report.markdown(result, text), encoding="utf-8")
    (OUTPUT / "findings.json").write_text(json.dumps(result["findings"], indent=2), encoding="utf-8")
    show(result, page)
    if a.slack:
        try:
            if bot and channel:
                buttons.post_alert(bot, channel, result, rows)
            else:
                slack.post(webhook, result)
        except Exception as e:
            sys.exit(f"The report is saved, but Slack didn't accept the alert ({EXPLAIN.get(str(e), e)}). "
                     f"To reconnect, run: python -m threatbot {'connect' if bot and channel else 'setup'}")
        print("Posted to Slack.")
    if a.open:
        webbrowser.open(page.resolve().as_uri())


def write_executive(result):
    """One file per client, so a summary can be forwarded without exposing another client."""
    folder = OUTPUT / "executive"
    folder.mkdir(exist_ok=True)
    for old in folder.glob("*.html"):
        old.unlink()
    used = set()
    for c in result["clients"]:
        c["executive"] = executive.filename(c["name"], used)
        (folder / c["executive"]).write_text(executive.html(c, result), encoding="utf-8")


def show(result, page):
    print()
    for c in result["clients"]:
        n = engine.counts([c])
        print(c["name"])
        print(f"  P1 act today: {n['P1']}   P2 this week: {n['P2']}   P3 scheduled: {n['P3']}   "
              f"Manual check: {n['check']}")
        for i in c["items"]:
            if i["priority"] == "P1":
                print(f"  P1  {i['asset']}: {i['action']}")
        print()
    if result["gaps"]:
        print("INCOMPLETE. Some checks did not run:")
        for g in result["gaps"]:
            print(f"  - {g}")
        print()
    print(f"Full report: {page}")
    print(f"Executive briefs: {OUTPUT / 'executive'}")


def scan_repos(a):
    found, files, problems = scan.scan(a.folder)
    for p in problems:
        print(f"Check: {p}", file=sys.stderr)
    if not found:
        sys.exit("No packages with exact versions were found.")
    out = Path(a.out) if a.out else STACKS / f"{''.join(x if x.isalnum() else '-' for x in a.client.lower())}.csv"
    if out.exists():
        sys.exit(f"{out} already exists. Rename it, or choose another name with --out.")
    out.parent.mkdir(exist_ok=True)
    scan.write_csv(found, a.client, out, a.internet_facing)
    print(f"Read {engine.plural(len(files), 'file')} and wrote {engine.plural(len(found), 'package')} to {out}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="threatbot", description="Checks a tech stack against live vulnerability "
                                                              "feeds and says what to fix first.")
    sub = p.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run", help="check the stack and write the report")
    r.add_argument("stack", nargs="*", help="stack CSV files (default: every CSV in the stacks folder)")
    r.add_argument("--slack", action="store_true", help="post the alert to Slack")
    r.add_argument("--demo", action="store_true", help="use made-up companies built from the newest CVEs")
    r.add_argument("--open", action="store_true", help="open the report in your browser")
    r.add_argument("--ai", action="store_true", help="add an opening written by Claude")
    r.add_argument("--advisories", metavar="FOLDER", help="local copy of github/advisory-database, used instead of OSV")
    r.add_argument("--php-advisories", metavar="FOLDER", help="local copy of FriendsOfPHP/security-advisories")
    r.set_defaults(go=run)
    s = sub.add_parser("setup", help="connect Slack (one time)")
    s.set_defaults(go=setup)
    b = sub.add_parser("connect", help="connect the Slack buttons and GitHub (one time)")
    b.set_defaults(go=connect)
    w = sub.add_parser("listen", help="answer clicks on the Slack buttons")
    w.add_argument("--advisories", metavar="FOLDER")
    w.add_argument("--php-advisories", metavar="FOLDER")
    w.set_defaults(go=listen)
    d = sub.add_parser("schedule", help="post the alert every weekday morning (Windows)")
    d.add_argument("--off", action="store_true", help="stop the daily alert")
    d.set_defaults(go=schedule)
    v = sub.add_parser("serve", help="post every weekday morning and answer the buttons, without Windows (used by Docker)")
    v.set_defaults(go=serve_all)
    h = sub.add_parser("health", help="say whether serve is working")
    h.set_defaults(go=health)
    c = sub.add_parser("scan", help="build a stack CSV from a folder of cloned repos")
    c.add_argument("folder")
    c.add_argument("--client", required=True)
    c.add_argument("--out")
    c.add_argument("--internet-facing", action="store_true")
    c.set_defaults(go=scan_repos)
    a = p.parse_args(argv)
    if safety.paused():
        sys.exit("Threat Bot is paused. Resume it from Master of Puppets, or delete the PAUSED file.")
    if SETTINGS.exists():
        safety.private(SETTINGS)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    a.go(a)

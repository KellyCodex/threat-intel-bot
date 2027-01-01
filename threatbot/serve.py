"""Runs the morning alert and the Slack buttons without Windows. This is what the container starts."""
import datetime as dt
import json
import re
import subprocess
import sys
import time
from pathlib import Path

STATE = Path(".threatbot/serve.json")
EVERY = 30        # seconds between checks
SILENT = 120      # seconds without a check before it counts as unhealthy


def read():
    try:
        return json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def save(state):
    STATE.parent.mkdir(exist_ok=True)
    spare = STATE.with_suffix(".tmp")
    spare.write_text(json.dumps(state), encoding="utf-8")
    spare.replace(STATE)  # a health check never sees half a file


def due(now, at, last):
    """True once per weekday, at or after the alert time. If it was off at that time, it catches up."""
    return now.weekday() < 5 and now.strftime("%H:%M") >= at and last != now.date().isoformat()


def health(now=None):
    """Returns (healthy or not, why). A failed alert counts as unhealthy, so nobody gets a fake all-clear."""
    state = read()
    if (now or time.time()) - state.get("beat", 0) > SILENT:
        return False, "It has stopped checking the time."
    if state.get("failed"):
        return False, f"The {state['last']} alert failed. See the log."
    return True, "Running."


def start(command):
    return subprocess.Popen([sys.executable, "-m", "threatbot", *command])


def serve(at, demo, buttons):
    if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", at):
        sys.exit("ALERT_TIME must be 24-hour time, such as 07:30.")
    state, now = read(), dt.datetime.now()
    if "last" not in state and due(now, at, None):
        state["last"] = now.date().isoformat()  # a first start in the afternoon shouldn't post a morning alert
    listener = start(["listen"]) if buttons else None
    print(f"Posting every weekday at {at}. It is {now:%H:%M} here. Buttons: {'on' if buttons else 'off'}.", flush=True)
    while True:
        now = dt.datetime.now()
        if due(now, at, state.get("last")):
            alert = start(["run", "--slack", *(["--demo"] if demo else [])])
            while alert.poll() is None:
                save({**state, "beat": time.time()})
                time.sleep(1)
            state.update(last=now.date().isoformat(), failed=alert.returncode != 0)
        save({**state, "beat": time.time()})
        if listener and listener.poll() is not None:
            sys.exit("The Slack buttons stopped.")  # the container restarts both
        time.sleep(EVERY)

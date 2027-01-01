# Threat Bot

[![Tests](https://github.com/KellyCodex/threat-intel-bot/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/KellyCodex/threat-intel-bot/actions/workflows/tests.yml)

Threat Bot checks what your clients run against live vulnerability feeds and tells responders what to fix first.

- **One action per asset.** Ten CVEs on one firewall become one upgrade, not ten alerts.
- **Exploited first.** Priorities come from real-world exploitation and exposure, not only CVSS.
- **Compromise checks.** It flags when to look for an attacker before patching, including CVEs that CISA marks for forensic triage.
- **Honest about gaps.** If a feed fails or a version is unclear, the report says so. It never shows that as an all-clear.

It reads public feeds, your CSV and, if you connect it, package lists from GitHub. It never changes a repo or touches client systems.

## What it looks like

These use the made-up demo companies. The CVEs are real.

### 1. The Slack alert tells responders what to fix first

One message a day. Each system shows the fix, who owns it, and why it's urgent. The buttons track work, scan GitHub and send the CISO a summary.

![Slack alert listing six systems to fix today, with CISA deadlines and three buttons](docs/slack-alert.png)

**Update status** lets the team say who is working on what. It takes a ticket link from any tool.

![Update status form with choices for working on it, fixed and accept the risk](docs/slack-update-status.png)

**Fixed** gets checked. The bot tests the new version against the CVEs, and keeps the system open if it's still affected.

![Thread where the bot accepts two fixes and rejects three because the version is still affected](docs/slack-fix-check.png)

**CISO summary** sends a private brief for each client to whoever clicks it.

![Private message from Threat Bot with a risk brief for each company](docs/slack-ciso-summary.png)

### 2. The report has the technical detail

Filter by client or priority, open the CVEs behind each item, and copy any item as a ticket.

![Report with a count of urgent items for each client, then the systems to fix](docs/report.png)

### 3. The brief gives executives the business risk

Page 1 covers brand, legal, finance, operations, customers and staff. The CISO edits it in the browser before sending.

![Page 1 of the executive brief, with the risk level and what it means for each part of the business](docs/brief-business-risk.png)

Page 2 has possible fines, reporting deadlines and the systems involved.

![Page 2 of the executive brief, with possible fines and a table of systems](docs/brief-details.png)

## Quick start

You need Python 3.10 or newer. Only the Slack buttons need anything else installed.

**Windows:** double-click `2 - Run report.bat`. The first run uses made-up companies, and the report opens in your browser.

**Any system:**

```
python -m threatbot run --open
```

### Connect Slack

Create an [incoming webhook](https://api.slack.com/messaging/webhooks) in Slack, then double-click `1 - Set up Slack.bat` or run:

```
python -m threatbot setup
```

You only do this once. After that, use `3 - Run and post to Slack.bat` or add `--slack`.

### Add buttons to the Slack alert

The webhook above can only post. With a Slack app, each alert gets three buttons:

- **Update status** lets anyone say who is working on what. See [Tracking work](#tracking-work).
- **Scan GitHub** reads the package list of every repo in your stack file, checks it for known flaws, and answers in the alert's thread.
- **CISO summary** sends whoever clicks it a private risk brief for each client, based on the alert and the latest scan.

**1. Create the Slack app.** Go to [api.slack.com/apps](https://api.slack.com/apps), click **Create New App**, then **From a manifest**. Pick your workspace and paste in everything from `slack-app-manifest.json`. If Slack shows a YAML tab, `slack-app-manifest.yaml` works too.

**2. Collect these values.**

| Value | Where to find it |
|---|---|
| Bot token (`xoxb-`) | In the app, **Install App**, then install it to your workspace |
| App token (`xapp-`) | **Basic Information**, **App-Level Tokens**, **Generate**. Add the `connections:write` scope |
| Channel ID (`C...`) | In Slack, open the channel's details. It's at the bottom of the About tab |
| CISO's member ID (`U...`), optional | In Slack, their profile, the three dots, **Copy member ID**. Without it, anyone in the channel can use the button |
| GitHub token, optional | GitHub **Settings**, **Developer settings**, **Fine-grained tokens**. Choose only the repos to scan, and give it **Contents: Read-only**. Without it, only public repos can be scanned |

If you made the app from an older copy of this file, open **App Home** in the app settings and turn on the **Messages Tab**, or the CISO summary may not arrive.

**3. Invite the bot.** In the channel, type `/invite @Threat Bot`.

**4. Connect.** Double-click `4 - Set up Slack buttons.bat`, or run:

```
python -m pip install -r requirements-buttons.txt
python -m threatbot connect
```

**5. Keep it listening.** Double-click `5 - Turn on Slack buttons.bat`, or run `python -m threatbot listen`. The buttons only work while that window is open. Post alerts from the same computer, because that's where each alert is kept (for 14 days).

## Run it every morning

On Windows, double-click `7 - Post every morning.bat`. It asks for a time, then sets up a weekday task that posts the alert and turns the buttons on. Stay signed in to Windows. If the computer is asleep or off, the alert posts when it's next on. To stop it, run `python -m threatbot schedule --off`.

## Run it in Docker

This runs the same alert and buttons on any always-on computer or server, with no Windows needed.

1. Put your stack CSV files in `stacks`.
2. Copy `.env.example` to `.env` and fill in the Slack lines. `ALERT_TIME` and `TZ` set when it posts.
3. Run `docker compose up -d --build`.

| To do this | Run |
|---|---|
| Try the demo without Slack | `docker compose run --rm threat-bot run --demo` |
| Post an alert now | `docker compose exec threat-bot python -m threatbot run --slack` |
| Copy the reports out | `docker compose cp threat-bot:/app/output ./output` |
| See if it's healthy | `docker compose ps` |
| Stop it | `docker compose down` |

If it's off at the alert time, it catches up when it's back on. If an alert fails, Docker shows the bot as unhealthy until the next one works. Run it in one place only, or you'll get two alerts.

The container has no admin rights, can't change its own code, and can only write to its reports and memory. Keys and client files are never copied into it.

## Show it to someone

`6 - Post a fresh demo.bat` builds two made-up companies around whatever CISA listed and vendors published most recently, then posts the alert. The CVEs are real. The companies and their versions aren't. Each demo is saved to `output/demo-stack.csv`.

## Tracking work

Teams use different tools, so the status lives in Slack and can link to a ticket anywhere. Click **Update status** on the alert and pick one:

| Status | What happens |
|---|---|
| Working on it | The system moves to a short "in progress" line. After 3 days without an update, it comes back and asks the person. If they're waiting on a vendor or a maintenance window, they can pick a check-back date up to 14 days away |
| Fixed | You enter the new version, and the bot checks it. If the version is still affected, the system stays open |
| Accept the risk | It stays quiet until the date you pick, up to 90 days away. If a CISO is set, only they can do this |

The bot doesn't read tickets. Closing one in another tool changes nothing here, so someone has to pick **Fixed** in Slack. The form says this too.

A new urgent CVE always brings a system back, whatever its status. The version you enter for a fix is used in later checks until the stack file changes. Status is kept on the computer running the bot. To change the limits, edit the top of `threatbot/status.py`.

## Add your own stack

Copy `examples/blank-stack.csv` into the `stacks` folder, rename it, and fill it in. `examples/demo-stack.csv` shows what good rows look like. Each row is one thing a client runs. Every CSV in that folder is checked on each run.

| Column | What to enter |
|---|---|
| `client`, `vendor`, `product` | Required |
| `version` | The exact version, such as `10.2.8-h3`. If it's blank, the bot can't confirm a match |
| `ecosystem` | Only for open source packages: `npm`, `PyPI`, `Maven`, `NuGet`, `Packagist` and so on |
| `internet_facing` | `yes` if it can be reached from the internet. This raises its priority. Leave it blank only if you don't know |
| `managed` | `yes` if the vendor patches it for you, as with most cloud services |
| `aliases` | Other names for the product, separated by `;` |
| `asset`, `owner` | The name responders know it by, and who fixes it |
| `used_for` | What the business uses it for, in plain words. Shown in the executive brief |
| `data` | What information it holds or handles, such as "Member names and health plan choices". Legal needs this one |
| `if_down` | What stops working without it |
| `repo` | The system's GitHub repo, as `owner/name`. For a system with only a repo to scan, `vendor`, `product` and `version` can be blank |

Excel can change versions, such as `8.10` to `8.1`. Format the version column as text first.

To build a stack from code, clone the client's repos into one folder and run:

```
python -m threatbot scan path/to/repos --client "Client A"
```

This reads lock files for PHP, JavaScript, .NET and Python.

## Priorities

| Priority | Meaning |
|---|---|
| P1 Act today | Known to be exploited, and either internet-facing or used in ransomware attacks |
| P2 This week | Known to be exploited, or critical severity, or at least a 10% EPSS score, or internet-facing with a flaw CISA says can be attacked automatically for full control |
| P3 Scheduled | Affected, with none of the above |

The executive brief rates a client High if it has any P1, Moderate if it has any P2, and Low otherwise. If a check failed and nothing was found, it says Not rated.

To match your own policy, change `priority()` in `threatbot/engine.py`.

"Before patching" appears when CISA marks a CVE for forensic triage, or when an exploited CVE is on an internet-facing asset. The second rule is this project's own.

## Output

Each run writes these to the `output` folder:

- `report.html`: the full report, with filters and a "Copy as ticket" button
- `executive`: a risk brief for each client, plus a short email to send with it. Page 1 leads with the risk to the business: brand, legal, finance, operations, customers and staff. Page 2 has possible fines, reporting deadlines and the systems involved. The CISO checks and edits both, saves the page as a PDF and attaches it. It asks for nothing, and it isn't legal or financial advice
- `brief.md`: the same report as plain text
- `findings.json`: every result, including what was ruled out

The Slack alert is one message. Under each system, one line shows why it's urgent: whether CISA says it's being exploited, CISA's deadline, ransomware use, whether a forensic check is required, how easy it is to attack, and the CVSS score. CISA's deadlines are for federal agencies. It lists P1 systems, plus P2 systems with a CVE that is new to the client or was published in the last 30 days. It shows what is new, what is still open and for how long, and what is no longer flagged since the last day it ran. Nothing is called cleared when a feed has failed.

### Before you send a brief

- It says the team is isolating a possible attacker, following its recovery plan and on a conference bridge. The bot can't check that, so edit anything that isn't true yet.
- The amounts are legal limits and industry averages, not an estimate for one event. They were checked on December 30, 2026, and are kept at the top of `threatbot/impact.py` and in `fines()` below it. Have legal counsel confirm which ones apply.

| Amount | Source |
|---|---|
| California, per person | [CalPrivacy](https://cppa.ca.gov/regulations/cpi_adjustment.html), Civil Code 1798.150. New amounts start January 1, 2027 |
| HIPAA | [Federal Register, October 21, 2026](https://www.federalregister.gov/documents/2026/10/21/2026-21524/no-adjustment-to-hhs-civil-monetary-penalty-amounts-for-2026), which keeps the 2025 amounts |
| GDPR | Article 83(5) |
| Defense contracts | False Claims Act, 31 U.S.C. 3729, and DFARS 252.204-7012 |
| Average breach cost | [IBM Cost of a Data Breach](https://www.ibm.com/reports/data-breach) |

## Data sources

| Source | Used for |
|---|---|
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Which CVEs are being exploited |
| [CVE records](https://github.com/CVEProject/cvelistV5) | Which versions the vendor says are affected |
| [Daily CVE files](https://github.com/CVEProject/cvelistV5/releases) | CVEs published lately, exploited or not. The first run downloads 30 days (roughly 200 MB). After that it's about a day at a time, and up to 90 days are kept |
| [OSV](https://osv.dev) | Open source packages |
| [EPSS](https://www.first.org/epss/) | How likely a CVE is to be exploited soon |

For PHP packages, download [FriendsOfPHP/security-advisories](https://github.com/FriendsOfPHP/security-advisories) and add `--php-advisories FOLDER`. It lists PHP CVEs that other sources can miss. To keep package names on your own computer, download [github/advisory-database](https://github.com/github/advisory-database) and add `--advisories FOLDER`.

## Limits

- Firewalls, servers and apps are checked against every exploited CVE and every CVE published lately. An older CVE that was never exploited won't appear.
- When a vendor's record is too vague to compare, and the installed version clearly came out at least a year after the CVE, the bot sets that CVE aside. The report lists these under Coverage.
- It doesn't warn that a product is out of support.
- It doesn't know about workarounds, disabled features or special editions.
- A GitHub scan shows what is in the code. The version running in production may differ.
- Confirm every upgrade in the vendor's advisory before you act on it.

## Protecting client data

Stack files and reports describe a client's weak spots. Git ignores `stacks`, `output` and `.env`, but the GitHub website's upload page does not, so don't drag those in. Package names and versions go to OSV, and CVE numbers go to EPSS. `--slack` sends the alert to your channel, and the CISO summary button sends briefs through Slack. The keys in `.env` are stored as plain text, so protect the computer they're on. `--ai` adds an opening written by Claude and sends the top findings, including client names, to Anthropic.

## Security built in

- Only your Windows account can open `.env`. The bot resets that every time it runs.
- Keys go straight to Slack, GitHub or Anthropic. If one of those tries to redirect a request that carries a key, the bot stops.
- Reports and briefs can't load or send anything over the internet, even if a CVE record contains something nasty.
- `slack_bolt` and its parts are locked to exact versions, and pip refuses a copy that doesn't match its fingerprint. So are the GitHub Actions.
- A file named `PAUSED` in this folder stops every run and button.
- The AI opening is optional, has no tools, and is thrown away if it names a CVE that wasn't matched.

If a Slack key leaks, use **Revoke All OAuth Tokens** on the app's **OAuth & Permissions** page, then install the app again. Reinstalling by itself keeps the old key working.

## Development

```
python -m unittest discover -v
```

| File | Job |
|---|---|
| `feeds.py` | Downloads the feeds |
| `versions.py` | Decides whether a version is affected |
| `matching.py` | Matches products and packages to CVEs |
| `engine.py` | Sets priorities and groups CVEs into actions |
| `github.py` | Reads package lists from GitHub |
| `buttons.py` | Answers the Slack buttons |
| `serve.py` | Runs the alert and buttons in Docker |
| `demo.py` | Builds demo companies from the newest CVEs |
| `status.py` | Remembers who is working on what |
| `impact.py` | Turns each system's data and purpose into the risk for each team |
| `report.py`, `executive.py`, `slack.py` | Write the output |

## License

[MIT](LICENSE). To report a security problem, see [SECURITY.md](SECURITY.md).

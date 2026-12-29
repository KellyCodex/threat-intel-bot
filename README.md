# Threat intel bot

Reads a CSV of what each client runs, checks it against live CVE feeds, and writes a ranked brief.

## Run it

Needs Python 3.9+ and nothing else.

```
python3 threatbot.py stack.csv
```

This writes `brief.md` (the summary) and `findings.json` (every match, including what was ruled out).

| Option | What it does | Set first |
|---|---|---|
| `--slack` | Posts the brief to Slack | `SLACK_WEBHOOK_URL` |
| `--advisories FOLDER` | Checks open source packages against a downloaded copy of GitHub's advisory database, so the package list stays on your computer | See below |
| `--php-advisories FOLDER` | Adds a second source for PHP packages. Use it for any client with PHP | See below |
| `--ai` | Adds an AI-written opening and a forwardable note | `ANTHROPIC_API_KEY` |

To download the advisory database (run `git pull` in that folder to refresh it):

```
git clone --depth 1 https://github.com/github/advisory-database.git
python3 threatbot.py stack.csv --advisories advisory-database
```

For PHP, also run `git clone --depth 1 https://github.com/FriendsOfPHP/security-advisories.git php-advisories` and add `--php-advisories php-advisories`.

This is the better-tested option. The default sends package names and versions to OSV.dev.

Every weekday at 7am with cron:

```
0 7 * * 1-5 cd /path/to/bot && python3 threatbot.py stack.csv --slack
```

From the second run on, CVEs that weren't there before are marked `NEW`.

## Build the CSV from code

Clone the client's repos into one folder, then:

```
python3 scan_repos.py repos --client "Client A" --out client-a.csv
python3 threatbot.py client-a.csv --advisories advisory-database --php-advisories php-advisories
```

It reads lock files for PHP, JavaScript, .NET and Python, and shows which repos use each package. It prints a `Check:` line for anything it couldn't read. Add `--internet-facing` for public apps. PHP itself isn't in lock files, so add a row for it: vendor `PHP Group`, product `PHP`, and the version.

## The CSV

| Column | Notes |
|---|---|
| `client`, `vendor`, `product` | Required. |
| `version` | The exact version, such as `10.2.8-h3` or `13.1-48.47`. If blank, products go to "needs a person to check" and packages are skipped with a warning. |
| `ecosystem` | Only for open source packages: `npm`, `PyPI`, `Maven`, `Go` and so on. Leave blank for everything else. |
| `internet_facing` | `yes` or `no`. Changes the ranking. |
| `managed` | `yes` for cloud services the vendor patches, such as Okta or S3. They're listed in the brief but not checked. |
| `aliases` | Other names for the product, separated by `;`. Useful after a rebrand. |
| `asset`, `owner` | Shown in the brief. |

## How it ranks

- **Act today:** known to be exploited, and either internet-facing or used in ransomware attacks
- **This week:** known to be exploited, or 10%+ EPSS, or critical
- **Plan it:** everything else

To change this, edit `rank()` in `threatbot.py`.

## Limits

- Firewalls, servers and apps are checked only against CISA's known-exploited list. A new critical CVE that isn't on that list yet won't appear. Open source packages are checked against every published advisory in OSV or GitHub's database.
- "Ruled out" means the vendor's record doesn't list that version as affected. End-of-life versions are sometimes left out of those records.
- It doesn't know that some CVEs need a certain setup. For example, PHP CVE-2024-4577 only affects PHP running in CGI mode on Windows.
- It doesn't know when a version is out of support. Old versions can look clean because nobody publishes fixes for them anymore.
- Packages are only as accurate as the advisory data. GitHub and the vendor sometimes list different version ranges for the same CVE.
- It doesn't know about workarounds, disabled features or special editions such as FIPS.
- Confirm the upgrade target in the vendor's advisory before anyone patches.

## Client data

`stack.csv`, `brief.md`, `findings.json` and `.threatbot_seen.json` describe a client's weak spots. Keep them out of public repos. `--ai` sends the top matches, including client names, to Anthropic's API, and `--slack` posts the brief to your channel, so get the client's permission first.

## Tests

```
python3 -m unittest test_threatbot.py
```

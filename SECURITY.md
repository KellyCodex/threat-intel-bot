# Security

## Report a problem

Please don't open a public issue for a security problem. On this repo's **Security** tab, choose **Report a vulnerability**. Include what you did, what happened and which file is involved.

A wrong all-clear counts as a security problem. If Threat Bot says a version is safe and the vendor says it isn't, report it with the CVE number, product and version.

Never include real client data or Slack or GitHub keys in a report.

## What it can reach

- It reads public vulnerability feeds and your stack files. It never scans or changes client systems.
- A GitHub token only needs read access to the contents of the repos you choose.
- Keys are kept in `.env` on the computer that runs it, as plain text.
- See "Protecting client data" in the README for what leaves that computer.

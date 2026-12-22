# threat-intel-enricher
Automate the enrichment of IPs, domains, and file hashes using open-source threat intelligence APIs. 

Threat Intel Enricher

Automate the enrichment of IPs, domains, and file hashes using open-source threat intelligence APIs. Built for analysts who want fast, consolidated context during triage — without needing to log into multiple platforms.

Overview

Threat Intel Enricher takes a list of indicators (IPs, domains, URLs, or hashes) and queries multiple free APIs to return threat intelligence context in a single, formatted output.

It’s designed to:

Speed up incident response and alert triage

Reduce tab-switching during investigations

Provide a simple baseline for enrichment automation

Features

Enrich indicators from VirusTotal, AbuseIPDB, OTX (AlienVault), or urlscan.io

Configurable API keys via .env file

Output options: table, JSON, or CSV

CLI-friendly for fast enrichment from command line

Sample dataset included for quick testing

Example Usage
python src/enricher.py --input data/indicators_sample.csv --output results.csv


Sample output:

Indicator	Type	Reputation	Source	Last Seen	Classification
8.8.8.8	IP	Clean	VT, AbuseIPDB	2025-10-25	benign
bad-domain.biz	Domain	Malicious	OTX, VT	2025-10-24	phishing
Configuration

Copy .env.example to .env

Add your API keys:

VIRUSTOTAL_API_KEY=yourkey
ABUSEIPDB_API_KEY=yourkey
OTX_API_KEY=yourkey

Architecture
[Indicators] → [Enrichment APIs] → [Normalization] → [Output Formatter]


Each API module runs in parallel to speed up enrichment.
Results are merged and deduplicated by indicator type.

Roadmap

 Add integration with Slack/Teams for automated enrichment sharing

 Add YARA-L rules output support

 Add enrichment for WHOIS and passive DNS

 Containerize with Docker

Running tests
pytest tests/

License

MIT License.
API results and example data are for demonstration only — do not use in production without verifying terms of service.

Utilize Houndoom from Ivan 

Why this project?

Security operations teams waste time manually pulling intel from multiple sources.
This project shows how simple automation can streamline that workflow — and highlights scripting, API integration, and security analysis skills.

# WebCheck Pro 3 – Research, Website Analysis & Defensive Security Platform

Version 3 builds a modular platform around the original scanner (described below, unchanged).
It runs on **Windows, macOS and Linux** as a desktop app, CLI, REST API and Docker services.

| Area | What it does | Docs |
|---|---|---|
| Website scan | 29 recon + security checks, grading, HTML/MD/JSON reports | below |
| Crawler | Authorised recursive crawling, robots.txt, sitemaps, structured data, broken links, duplicates, snapshots and change detection, full-text search | `docs/PLATFORM.md` |
| Vulnerability intelligence | NVD, CVE List, CWE, CVSS, EPSS, CISA KEV, OSV/GHSA sync; asset inventory, SBOM (CycloneDX/SPDX), matching, risk ranking, remediation, alerts | `docs/VULNINTEL.md` |
| Business research | SEC EDGAR, GLEIF, Companies House, OpenCorporates, Wikidata, GitHub, OpenAlex, ORCID, Crossref, NPPES, approved directories; ownership graphs, maps, timelines | `docs/RESEARCH_SOURCES.md` |
| Search & analysis | Boolean/fuzzy/phonetic/geo queries, entity resolution with human review, source reliability, confidence, conflicts, history | `docs/ANALYSIS.md` |
| AI assistant | Local models (Ollama, LM Studio, llama.cpp) or optional cloud; cited answers, summaries, reports, fact checks | `docs/AI.md` |
| Platform | SQLite or PostgreSQL, job workers + scheduler, encrypted secrets, hash-chained audit log, RBAC + MFA, privacy controls, backups | `docs/PLATFORM.md` |
| REST API & exports | FastAPI `/api/v1` with MFA/RBAC/tokens; PDF, CSV, Excel, JSON | `docs/API.md` |
| Desktop app | Sidebar workspace for every area, dashboards, live job progress, settings, admin | `docs/GUI.md` |
| Install | Graphical installer/repair/uninstaller (`setup_gui.py`), Windows installer + PyInstaller + Inno Setup, Linux systemd, Docker Compose, CI on all three OSes | `docs/INSTALL.md`, `docs/INSTALLER.md`, `docs/WINDOWS_COMPAT.md`, `docs/RELEASING.md` |

Quick start (any OS, Python 3.11+):

```bash
pip install -r requirements.txt
python -m webcheck_pro init        # creates config, database and the first admin
python run_gui.py                  # desktop app
python -m webcheck_pro --help      # all platform commands (crawl, vuln-sync, research-search, api, worker ...)
```
Windows: `powershell -ExecutionPolicy Bypass -File deploy\windows\install.ps1`.
Guided per-user install on any OS (with Repair / Uninstall, standard library only): `python setup_gui.py`
(see `docs/INSTALLER.md`).

**People data policy:** research is about organisations. Individuals appear only in a published professional
role (registry officers, publication authors, GitHub profiles), with the source shown. There is no person
search by name and location, no merging of a person's profiles across sites, no collection of personal
contact details, and no LinkedIn or Facebook scraping.

---

# WebCheck Pro – Website OSINT & Security Testing Suite (Python)

A desktop app (PySide6/Qt) and CLI that gathers open-source intelligence about a website and runs
**non-destructive** security checks, then grades the target and exports professional reports.

> The original single-file tkinter version is still here as `web_check_gui.py` / `osint_checks.py`
> (standard library only).

![Dashboard](docs/screenshots/gui_dashboard.png)

## Install & run

```bash
cd python-gui
pip install -r requirements.txt        # PySide6-Essentials, httpx, dnspython, cryptography
python run_gui.py                      # GUI
python webcheck_cli.py example.com     # CLI
python -m webcheck_pro --cli --list-modules
```

## Scan profiles

| Profile | What touches the target | Use |
|---|---|---|
| **Passive** | One normal page load + DNS + third-party sources (CT logs, RDAP, ip-api, Wayback, Shodan InternetDB) | Any site |
| **Standard** | + a few dozen benign GET/OPTIONS probes (sensitive files, CORS, methods, redirects, TLS handshakes) | Sites you're responsible for |
| **Active** | + TCP port scan with banner grabbing, zone-transfer (AXFR) test, TRACE, open-redirect canary, CORS bypass probes, STARTTLS checks and a guarded PUT probe (empty body, impossible `If-Match`) | **Only with written permission.** Requires the "I own / have permission" checkbox (GUI) or `--authorized` (CLI) |

## Modules (29)

**Recon:** HTTP overview · DNS records · DNSSEC & zone-transfer (AXFR) test · WHOIS/RDAP · IP, ASN,
geolocation & Shodan InternetDB · TLS certificate (chain, key, SANs, expiry) · HTTP→HTTPS redirects ·
HSTS preload · technology stack (~96 signatures with versions) · CDN/WAF detection · page content
(meta, OpenGraph, links, social profiles, emails, forms) · robots.txt / sitemap / security.txt ·
subdomains (crt.sh, Certspotter, HackerTarget) · Wayback Machine history.

**Security:** Mozilla-Observatory-style header grading (A+…F) · TLS protocol/cipher/forward-secrecy
probes · CORS misconfiguration · cookie flags · HTTP methods / TRACE · exposed sensitive files
(.git, .env, backups, SQL dumps, keys, phpinfo, actuator…) with soft-404 false-positive filtering ·
directory listing · information disclosure (stack traces, banners, comments, hard-coded secrets) ·
vulnerable JavaScript libraries (CVE database) · mixed content & missing SRI · email spoofing
(SPF/DMARC/DKIM/MTA-STS/BIMI) · subdomain takeover fingerprints · open redirects · WAF probe ·
port scan (active only).

Every finding has a severity, evidence (discovered secrets are masked), a recommendation and
references. The overall score and grade are calculated from the findings.

## GUI

Dashboard (grade, severity cards, live module status, top findings) · filterable/sortable findings
table with a detail pane · per-module results tree and raw JSON · live log · scan history ·
settings (timeouts, workers, request delay, TLS verification, third-party toggle, user agent) ·
dark/light theme · export to HTML / Markdown / JSON.

## CLI

```bash
python webcheck_cli.py example.com -p standard -o report.html
python webcheck_cli.py example.com -p active --authorized --delay 0.2 --fail-on high   # CI gate
python webcheck_cli.py example.com -m security_headers,cookies,cors --json
```
Exit codes: 0 ok · 1 error · 2 `--fail-on` threshold hit · 130 cancelled.

## Architecture

```
webcheck_pro/
  core/       models, target parsing, ScanContext (shared HTTP/DNS, caching, politeness), engine
  modules/    recon/*.py, security/*.py  – one plugin per file (@register)
  reports/    HTML (self-contained, CSP, no JS), Markdown, JSON
  gui/        PySide6 app (QThread worker, models/views, theme)
  cli.py
tests/        pytest suite + deliberately vulnerable / hardened / soft-404 local servers
docs/         ARCHITECTURE.md (plugin contract), RESEARCH.md (feature & fingerprint research)
```
Adding a check: drop a file in `modules/security/`, subclass `BaseModule`, decorate with `@register`.

## Tests

```bash
QT_QPA_PLATFORM=offscreen python -m pytest tests -q
```
Security modules are tested against local servers (`tests/vulnerable_server.py`): a vulnerable server
(every check must fire), a hardened server (no medium+ findings) and a server that returns 200 for
every path (false-positive trap). The GUI is tested headless.

## Responsible use

Only scan systems you own or have explicit permission to test. Passive checks read public
information; Standard and Active profiles send probes that may show up in the target's logs or IDS.
Third-party services (crt.sh, ip-api.com, archive.org, Shodan InternetDB, HackerTarget, rdap.org) get
the target's domain/IP. You can turn them off in Settings or with `--no-third-party`.

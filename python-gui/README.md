# PyWebCheck – GUI Website OSINT Tool (Python)

A desktop GUI (tkinter) for gathering open-source intelligence about a website or domain.
It uses **only the Python standard library**, with nothing to `pip install`.

## Run

```bash
python web_check_gui.py
```

Requires Python 3.9+ with tkinter. tkinter ships with the python.org installers for Windows and macOS.
On Debian/Ubuntu: `sudo apt install python3-tk`.

## Checks

| Check | What it does |
|---|---|
| HTTP / Headers | Status, response time, redirect chain, all response headers |
| DNS Records | A, AAAA, CNAME, MX, NS, TXT, SOA, CAA (built-in UDP DNS client) |
| SSL Certificate | Issuer, subject, SANs, validity, days remaining, TLS version, cipher |
| WHOIS | Registrar, dates, name servers, status (via IANA referral, port 43) |
| IP / Geolocation | IP, reverse DNS, ISP/ASN/location (ip-api.com) |
| Security Headers | Scores HSTS, CSP, X-Frame-Options, etc.; flags info-leaking headers |
| HSTS | HSTS policy and preload readiness |
| Email Security | SPF, DMARC, BIMI, MTA-STS, site-verification TXT records |
| Cookies | Secure / HttpOnly / SameSite flags |
| Tech Stack | Heuristic fingerprinting of CMS, frameworks, CDNs, servers, analytics |
| Page Info | Title, meta/OpenGraph tags, link counts, social links, emails on page |
| robots / sitemap | robots.txt (disallowed paths), sitemap.xml, security.txt, humans.txt, ads.txt |
| Wayback Machine | Latest and first archive.org snapshot |
| Open Ports | TCP connect test of ~23 common ports (**off by default; asks for confirmation**) |

Checks run in parallel. Results appear in tabs as they finish and can be exported to JSON or TXT.

## Responsible use
Only actively probe (port scan) systems you own or are authorised to test. The other checks only
read publicly available information.

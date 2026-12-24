# Research summary (feature/data-source/fingerprint decisions)

## Severity guide (defaults)
- Zone transfer (AXFR) allowed: High. Domain expires < 30 days: Medium.
- Disclosed server/framework version: Low. Exposed DB/RDP/SMB/Redis port: High.
- Subdomain takeover (dangling CNAME + fingerprint): High/Critical.
- TLS: SSLv3/TLS1.0/1.1 enabled Medium; weak ciphers (RC4/3DES/NULL/EXPORT) Medium; no forward secrecy Low;
  cert expired / hostname mismatch / self-signed / untrusted chain High; expires < 14 days Medium;
  RSA < 2048 or SHA-1 signature Medium.
- No HTTP->HTTPS redirect Medium. HSTS missing (on HTTPS) Medium-ish; short max-age Low.
- CORS: arbitrary origin reflected WITH credentials High; `null` origin allowed w/ creds High; `*` w/o creds Low/Info.
- Session cookie missing Secure/HttpOnly Medium; missing SameSite Low.
- Exposed sensitive files (.git, .env, backups, keys): High/Critical. phpinfo/server-status: Medium.
- HTTP methods: OPTIONS always; TRACE and a guarded, non-writing conditional PUT (empty body, impossible `If-Match`) only in authorised active scans. TRACE enabled Low; PUT handled for anonymous clients (412) Medium, PUT stored (2xx) High; methods only advertised in Allow Low.
- Outdated JS library with known CVE: Medium/High.
- Mixed content: active (script/iframe/form action) Medium; passive (img) Low.
- Missing SRI on third-party scripts: Low.
- Email: no SPF or `+all`/`?all` Medium; DMARC missing or p=none Medium; SPF > 10 DNS lookups Low.
- DNSSEC missing Low. CAA missing Info/Low. security.txt missing Info.
- Directory listing ("Index of /") Medium. Verbose errors / stack traces Medium. Spring /actuator, open Swagger: Medium.

## Key-less data sources
| Source | Use | Limit |
|---|---|---|
| crt.sh `https://crt.sh/?q=%25.DOMAIN&output=json` | CT subdomains | ~5 req/min, flaky 502 -> retry w/ backoff |
| Certspotter `https://api.certspotter.com/v1/issuances?domain=D&include_subdomains=true&expand=dns_names` | CT fallback | ~100/hr unauth |
| ip-api `http://ip-api.com/json/IP` | geo/ISP/ASN | 45/min, http only |
| RDAP `https://rdap.org/domain/D` (redirector) | WHOIS replacement | lenient |
| Wayback CDX `https://web.archive.org/cdx/search/cdx?url=D&output=json&limit=...` | history | <=1 req/s |
| HackerTarget `https://api.hackertarget.com/hostsearch/?q=D` | passive DNS | ~50/day |
| Shodan InternetDB `https://internetdb.shodan.io/IP` | ports/CPEs/CVEs passively | free, non-commercial |
| hstspreload `https://hstspreload.org/api/v2/status?domain=D` | preload status | lenient |
| Google DoH `https://dns.google/resolve?name=D&type=T` | fallback resolver, AD bit | generous |

## Libraries chosen
dnspython (DNS, AXFR, DNSSEC), httpx (HTTP), cryptography (x509), stdlib ssl (TLS protocol probes),
PySide6 (GUI, QThread workers), difflib (soft-404 similarity). RDAP over HTTP + port-43 WHOIS fallback.
No unmaintained libs (python-Wappalyzer, Sublist3r, pythonwhois).

## Subdomain takeover fingerprints (CNAME pattern -> body string; NX = target NXDOMAIN)
- GitHub Pages `github.io` -> "There isn't a GitHub Pages site here."
- AWS S3 `s3.amazonaws.com`/`s3-website` -> "NoSuchBucket" / "The specified bucket does not exist"
- Elastic Beanstalk `elasticbeanstalk.com` -> NX
- Azure `azurewebsites.net`, `cloudapp.net`, `trafficmanager.net`, `blob.core.windows.net` -> NX
- Heroku `herokuapp.com`/`herokudns.com` -> "No such app" (edge case)
- Bitbucket `bitbucket.io` -> "Repository not found"
- Pantheon `pantheonsite.io` -> "The gods are wise, but do not know of the site which you seek."
- Ghost `ghost.io` -> "Site unavailable" / "Failed to resolve DNS path for this host"
- Surge `surge.sh` -> "project not found"
- Shopify `myshopify.com` -> "Sorry, this shop is currently unavailable." (edge)
- Tumblr `domains.tumblr.com` -> "Whatever you were looking for doesn't currently exist at this address"
- Zendesk `zendesk.com` -> "Help Center Closed"
- Unbounce `unbouncepages.com` -> "The requested URL was not found on this server."
- WordPress.com `wordpress.com` -> "Do you want to register"
- Generic: CNAME to a third-party domain that is NXDOMAIN -> flag (Medium, "possible").

## Sensitive paths + true-positive signatures (cap size; send `Range: bytes=0-4095` optional)
- `/.git/HEAD` starts `ref: refs/heads/` ; `/.git/config` contains `[core]`
- `/.env` several lines matching `^[A-Z_][A-Z0-9_]*=`
- `/.svn/wc.db` starts `SQLite format 3` ; `/.DS_Store` bytes `\x00\x00\x00\x01Bud1`
- `/backup.zip` `/site.zip` `/{domain}.zip` magic `PK\x03\x04` ; `.tar.gz` `\x1f\x8b`
- `/dump.sql` `/backup.sql` `/database.sql` contain `CREATE TABLE` or `INSERT INTO`
- `/wp-config.php.bak` (`~`, `.old`, `.save`) contains `DB_NAME`
- `/phpinfo.php` contains `PHP Version` and `phpinfo()` ; `/server-status` "Apache Server Status for"
- `/actuator/env` `"propertySources"` ; `/swagger.json` `/openapi.json` `/v2/api-docs` `"swagger"`/`"openapi"`
- `/.aws/credentials` `aws_access_key_id` ; `/id_rsa` `-----BEGIN` ; `/.htpasswd` `^\w+:\$`
- `/docker-compose.yml` `services:` ; `/.npmrc` `_authToken` ; `/crossdomain.xml` `domain="*"`

Soft-404 avoidance: baseline 2-3 random paths (same extension) -> status, length, title, body hash; a hit equal
to the baseline (same status and difflib ratio > 0.9 or length within ±5%) is negative. REQUIRE the content
signature, not just 200. text/html for .env/.zip = soft-404. Redirects to / or login = negative.

## Mozilla Observatory scoring (baseline 100; bonuses only if score >= 90 after penalties; max 145, min 0)
Grades: A+>=100, A>=90, A->=85, B+>=80, B>=70, B->=65, C+>=60, C>=50, C->=45, D+>=40, D>=30, D->=25, F<25.
- CSP: default-src 'none' & no unsafe +10; no unsafe +5; unsafe-inline only in style-src 0; insecure scheme passive -10;
  unsafe-eval -10; unsafe-inline or insecure scheme in active content -20; invalid -25; missing -25.
- Cookies: all Secure + session HttpOnly + SameSite +5; Secure+HttpOnly session 0; none 0; no Secure but HSTS -5
  (session -10); no Secure -20; invalid SameSite -20; session w/o HttpOnly -30; session w/o Secure -40.
- CORS: universal access with credentials -50, else 0.
- Redirection: to HTTPS same host 0; first redirect off-host -5; no redirect to HTTPS / invalid cert -20.
- Referrer-Policy: private values +5; missing 0; unsafe-url/origin/invalid -5.
- HSTS: preloaded +5; max-age >= 6 months 0; < 6 months -10; missing/invalid -20.
- SRI: used & external over https +5; all same-origin 0; external without SRI over https -5; SRI over http -20;
  no SRI & http -50.
- X-Content-Type-Options: nosniff 0; missing/invalid -5.
- X-Frame-Options: CSP frame-ancestors +5; DENY/SAMEORIGIN 0; missing/invalid -20.

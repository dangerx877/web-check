# 08 – Port/service scanning and IP intelligence

Owner files: `webcheck_pro/modules/security/port_scan.py`, `webcheck_pro/modules/recon/ip_info.py`.
New files: `modules/security/_port_data.py`, `_port_probes.py`, `_nmap_xml.py`, tests in
`tests/improve/test_ports_{probes,scan,ipinfo}.py`, fixture `tests/improve/ports/nmap_sample.xml`.

## Tools studied
- nmap: connect-scan state semantics (open / closed / filtered, retransmission) and `-oX` output format
  (https://nmap.org/book/man-port-scanning-basics.html, https://nmap.org/book/output-formats-xml-output.html).
  nmap-services and nmap-service-probes are under the Nmap Public Source Licence and were **not** copied.
  Our probes are written from protocol specs (RFC 6143 RFB, MS-RDPBCGR 2.2.1.1, MongoDB OP_MSG, PostgreSQL
  SSLRequest, MySQL handshake v10, Redis RESP, memcached text protocol).
- naabu (https://github.com/projectdiscovery/naabu, MIT): `NmapTop100`/`NmapTop1000` port lists, copied with
  attribution into `_port_data.py`; `-rate` token-bucket idea.
- masscan (`--rate`): rate control concept only.
- Shodan banners / InternetDB (https://internetdb.shodan.io/): banner fields (product, version, CPE).
- Team Cymru IP-to-ASN over DNS (https://www.team-cymru.com/ip-asn-mapping): key-less ASN, prefix, RIR.
- IANA IPv4/IPv6 special-purpose registries for offline address classification.

## Findings
| # | Sev | Finding | Status |
|---|-----|---------|--------|
| 1 | High | No scope guard: a public-looking hostname resolving to private/loopback (DNS rebinding, split-horizon) was port-scanned | fixed: `scope_addresses()`; private only if the user typed a private target or `allow_private_redirects=True`; `False` refuses always; multicast/broadcast/unspecified never |
| 2 | Medium | Closed and filtered not distinguished (any `OSError` = not open); no retry | fixed: nmap -sT semantics, `reason`, one retry for timed-out ports, per-address state counts |
| 3 | Medium | IPv4 only; dual-stack hosts' IPv6 exposure missed; IPv6-only host = error | fixed: one v4 + one v6 address; "Ports open over IPv6 but not over IPv4" finding; no-IPv6-stack handled |
| 4 | Medium | Plain-text `HEAD` sent to TLS ports (443/8443 when target port) | fixed: TLS-wrapped probes for TLS ports |
| 5 | Medium | Every open "risky" port = HIGH, even when another service answers (false positives), and accept-all firewalls/tarpits produced dozens of HIGHs | fixed: protocol confirmation, `finding_severity()` rules, accept-all detection (INFO, unconfirmed ports suppressed) |
| 6 | High | Unauthenticated Redis/memcached/Docker/Elasticsearch/Kubelet/VNC not distinguished from protected ones | fixed: safe probes → CRITICAL when no auth, MEDIUM when auth required, LOW when host-restricted/protected |
| 7 | Low | 64 workers, no rate limit, fixed 0.8 s timeout | fixed: 32 workers, token bucket 100/s (or `1/request_delay`), RTT-calibrated timeout (0.8–3 s), module deadline |
| 8 | Low | Version disclosure based on a loose regex | improved: parsed product/version, CPE 2.3 for verified NVD products (`data["cpes"]`), protocol versions (VNC/RDP/Mongo) excluded |
| 9 | Low | ip_info: InternetDB fields indexed without type checks (`None[:200]` crash), ip-api JSON (plain HTTP) stored unchecked | fixed: `sanitize_internetdb`, `sanitize_ipapi`, CVE/CPE format checks |
| 10 | Low | ip_info: no ASN when HTTP APIs are blocked; no FCrDNS; no address classification; mixed public/private DNS not reported | fixed: Team Cymru DNS ASN, forward-confirmed PTR, IANA class, LOW finding for mixed resolution |
| 11 | Info | ip-api free tier is HTTP only | not fixed (no key-less HTTPS alternative with the same data and clear terms); marked as unencrypted hint in data |
| 12 | Info | No nmap import | added `_nmap_xml.py` (expat with entity/DTD-subset refusal, size/host/port caps; matched by address only; ports re-verified live) |

Offline data available: address family + IANA special-purpose class only. No offline geo/ASN (GeoLite2 needs a
licence key; DB-IP Lite is CC-BY-4.0 but needs an MMDB reader dependency).

## Changes
- `port_scan.py`: scope guard, states, retry, IPv6, rate limiter, calibrated timeouts, probes, severity rules,
  SSH-1 finding, IPv6 gap finding, accept-all detection, nmap import, `data` keys kept compatible
  (`ip`, `ports_scanned`, `open[].port/service/banner`, `open_count`, `risky_open`) plus `addresses`,
  `refused_addresses`, `cpes`, `nmap_import`, per-port `detected/product/version/auth/confirmed/cpe`.
- Optional config attributes read with `getattr` (no core change): `port_spec` ("top100", "top1000",
  "22,80-90") and `nmap_xml` (path or bytes).
- Default port set: curated ~110 risky/common ports ∪ nmap top-100 (~170).

## Tests (all local; 69 new)
`tests/improve/test_ports_probes.py` (parsers, local fake Redis/VNC/MySQL/SSH/Mongo/RDP/Postgres/TLS kubelet
servers asserting only read-only bytes are sent, ReDoS growth), `test_ports_scan.py` (authorisation,
scope refusal of public-name→loopback and of private literals with `allow_private_redirects=False`,
out-of-scope addresses never scanned, states, CRITICAL Redis, rate limiting, nmap XXE/billion-laughs/external
DTD rejection, nmap out-of-scope host ignored), `test_ports_ipinfo.py`. IPv6 loopback test is skipped in this
sandbox (no IPv6 stack). Existing `test_security`, `test_hardening`, `test_recon`: pass.

## Follow-ups
- Add `ScanConfig.port_spec` / `nmap_xml` fields and CLI/API/GUI options (`--ports`, `--nmap-xml`).
- MSSQL TDS pre-login and SMB2 negotiate probes; SMTP EHLO/STARTTLS; MQTT CONNACK check.
- UDP (SNMP/memcached/NTP amplification) is out of scope for connect scanning.
- Feed `data["cpes"]` into vulnintel matching.

## Suggested shared-doc updates
README / ARCHITECTURE: port scan now scans IPv6, refuses non-public addresses for public names unless
`allow_private_redirects=True`, and supports nmap XML import.

## Issues outside my area
- `core/target.py` `Target.is_private` treats `.local/.internal/.lan` names as private without resolving;
  fine for the scope rule here but worth documenting.
- No new dependencies needed.

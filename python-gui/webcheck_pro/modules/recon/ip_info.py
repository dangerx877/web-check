"""IP addresses, address classification, reverse DNS (forward-confirmed), ASN (Team Cymru DNS), geolocation
(ip-api.com) and passive port/CVE data (Shodan InternetDB).

Free, key-less sources and what each gives (see docs/improvements/08-ports.md):

* Offline (no network): address family and IANA special-purpose classification (private, CGNAT,
  documentation, loopback, link-local, ULA, 6to4/Teredo, IPv4-mapped...) from Python's ``ipaddress`` and the
  IANA registries. No offline geolocation/ASN database is bundled (GeoLite2 needs a licence key; DB-IP Lite is
  CC-BY but needs an MMDB reader dependency).
* Team Cymru IP-to-ASN mapping over DNS (``origin.asn.cymru.com`` / ``origin6.asn.cymru.com`` /
  ``asn.cymru.com`` TXT): origin ASN, announced prefix, country, RIR, allocation date and AS name. Uses the
  scan's normal DNS resolver, so it works even where HTTP APIs are blocked.
* ip-api.com (free tier, non-commercial, 45 requests/min, **HTTP only**): city-level geolocation, ISP, org,
  hosting/proxy/mobile flags. The response travels unencrypted, so it is type-checked and treated as a hint.
* Shodan InternetDB (HTTPS, no key): ports, CPEs, hostnames, tags and version-based CVEs seen by Shodan.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import dns.reversename

from webcheck_pro.core.context import ip_is_non_public
from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json

MAX_LOOKUPS = 3
RISKY_PORTS = {
    23: "Telnet", 111: "RPCbind", 135: "MS-RPC", 139: "NetBIOS/SMB", 445: "SMB", 512: "rexec", 513: "rlogin",
    514: "rsh", 623: "IPMI", 1099: "Java RMI", 1433: "MS SQL", 1521: "Oracle DB", 2049: "NFS",
    2375: "Docker API (unauthenticated)", 2379: "etcd", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5984: "CouchDB", 5985: "WinRM", 6379: "Redis", 6443: "Kubernetes API", 9042: "Cassandra",
    9200: "Elasticsearch", 10250: "Kubelet API", 11211: "Memcached", 27017: "MongoDB",
}
IPAPI_FIELDS = ("status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,"
                "reverse,hosting,proxy,mobile,query")
_IPAPI_STR = ("message", "country", "countryCode", "regionName", "city", "timezone", "isp", "org", "as",
              "asname", "reverse", "status", "query")
_IPAPI_NUM = ("lat", "lon")
_IPAPI_BOOL = ("hosting", "proxy", "mobile")
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")
_CPE_RE = re.compile(r"^cpe:/?[\x21-\x7e]{1,200}$")
_HOST_RE = re.compile(r"^[a-z0-9_.\-]{1,253}$")

# IANA IPv4/IPv6 Special-Purpose Address Registries (facts; https://www.iana.org/assignments/iana-ipv4-special-registry,
# https://www.iana.org/assignments/iana-ipv6-special-registry). Most specific first.
_SPECIAL = [(ipaddress.ip_network(n), label) for n, label in (
    ("0.0.0.0/8", "\"this network\" (RFC 791)"), ("10.0.0.0/8", "private (RFC 1918)"),
    ("100.64.0.0/10", "shared address space / CGNAT (RFC 6598)"), ("127.0.0.0/8", "loopback"),
    ("169.254.0.0/16", "link-local"), ("172.16.0.0/12", "private (RFC 1918)"),
    ("192.0.0.0/24", "IETF protocol assignments"), ("192.0.2.0/24", "documentation (TEST-NET-1)"),
    ("192.88.99.0/24", "6to4 relay anycast (deprecated)"), ("192.168.0.0/16", "private (RFC 1918)"),
    ("198.18.0.0/15", "benchmarking (RFC 2544)"), ("198.51.100.0/24", "documentation (TEST-NET-2)"),
    ("203.0.113.0/24", "documentation (TEST-NET-3)"), ("224.0.0.0/4", "multicast"),
    ("240.0.0.0/4", "reserved"), ("255.255.255.255/32", "limited broadcast"),
    ("::1/128", "loopback"), ("::/128", "unspecified"), ("::ffff:0:0/96", "IPv4-mapped"),
    ("64:ff9b::/96", "NAT64 well-known prefix"), ("64:ff9b:1::/48", "local-use NAT64"),
    ("100::/64", "discard-only"), ("2001::/32", "Teredo"), ("2001:db8::/32", "documentation"),
    ("2002::/16", "6to4"), ("fc00::/7", "unique local (ULA)"), ("fe80::/10", "link-local"),
    ("ff00::/8", "multicast"),
)]


def is_public_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not ip_is_non_public(ip)


def classify_ip(ip: str) -> str:
    """Offline IANA special-purpose classification ('global' for ordinary public unicast)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return "invalid"
    best = None
    for net, label in _SPECIAL:
        if a.version == net.version and a in net and (best is None or net.prefixlen > best[0].prefixlen):
            best = (net, label)
    if best:
        return best[1]
    return "global" if a.is_global else "reserved"


def risky_ports(ports) -> list[dict]:
    out = []
    for p in ports or []:
        try:
            p = int(p)
        except (TypeError, ValueError):
            continue
        if p in RISKY_PORTS:
            out.append({"port": p, "service": RISKY_PORTS[p]})
    return out


def cymru_origin_name(ip: str) -> str:
    """DNS name for Team Cymru's origin lookup: 4.4.8.8.origin.asn.cymru.com / <nibbles>.origin6.asn.cymru.com."""
    a = ipaddress.ip_address(ip)
    rev = dns.reversename.from_address(str(a)).to_text(omit_final_dot=True)
    if a.version == 4:
        return rev[: -len(".in-addr.arpa")] + ".origin.asn.cymru.com"
    return rev[: -len(".ip6.arpa")] + ".origin6.asn.cymru.com"


def _txt_value(txt: str) -> str:
    """Join a dnspython TXT to_text() ('"a" "b"') into one string."""
    parts = re.findall(r'"((?:[^"\\]|\\.){0,255})"', txt[:2000])
    return ("".join(parts) if parts else txt).strip()[:500]


def parse_cymru_origin(txt: str) -> dict[str, Any] | None:
    """'15169 | 8.8.8.0/24 | US | arin | 2023-12-28' (several ASNs may share the first field)."""
    f = [x.strip() for x in _txt_value(txt).split("|")]
    if len(f) < 3:
        return None
    asns = [int(x) for x in f[0].split() if x.isdigit() and int(x) < 2 ** 32][:5]
    try:
        prefix = str(ipaddress.ip_network(f[1], strict=False))
    except ValueError:
        return None
    if not asns:
        return None
    return {"asn": asns[0], "asns": asns, "prefix": prefix, "country": f[2][:4] if len(f) > 2 else "",
            "registry": f[3][:12] if len(f) > 3 else "", "allocated": f[4][:12] if len(f) > 4 else ""}


def parse_cymru_asname(txt: str) -> str:
    """'15169 | US | arin | 2000-03-30 | GOOGLE, US' -> 'GOOGLE, US'."""
    f = [x.strip() for x in _txt_value(txt).split("|")]
    return f[4][:120] if len(f) >= 5 else ""


def sanitize_ipapi(geo: Any) -> dict[str, Any] | None:
    if not isinstance(geo, dict):
        return None
    out: dict[str, Any] = {}
    for k in _IPAPI_STR:
        v = geo.get(k)
        if isinstance(v, str):
            out[k] = v[:120]
    for k in _IPAPI_NUM:
        v = geo.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and -180 <= v <= 180:
            out[k] = float(v)
    for k in _IPAPI_BOOL:
        v = geo.get(k)
        if isinstance(v, bool):
            out[k] = v
    return out


def sanitize_internetdb(idb: Any) -> dict[str, list] | None:
    """Type-check Shodan InternetDB JSON; returns None when it is not an InternetDB record."""
    if not isinstance(idb, dict) or not isinstance(idb.get("ports"), list):
        return None

    def strs(key, rx, limit=200):
        v = idb.get(key)
        return [s[:200] for s in v if isinstance(s, str) and rx.match(s)][:limit] if isinstance(v, list) else []

    ports = sorted({int(p) for p in idb["ports"] if isinstance(p, int) and not isinstance(p, bool)
                    and 0 < p <= 65535})[:500]
    tags = idb.get("tags")
    return {"ports": ports, "cpes": strs("cpes", _CPE_RE), "hostnames": strs("hostnames", _HOST_RE),
            "tags": [t[:40] for t in tags if isinstance(t, str)][:50] if isinstance(tags, list) else [],
            "vulns": strs("vulns", _CVE_RE, 500)}


@register
class IpInfo(BaseModule):
    name = "ip_info"
    label = "IP & Hosting"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("Resolved IPs, address class, forward-confirmed reverse DNS, ASN (Team Cymru DNS), "
                   "geolocation/ISP (ip-api.com) and Shodan InternetDB ports/CVEs.")
    third_party = True
    order = 35

    def _ptr(self, e: dict[str, Any]) -> None:
        ip = e["ip"]
        try:
            e["ptr"] = [p.rstrip(".").lower()[:253] for p in
                        self.ctx.dns(str(dns.reversename.from_address(ip)), "PTR")][:10]
        except Exception:  # noqa: BLE001
            return
        # forward-confirmed reverse DNS (FCrDNS): does the PTR name resolve back to this address?
        rtype = "AAAA" if e["version"] == 6 else "A"
        fc = {}
        for name in e["ptr"][:3]:
            try:
                fwd = [str(ipaddress.ip_address(x)) for x in self.ctx.dns(name, rtype)]
            except Exception:  # noqa: BLE001
                fc[name] = None
                continue
            fc[name] = str(ipaddress.ip_address(ip)) in fwd
        if fc:
            e["ptr_forward_confirmed"] = fc

    def _asn(self, e: dict[str, Any], errors: dict[str, str]) -> None:
        ip = e["ip"]
        try:
            txts = self.ctx.dns(cymru_origin_name(ip), "TXT")
        except Exception as ex:  # noqa: BLE001
            errors[f"cymru {ip}"] = f"{type(ex).__name__}: {ex}"[:200]
            return
        origins = [o for o in (parse_cymru_origin(t) for t in txts[:5]) if o]
        if not origins:
            return
        # most specific announced prefix wins
        best = max(origins, key=lambda o: ipaddress.ip_network(o["prefix"]).prefixlen)
        try:
            names = self.ctx.dns(f"AS{best['asn']}.asn.cymru.com", "TXT")
            best["as_name"] = parse_cymru_asname(names[0]) if names else ""
        except Exception:  # noqa: BLE001
            best["as_name"] = ""
        best["source"] = "Team Cymru IP-to-ASN (DNS)"
        e["asn"] = best

    def run(self):
        t = self.ctx.target
        errors: dict[str, str] = {}
        if t.is_ip:
            ips = [str(ipaddress.ip_address(t.host))]
        else:
            ips = []
            for rtype in ("A", "AAAA"):
                try:
                    ips += self.ctx.dns(t.host, rtype)
                except Exception as e:  # noqa: BLE001
                    errors[rtype] = f"{type(e).__name__}: {e}"[:200]
            valid = []
            for ip in ips:
                try:
                    valid.append(str(ipaddress.ip_address(ip)))
                except ValueError:
                    errors.setdefault("invalid", f"resolver returned a non-IP value: {ip[:60]!r}")
            ips = list(dict.fromkeys(valid))
            if not ips:
                if errors:
                    raise RuntimeError("could not resolve host: " + "; ".join(errors.values()))
                raise Skip(f"{t.host} does not resolve to any IP address")

        entries = []
        for ip in ips[:20]:
            a = ipaddress.ip_address(ip)
            e = {"ip": ip, "version": a.version, "public": is_public_ip(ip), "class": classify_ip(ip), "ptr": []}
            if a.version == 6 and a.ipv4_mapped is not None:
                e["ipv4_mapped"] = str(a.ipv4_mapped)
            if not a.is_loopback and not a.is_unspecified:
                self._ptr(e)
            entries.append(e)

        public = [e for e in entries if e["public"]]
        if not public:
            return {"ips": entries, "note": "private/loopback address: third-party lookups skipped",
                    "errors": errors}
        mixed = [e["ip"] for e in entries if not e["public"]]

        all_vulns: dict[str, list[str]] = {}
        all_risky: list[str] = []
        for e in public[:MAX_LOOKUPS]:
            self.ctx.check_cancelled()
            ip = e["ip"]
            self._asn(e, errors)
            try:
                geo = sanitize_ipapi(fetch_json(self.ctx, f"http://ip-api.com/json/{ip}?fields={IPAPI_FIELDS}"))
                if geo and geo.get("status") == "success":
                    geo.pop("status", None)
                    geo.pop("query", None)
                    geo["source"] = "ip-api.com (unencrypted free tier)"
                    e["geo"] = geo
                else:
                    errors[f"ip-api {ip}"] = str((geo or {}).get("message", "lookup failed"))[:100]
            except Exception as ex:  # noqa: BLE001
                errors[f"ip-api {ip}"] = str(ex)[:200]
            try:
                idb = sanitize_internetdb(fetch_json(self.ctx, f"https://internetdb.shodan.io/{ip}",
                                                     ok_statuses=(200, 404)))
                if idb is not None:
                    e["internetdb"] = idb
                    if idb["vulns"]:
                        all_vulns[ip] = idb["vulns"]
                    rp = risky_ports(idb["ports"])
                    e["risky_ports"] = rp
                    all_risky += [f"{ip}:{r['port']} ({r['service']})" for r in rp]
                else:
                    e["internetdb"] = None   # 404: no information about this IP
            except Exception as ex:  # noqa: BLE001
                errors[f"internetdb {ip}"] = str(ex)[:200]

        if mixed:
            self.add("Hostname resolves to both public and non-public addresses", Severity.LOW,
                     "Public DNS for this name also returns private/reserved addresses. This leaks internal "
                     "addressing and can send clients to unintended hosts.",
                     evidence=", ".join(f"{e['ip']} ({e['class']})" for e in entries if not e["public"])[:500],
                     recommendation="Serve internal records from internal (split-horizon) DNS only.",
                     references=["https://www.rfc-editor.org/rfc/rfc1918#section-5"])
        if all_vulns:
            ev = "; ".join(f"{ip}: {', '.join(v[:30])}{' …' if len(v) > 30 else ''}" for ip, v in all_vulns.items())
            self.add("Known vulnerabilities reported by Shodan InternetDB", Severity.MEDIUM,
                     "Shodan's passive scan data associates CVEs with software versions seen on this host. "
                     "These are version-based and may be false positives, but should be verified and patched.",
                     evidence=ev, recommendation="Verify the affected services and update them to patched versions.",
                     references=["https://internetdb.shodan.io/"])
        if all_risky:
            self.add("Sensitive service ports exposed to the internet", Severity.HIGH,
                     "Database, remote-access or file-sharing services are reachable from the internet according "
                     "to Shodan; these are frequent targets of brute-force and exploitation.",
                     evidence=", ".join(all_risky),
                     recommendation="Firewall these ports to trusted networks / VPN only.",
                     references=["https://cwe.mitre.org/data/definitions/284.html"])
        if not any(k in e for e in public[:MAX_LOOKUPS] for k in ("geo", "internetdb", "asn")):
            raise RuntimeError("all third-party lookups failed: " + "; ".join(
                f"{k}: {v}" for k, v in list(errors.items())[:2]))
        return {"ips": entries, "errors": errors}

"""IP addresses, reverse DNS, geolocation/ASN (ip-api.com) and passive port/CVE data (Shodan InternetDB)."""

from __future__ import annotations

import ipaddress

import dns.reversename

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import fetch_json

MAX_LOOKUPS = 3
RISKY_PORTS = {
    23: "Telnet", 445: "SMB", 1433: "MS SQL", 2375: "Docker API (unauthenticated)", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch", 11211: "Memcached",
    27017: "MongoDB",
}
IPAPI_FIELDS = ("status,message,country,countryCode,regionName,city,lat,lon,timezone,isp,org,as,asname,"
                "reverse,hosting,proxy,mobile,query")


def is_public_ip(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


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


@register
class IpInfo(BaseModule):
    name = "ip_info"
    label = "IP & Hosting"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "Resolved IPs, reverse DNS, geolocation/ISP/ASN (ip-api.com) and Shodan InternetDB ports/CVEs."
    third_party = True
    order = 35

    def run(self):
        t = self.ctx.target
        errors: dict[str, str] = {}
        if t.is_ip:
            ips = [t.host]
        else:
            ips = []
            for rtype in ("A", "AAAA"):
                try:
                    ips += self.ctx.dns(t.host, rtype)
                except Exception as e:  # noqa: BLE001
                    errors[rtype] = f"{type(e).__name__}: {e}"[:200]
            if not ips:
                if errors:
                    raise RuntimeError("could not resolve host: " + "; ".join(errors.values()))
                raise Skip(f"{t.host} does not resolve to any IP address")

        entries = []
        for ip in ips[:20]:
            e = {"ip": ip, "version": ipaddress.ip_address(ip).version, "public": is_public_ip(ip), "ptr": []}
            if e["public"] or not ipaddress.ip_address(ip).is_loopback:
                try:
                    e["ptr"] = [p.rstrip(".") for p in self.ctx.dns(str(dns.reversename.from_address(ip)), "PTR")]
                except Exception:  # noqa: BLE001
                    pass
            entries.append(e)

        public = [e for e in entries if e["public"]]
        if not public:
            return {"ips": entries, "note": "private/loopback address: third-party lookups skipped",
                    "errors": errors}

        all_vulns: dict[str, list[str]] = {}
        all_risky: list[str] = []
        for e in public[:MAX_LOOKUPS]:
            self.ctx.check_cancelled()
            ip = e["ip"]
            try:
                geo = fetch_json(self.ctx, f"http://ip-api.com/json/{ip}?fields={IPAPI_FIELDS}")
                if isinstance(geo, dict) and geo.get("status") == "success":
                    geo.pop("status", None)
                    geo.pop("query", None)
                    e["geo"] = geo
                else:
                    errors[f"ip-api {ip}"] = str((geo or {}).get("message", "lookup failed"))[:100]
            except Exception as ex:  # noqa: BLE001
                errors[f"ip-api {ip}"] = str(ex)[:200]
            try:
                idb = fetch_json(self.ctx, f"https://internetdb.shodan.io/{ip}", ok_statuses=(200, 404))
                if isinstance(idb, dict) and "ports" in idb:
                    e["internetdb"] = {k: idb.get(k, [])[:200] for k in ("ports", "cpes", "hostnames", "tags", "vulns")}
                    if idb.get("vulns"):
                        all_vulns[ip] = [str(v) for v in idb["vulns"]][:200]
                    rp = risky_ports(idb.get("ports"))
                    e["risky_ports"] = rp
                    all_risky += [f"{ip}:{r['port']} ({r['service']})" for r in rp]
                else:
                    e["internetdb"] = None   # 404: no information about this IP
            except Exception as ex:  # noqa: BLE001
                errors[f"internetdb {ip}"] = str(ex)[:200]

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
        if not any("geo" in e or "internetdb" in e for e in public[:MAX_LOOKUPS]):
            raise RuntimeError("all third-party lookups failed: " + "; ".join(
                f"{k}: {v}" for k, v in list(errors.items())[:2]))
        return {"ips": entries, "errors": errors}

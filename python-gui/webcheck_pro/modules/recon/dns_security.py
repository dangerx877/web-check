"""DNS security: DNSSEC signing status and zone transfer (AXFR) exposure."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import dns.flags
import dns.query
import dns.resolver
import dns.zone

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register
from webcheck_pro.modules._util import require_domain

MAX_NS = 6
AXFR_TIMEOUT = 5.0
AXFR_LIFETIME = 10.0


def dnssec_status(dnskey: list[str], ds: list[str]) -> str:
    if dnskey and ds:
        return "signed"
    if dnskey and not ds:
        return "signed (no DS at parent: chain of trust broken)"
    if ds and not dnskey:
        return "DS present but no DNSKEY (broken)"
    return "unsigned"


def parse_dnskey(records: list[str]) -> list[dict]:
    algs = {"5": "RSASHA1", "7": "RSASHA1-NSEC3", "8": "RSASHA256", "10": "RSASHA512", "13": "ECDSAP256SHA256",
            "14": "ECDSAP384SHA384", "15": "ED25519", "16": "ED448"}
    out = []
    for r in records[:20]:
        p = r.split()
        if len(p) >= 3:
            flags = p[0]
            out.append({"flags": flags, "role": "KSK" if flags == "257" else "ZSK" if flags == "256" else flags,
                        "algorithm": algs.get(p[2], p[2])})
    return out


@register
class DnsSecurity(BaseModule):
    name = "dns_security"
    label = "DNSSEC & Zone Transfer"
    category = Category.RECON
    level = Intrusiveness.SAFE
    description = "Checks DNSSEC signing (DNSKEY/DS) and attempts an AXFR zone transfer against each nameserver."
    order = 25

    def run(self):
        require_domain(self.ctx, "DNS security check")
        apex = self.ctx.target.apex
        try:
            ns = sorted({r.rstrip(".").lower() for r in self.ctx.dns(apex, "NS")})
        except Exception as e:  # noqa: BLE001
            raise RuntimeError(f"NS lookup for {apex} failed: {type(e).__name__}: {e}") from None
        if not ns:
            raise Skip(f"no NS records for {apex} (domain may not exist)")

        errors: dict[str, str] = {}

        def safe(name, rtype):
            try:
                return self.ctx.dns(name, rtype)
            except Exception as e:  # noqa: BLE001
                errors[f"{name} {rtype}"] = f"{type(e).__name__}: {e}"[:200]
                return []

        dnskey, ds = safe(apex, "DNSKEY"), safe(apex, "DS")
        status = dnssec_status(dnskey, ds)
        ad = self._ad_flag(apex)
        if status == "unsigned" and not any(k.endswith(("DNSKEY", "DS")) for k in errors):
            self.add("DNSSEC not enabled", Severity.LOW,
                     "The zone is not signed with DNSSEC, so resolvers cannot verify DNS answers; this makes "
                     "cache-poisoning and on-path spoofing attacks easier.",
                     evidence=f"No DNSKEY at {apex} and no DS record at the parent zone",
                     recommendation="Enable DNSSEC at your DNS provider and publish the DS record at your registrar.",
                     references=["https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en"])
        elif status.startswith(("signed (", "DS present")):
            self.add("DNSSEC misconfigured", Severity.MEDIUM,
                     f"DNSSEC chain of trust is incomplete: {status}. Validating resolvers may fail to resolve "
                     "the domain or ignore the signatures.",
                     evidence=f"DNSKEY records: {len(dnskey)}, DS records: {len(ds)}",
                     recommendation="Make sure the DS record at the registrar matches the zone's current KSK.")

        axfr = self._axfr_all(apex, ns[:MAX_NS])
        open_ns = [a for a in axfr if a["result"] == "allowed"]
        if open_ns:
            sample = open_ns[0].get("sample", [])
            self.add("DNS zone transfer (AXFR) allowed", Severity.HIGH,
                     "One or more authoritative nameservers allow anyone to download the entire zone, "
                     "disclosing every hostname (internal systems, staging, admin panels).",
                     evidence="; ".join(f"{a['nameserver']} ({a['address']}): {a.get('records', 0)} names"
                                        for a in open_ns) + (" — e.g. " + ", ".join(sample[:10]) if sample else ""),
                     recommendation="Restrict AXFR to your secondary nameservers' IPs (allow-transfer / TSIG).",
                     references=["https://owasp.org/www-project-web-security-testing-guide/",
                                 "https://cwe.mitre.org/data/definitions/200.html"])

        return {
            "apex": apex,
            "nameservers": ns,
            "dnssec": {"status": status, "dnskey": parse_dnskey(dnskey), "ds_count": len(ds),
                       "ds": ds[:10], "resolver_ad_flag": ad},
            "zone_transfer": axfr,
            "errors": errors,
        }

    def _ad_flag(self, apex: str):
        """Ask the configured resolver with the DO bit: the AD flag means it validated the answer."""
        try:
            r = dns.resolver.Resolver(configure=False)
            r.nameservers = list(self.ctx.resolver.nameservers)
            r.lifetime, r.timeout = 4.0, 2.0
            r.use_edns(0, dns.flags.DO, 1232)
            r.flags = dns.flags.RD | dns.flags.AD
            ans = r.resolve(apex, "SOA", raise_on_no_answer=False)
            return bool(ans.response.flags & dns.flags.AD)
        except Exception:  # noqa: BLE001
            return None

    def _axfr_all(self, apex: str, ns_hosts: list[str]) -> list[dict]:
        def one(nsh):
            self.ctx.check_cancelled()
            try:
                addrs = self.ctx.dns(nsh, "A")[:1] or self.ctx.dns(nsh, "AAAA")[:1]
            except Exception as e:  # noqa: BLE001
                return {"nameserver": nsh, "address": None, "result": "error", "detail": f"resolve failed: {e}"[:200]}
            if not addrs:
                return {"nameserver": nsh, "address": None, "result": "error", "detail": "nameserver has no address"}
            ip = addrs[0]
            return {"nameserver": nsh, "address": ip, **axfr_attempt(ip, apex)}
        with ThreadPoolExecutor(max_workers=MAX_NS) as ex:
            return list(ex.map(one, ns_hosts))


def axfr_attempt(ip: str, zone: str, timeout: float = AXFR_TIMEOUT, lifetime: float = AXFR_LIFETIME) -> dict:
    try:
        z = dns.zone.from_xfr(dns.query.xfr(ip, zone, timeout=timeout, lifetime=lifetime), relativize=False)
    except Exception as e:  # noqa: BLE001 - refused / timeout / reset are the normal (good) outcome
        msg = f"{type(e).__name__}: {e}".strip()[:200]
        return {"result": "refused", "detail": msg}
    names = sorted(str(n).rstrip(".") for n in list(z.nodes.keys())[:5000])
    return {"result": "allowed", "records": len(z.nodes), "sample": names[:50]}

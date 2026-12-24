"""DNS records: A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/HTTPS/SRV, MX/NS host resolution and record hygiene.

Checks (all passive: queries go to the configured recursive resolver only):
  * CAA: RFC 8659 tree climbing to the registrable domain, property syntax (issue / issuewild / iodef),
    unknown *critical* properties (which forbid all issuance), wildcard-only restrictions.
  * Dangling records: a CNAME chain that ends in NXDOMAIN, MX and NS hosts that do not exist
    (NS hosts under an unregistered domain allow delegation hijacking).
  * Wildcard DNS (random-label probe, as dnsx -wd / dnsrecon do), null MX (RFC 7505), MX pointing to a CNAME
    or an IP literal (RFC 2181 10.3, RFC 5321 5.1), SOA timers against the Zonemaster ZONE01-ZONE06 ranges.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import require_domain
from webcheck_pro.modules.recon._dns_common import (
    find_zone,
    lookup,
    random_label,
    to_unicode,
)

HOST_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "HTTPS")
APEX_TYPES = ("NS", "SOA")
SRV_NAMES = ("_sip._tls", "_sipfederationtls._tcp", "_xmpp-server._tcp", "_autodiscover._tcp",
             "_caldavs._tcp", "_submission._tcp")
MAX_CAA_LABELS = 10
# RFC 8659 (issue, issuewild, iodef), RFC 8657 parameters live inside issue values, CA/B Forum BR 3.2.2.4
# (contactemail, contactphone), RFC 9495 (issuemail), BIMI / VMC (issuevmc).
KNOWN_CAA_TAGS = {"issue", "issuewild", "iodef", "contactemail", "contactphone", "issuemail", "issuevmc"}
_CAA_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}"
                            r"[a-z0-9])?)*$")
_CAA_PARAM_RE = re.compile(r"^[a-z0-9]{1,64}=[\x21-\x3a\x3c-\x7e]*$", re.IGNORECASE)


def _isnum(s: str) -> bool:
    """ASCII digits only: str.isdigit() also accepts '²' or '①', which int() then rejects."""
    return s.isascii() and s.isdigit()


_LABEL_RE = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?$")


def caa_candidates(host: str, apex: str) -> list[str]:
    """CAA is inherited up the tree (RFC 8659 tree climbing): host, its parents ... up to the apex.

    The apex is always included (it is where CAA is usually published), even for very deep names."""
    host, apex = host.rstrip(".").lower(), apex.rstrip(".").lower()
    out, labels = [], host.split(".")
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        out.append(name)
        if name == apex:
            break
    if len(out) > MAX_CAA_LABELS:
        out = out[:MAX_CAA_LABELS - 1] + [out[-1]]
    return out


def parse_mx(records: list[str]) -> list[dict]:
    out = []
    for r in records:
        parts = r.split()
        if len(parts) == 2 and _isnum(parts[0]):
            out.append({"priority": int(parts[0]), "host": parts[1].rstrip(".").lower()})
    return sorted(out, key=lambda m: m["priority"])


def is_null_mx(mx: list[dict]) -> bool:
    """RFC 7505: a single "0 ." MX means the domain accepts no mail."""
    return len(mx) == 1 and mx[0]["host"] == "" and mx[0]["priority"] == 0


def parse_soa(record: str) -> dict:
    p = record.split()
    if len(p) != 7:
        return {"raw": record}
    keys = ("mname", "rname", "serial", "refresh", "retry", "expire", "minimum")
    d = dict(zip(keys, p))
    d["mname"], d["rname"] = d["mname"].rstrip("."), d["rname"].rstrip(".")
    for k in keys[2:]:
        d[k] = int(d[k]) if _isnum(d[k]) else d[k]
    return d


def soa_checks(soa: dict | None) -> list[str]:
    """SOA timer sanity, using the Zonemaster ZONE02-ZONE06 thresholds (RIPE-203 / RFC 1912 heritage).

    Informational only: large DNS providers deliberately use other values."""
    if not soa or "raw" in soa:
        return []
    out = []
    refresh, retry, expire, minimum = (soa.get(k) for k in ("refresh", "retry", "expire", "minimum"))
    if not all(isinstance(v, int) for v in (refresh, retry, expire, minimum)):
        return ["SOA timers are not numeric"]
    if refresh < 14400:
        out.append(f"refresh {refresh}s is below 14400s (4 h)")
    if retry >= refresh:
        out.append(f"retry {retry}s is not lower than refresh {refresh}s")
    if retry < 3600:
        out.append(f"retry {retry}s is below 3600s (1 h)")
    if expire < 604800 or expire < refresh:
        out.append(f"expire {expire}s is below 604800s (7 days) or below refresh")
    if minimum > 86400 or minimum < 300:
        out.append(f"minimum (negative-caching TTL) {minimum}s is outside 300-86400s")
    return out


def unquote_txt(record: str) -> str:
    """Join dnspython's quoted TXT/CAA strings ('"v=spf1 " "-all"') and decode \\DDD / \\X escapes as bytes."""
    r = record.strip()
    if not r.startswith('"'):
        return r
    parts: list[bytes] = []
    cur = bytearray()
    inq = False
    i, n = 0, min(len(r), 8000)
    while i < n:
        ch = r[i]
        if ch == "\\" and i + 1 < n:
            nxt = r[i + 1:i + 4]
            if len(nxt) == 3 and _isnum(nxt) and int(nxt) < 256:
                cur.append(int(nxt))
                i += 4
                continue
            cur.extend(r[i + 1].encode("utf-8", "replace"))
            i += 2
            continue
        if ch == '"':
            if inq:
                parts.append(bytes(cur))
                cur = bytearray()
            inq = not inq
        elif inq:
            cur.extend(ch.encode("utf-8", "replace"))
        i += 1
    return b"".join(parts).decode("utf-8", "replace")


def parse_caa(records: list[str]) -> list[dict]:
    """'0 issue "letsencrypt.org"' -> {"flags": 0, "critical": False, "tag": "issue", "value": "letsencrypt.org"}."""
    out = []
    for r in records[:50]:
        parts = r.split(None, 2)
        if len(parts) < 2 or not _isnum(parts[0]):
            continue
        flags = int(parts[0])
        value = unquote_txt(parts[2]) if len(parts) == 3 else ""
        out.append({"flags": flags, "critical": bool(flags & 128), "tag": parts[1].lower(), "value": value[:500]})
    return out


def _issue_value_ok(value: str) -> bool:
    """RFC 8659 4.2 issuer-domain-name [";" parameters]; an empty domain (";") means "no CA"."""
    domain, _, params = value.partition(";")
    domain = domain.strip().lower()
    if domain and not _CAA_DOMAIN_RE.match(domain):
        return False
    for p in params.split(";"):
        p = p.strip()
        if p and not _CAA_PARAM_RE.match(p):
            return False
    return True


def analyze_caa(caa: list[dict]) -> dict:
    """Which CAs may issue, and the problems a CA would act on (RFC 8659 sections 4 and 5)."""
    issue = [c for c in caa if c["tag"] == "issue"]
    wild = [c for c in caa if c["tag"] == "issuewild"]
    problems: list[dict] = []
    for c in caa:
        if c["tag"] not in KNOWN_CAA_TAGS:
            if c["critical"]:
                problems.append({"severity": "medium", "issue": f"unknown critical property {c['tag']!r}: "
                                 "CAs must refuse to issue any certificate"})
        elif c["tag"] in ("issue", "issuewild") and not _issue_value_ok(c["value"]):
            problems.append({"severity": "low", "issue": f"malformed {c['tag']} value {c['value']!r}: CAs treat "
                             "it as authorising no CA"})
        elif c["tag"] == "iodef" and not c["value"].lower().startswith(("mailto:", "https://", "http://")):
            problems.append({"severity": "low", "issue": f"iodef {c['value']!r} is not a mailto: or http(s) URL"})
    if wild and not issue and caa:
        problems.append({"severity": "low", "issue": "only issuewild is set: any CA may still issue "
                         "non-wildcard certificates (add an issue property)"})

    def cas(props):
        return sorted({p["value"].partition(";")[0].strip().lower() for p in props} - {""})
    allowed = cas(issue)
    return {
        "issue": allowed,
        "issuewild": cas(wild) if wild else allowed,
        "issuance_forbidden": bool(issue) and not allowed,
        "iodef": [c["value"] for c in caa if c["tag"] == "iodef"][:5],
        "problems": problems,
    }


def mx_issue(host: str) -> str | None:
    """Syntax problems of an MX exchange name (RFC 5321 5.1: must be a host name, not an address)."""
    try:
        ipaddress.ip_address(host)
        return "is an IP address, not a host name"
    except ValueError:
        pass
    if not all(_LABEL_RE.match(lbl) for lbl in host.split(".")):
        return "is not a valid host name"
    return None


@register
class DnsRecords(BaseModule):
    name = "dns_records"
    label = "DNS Records"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = ("A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, HTTPS and common SRV records; CAA syntax, dangling "
                   "CNAME/MX/NS records, wildcard DNS and SOA timers.")
    order = 20

    def run(self):
        require_domain(self.ctx, "DNS lookup")
        host, apex = self.ctx.target.host, self.ctx.target.apex
        zone = find_zone(self.ctx, host, apex)
        caa_names = caa_candidates(host, apex)
        queries: list[tuple[str, str]] = [(host, t) for t in HOST_TYPES]
        queries += [(zone, t) for t in APEX_TYPES]
        queries += [(n, "CAA") for n in caa_names]
        queries += [(f"{s}.{zone}", "SRV") for s in SRV_NAMES]

        results: dict[tuple[str, str], list[str]] = {}
        errors: dict[str, str] = {}

        def one(q):
            try:
                return q, self.ctx.dns(*q), None
            except Exception as e:  # noqa: BLE001
                return q, [], f"{type(e).__name__}: {e}"[:200]

        with ThreadPoolExecutor(max_workers=8) as ex:
            for q, recs, err in ex.map(one, queries):
                results[q] = recs
                if err:
                    errors[f"{q[0]} {q[1]}"] = err
        self.ctx.check_cancelled()
        if len(errors) == len(queries):
            raise RuntimeError("all DNS queries failed: " + next(iter(errors.values())))

        recs = {t: results[(host, t)] for t in HOST_TYPES}
        recs.update({t: results[(zone, t)] for t in APEX_TYPES})
        mx = parse_mx(recs["MX"])
        null_mx = is_null_mx(mx)
        ns = sorted({r.rstrip(".").lower() for r in recs["NS"]})
        caa_at, caa_raw = None, []
        for n in caa_names:
            if results.get((n, "CAA")):
                caa_at, caa_raw = n, results[(n, "CAA")]
                break
        caa = parse_caa(caa_raw)
        caa_info = analyze_caa(caa)
        srv = {f"{s}.{zone}": results[(f"{s}.{zone}", "SRV")] for s in SRV_NAMES
               if results[(f"{s}.{zone}", "SRV")]}

        # resolve MX / NS hosts (bounded), keeping NXDOMAIN apart from "no address" and from failures
        def addrs(h):
            a, aaaa = lookup(self.ctx, h, "A"), lookup(self.ctx, h, "AAAA")
            return h, {"addresses": a["records"] + aaaa["records"], "a": a, "aaaa": aaaa}
        mx_hosts = [m["host"] for m in mx[:10] if m["host"] and not mx_issue(m["host"])]
        with ThreadPoolExecutor(max_workers=8) as ex:
            resolved = dict(ex.map(addrs, list(dict.fromkeys(mx_hosts + ns[:10]))))
        for m in mx:
            m["addresses"] = resolved.get(m["host"], {}).get("addresses", [])

        exists = any(recs[t] for t in ("A", "AAAA", "CNAME", "NS", "SOA", "MX"))
        self._caa_findings(host, apex, caa_names, caa, caa_at, caa_info, exists, recs, errors)
        self._dangling_cname(host, recs["CNAME"])
        mx_problems = self._mx_findings(mx, null_mx, resolved)
        self._ns_findings(zone, ns, resolved)
        wildcard = self._wildcard(host, zone)
        soa = parse_soa(recs["SOA"][0]) if recs["SOA"] else None

        return {
            "host": host,
            "host_unicode": to_unicode(host),
            "apex": apex,
            "zone": zone,
            "resolves": exists,
            "ipv6": bool(recs["AAAA"]),
            "A": recs["A"],
            "AAAA": recs["AAAA"],
            "CNAME": [r.rstrip(".") for r in recs["CNAME"]],
            "MX": mx,
            "null_mx": null_mx,
            "mx_problems": mx_problems,
            "NS": [{"host": n, "addresses": resolved.get(n, {}).get("addresses", [])} for n in ns],
            "TXT": [unquote_txt(t) for t in recs["TXT"]][:100],
            "HTTPS": recs["HTTPS"][:20],
            "SOA": soa,
            "soa_checks": soa_checks(soa),
            "CAA": caa_raw,
            "CAA_at": caa_at,
            "caa_parsed": caa,
            "caa_summary": caa_info,
            "SRV": srv,
            "wildcard": wildcard,
            "errors": errors,
        }

    # ------------------------------------------------------------------ checks --
    def _caa_findings(self, host, apex, caa_names, caa, caa_at, info, exists, recs, errors):
        if exists and (recs["NS"] or recs["SOA"]) and not caa and not any(
                f"{n} CAA" in errors for n in caa_names):
            self.add("No CAA record", Severity.INFO,
                     "Without a CAA record any public certificate authority may issue certificates for this "
                     "domain. CAA restricts issuance to the CAs you use.",
                     evidence=f"CAA lookup for {', '.join(caa_names)}: no records",
                     recommendation=f'Publish e.g. `{apex}. CAA 0 issue "letsencrypt.org"` (and an iodef contact).',
                     references=["https://datatracker.ietf.org/doc/html/rfc8659",
                                 "https://developer.mozilla.org/en-US/docs/Web/Security/Certificate_Transparency"])
        for sev_name, sev in (("medium", Severity.MEDIUM), ("low", Severity.LOW)):
            probs = [p["issue"] for p in info["problems"] if p["severity"] == sev_name]
            if probs:
                self.add("CAA record problems", sev,
                         "Certificate authorities evaluate CAA strictly; these properties do not do what was "
                         "probably intended.",
                         evidence=f"CAA at {caa_at}: " + "; ".join(probs),
                         recommendation="Fix the CAA property syntax (RFC 8659): `0 issue \"ca.example\"`, "
                                        "`0 issuewild \"ca.example\"`, `0 iodef \"mailto:security@example.com\"`.",
                         references=["https://datatracker.ietf.org/doc/html/rfc8659#section-4"])

    def _dangling_cname(self, host, cname):
        if not cname:
            return
        r = lookup(self.ctx, host, "A")
        if r["status"] == "nxdomain" and r["canonical"] != host:
            self.add("Dangling CNAME record", Severity.MEDIUM,
                     "The host is an alias for a name that does not exist (NXDOMAIN). If the target belongs to a "
                     "cloud service or a domain that can be registered, an attacker can claim it and serve "
                     "content on this host (subdomain takeover).",
                     evidence=f"{host} CNAME {cname[0].rstrip('.')} -> chain ends at {r['canonical']} (NXDOMAIN)",
                     recommendation="Remove the CNAME or re-create the resource it points to.",
                     references=["https://developer.mozilla.org/en-US/docs/Web/Security/Subdomain_takeovers",
                                 "https://cwe.mitre.org/data/definitions/350.html"])

    def _mx_findings(self, mx, null_mx, resolved) -> list[str]:
        if null_mx:
            return []
        problems = []
        for m in mx[:10]:
            h = m["host"]
            if not h:
                problems.append(f"MX {m['priority']} '.' (null MX) mixed with other MX records (RFC 7505)")
                continue
            syn = mx_issue(h)
            if syn:
                problems.append(f"{h} {syn}")
                continue
            info = resolved.get(h)
            if not info:
                continue
            a = info["a"]
            if a["status"] == "nxdomain":
                problems.append(f"{h} does not exist (NXDOMAIN)")
            elif a["canonical"] != h:
                problems.append(f"{h} is an alias (CNAME to {a['canonical']}), not allowed for MX (RFC 2181 10.3)")
            elif not info["addresses"] and a["status"] == "nodata" and info["aaaa"]["status"] == "nodata":
                problems.append(f"{h} has no A or AAAA record")
        if problems:
            self.add("Mail exchanger (MX) problems", Severity.LOW,
                     "Some MX records point to names that cannot receive mail reliably; senders may bounce or "
                     "delay mail, and an MX under an unregistered domain can be taken over.",
                     evidence="; ".join(problems[:10]),
                     recommendation="Point every MX at an existing host name with A/AAAA records, or publish a "
                                    "null MX (`0 .`) if the domain sends/receives no mail.",
                     references=["https://datatracker.ietf.org/doc/html/rfc5321#section-5.1",
                                 "https://datatracker.ietf.org/doc/html/rfc7505"])
        return problems

    def _ns_findings(self, zone, ns, resolved):
        missing = [n for n in ns[:10] if resolved.get(n, {}).get("a", {}).get("status") == "nxdomain"]
        if missing:
            self.add("Nameserver host does not exist (dangling NS)", Severity.MEDIUM,
                     "The zone is delegated to nameserver names that do not exist. If such a name's domain can be "
                     "registered, whoever registers it can answer queries for this zone (DNS hijacking); in any "
                     "case those delegations are lame.",
                     evidence=f"{zone} NS: " + ", ".join(missing) + " -> NXDOMAIN",
                     recommendation="Remove the stale NS records at the registrar and in the zone.",
                     references=["https://www.zonemaster.net/en/faq",
                                 "https://cwe.mitre.org/data/definitions/350.html"])

    def _wildcard(self, host, zone) -> dict:
        """dnsx/dnsrecon-style probe: does a random label below the zone (and below the host) resolve?"""
        out: dict = {"detected": False, "names": []}
        probes = [zone] + ([host] if host != zone else [])
        for base in probes:
            name = f"{random_label()}.{base}"
            hits = []
            for rtype in ("A", "AAAA"):
                r = lookup(self.ctx, name, rtype, retries=0)
                if r["status"] == "ok":
                    hits += r["records"][:5]
            if hits:
                out["detected"] = True
                out["names"].append({"wildcard": f"*.{base}", "addresses": hits[:10]})
        if out["detected"]:
            self.add("Wildcard DNS record", Severity.INFO,
                     "Any name below the domain resolves. This hides typos, makes subdomain enumeration "
                     "unreliable, and every random subdomain serves content (phishing, cookie scope).",
                     evidence="; ".join(f"{w['wildcard']} -> {', '.join(w['addresses'])}" for w in out["names"]),
                     recommendation="Prefer explicit records unless the wildcard is required.",
                     references=["https://datatracker.ietf.org/doc/html/rfc4592"])
        return out

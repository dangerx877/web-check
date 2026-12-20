"""DNS records: A/AAAA/CNAME/MX/NS/TXT/SOA/CAA/SRV with MX/NS host resolution."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, register
from webcheck_pro.modules._util import require_domain

HOST_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT")
APEX_TYPES = ("NS", "SOA")
SRV_NAMES = ("_sip._tls", "_sipfederationtls._tcp", "_xmpp-server._tcp", "_autodiscover._tcp",
             "_caldavs._tcp", "_submission._tcp")


def caa_candidates(host: str, apex: str) -> list[str]:
    """CAA is inherited up the tree: host, its parents ... up to the apex (RFC 8659 tree climbing)."""
    out, labels = [], host.split(".")
    for i in range(len(labels)):
        name = ".".join(labels[i:])
        out.append(name)
        if name == apex:
            break
    return out[:6]


def parse_mx(records: list[str]) -> list[dict]:
    out = []
    for r in records:
        parts = r.split()
        if len(parts) == 2 and parts[0].isdigit():
            out.append({"priority": int(parts[0]), "host": parts[1].rstrip(".").lower()})
    return sorted(out, key=lambda m: m["priority"])


def parse_soa(record: str) -> dict:
    p = record.split()
    if len(p) != 7:
        return {"raw": record}
    keys = ("mname", "rname", "serial", "refresh", "retry", "expire", "minimum")
    d = dict(zip(keys, p))
    d["mname"], d["rname"] = d["mname"].rstrip("."), d["rname"].rstrip(".")
    for k in keys[2:]:
        d[k] = int(d[k]) if d[k].isdigit() else d[k]
    return d


def unquote_txt(record: str) -> str:
    """dnspython renders TXT as one or more quoted strings: '"v=spf1 " "-all"'."""
    r = record.strip()
    if r.startswith('"'):
        parts, cur, inq, esc = [], [], False, False
        for ch in r[:5000]:
            if esc:
                cur.append(ch)
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                if inq:
                    parts.append("".join(cur))
                    cur = []
                inq = not inq
            elif inq:
                cur.append(ch)
        return "".join(parts)
    return r


@register
class DnsRecords(BaseModule):
    name = "dns_records"
    label = "DNS Records"
    category = Category.RECON
    level = Intrusiveness.PASSIVE
    description = "A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and common SRV records, with MX/NS host addresses."
    order = 20

    def run(self):
        require_domain(self.ctx, "DNS lookup")
        host, apex = self.ctx.target.host, self.ctx.target.apex
        queries: list[tuple[str, str]] = [(host, t) for t in HOST_TYPES]
        queries += [(apex, t) for t in APEX_TYPES]
        queries += [(n, "CAA") for n in caa_candidates(host, apex)]
        queries += [(f"{s}.{apex}", "SRV") for s in SRV_NAMES]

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
        recs.update({t: results[(apex, t)] for t in APEX_TYPES})
        mx = parse_mx(recs["MX"])
        ns = sorted(r.rstrip(".").lower() for r in recs["NS"])
        caa_at, caa = None, []
        for n in caa_candidates(host, apex):
            if results.get((n, "CAA")):
                caa_at, caa = n, results[(n, "CAA")]
                break
        srv = {f"{s}.{apex}": results[(f"{s}.{apex}", "SRV")] for s in SRV_NAMES
               if results[(f"{s}.{apex}", "SRV")]}

        # resolve MX / NS hosts (bounded)
        def addrs(h):
            out = []
            for t in ("A", "AAAA"):
                try:
                    out += self.ctx.dns(h, t)
                except Exception:  # noqa: BLE001
                    pass
            return h, out
        hosts = [m["host"] for m in mx[:10] if m["host"]] + ns[:10]
        with ThreadPoolExecutor(max_workers=8) as ex:
            resolved = dict(ex.map(addrs, hosts))
        for m in mx:
            m["addresses"] = resolved.get(m["host"], [])

        exists = any(recs[t] for t in ("A", "AAAA", "CNAME", "NS", "SOA", "MX"))
        if exists and (recs["NS"] or recs["SOA"]) and not caa and not any(
                e.startswith(f"{n} CAA") for n in caa_candidates(host, apex) for e in errors):
            self.add("No CAA record", Severity.INFO,
                     "Without a CAA record any public certificate authority may issue certificates for this "
                     "domain. CAA restricts issuance to the CAs you use.",
                     evidence=f"CAA lookup for {', '.join(caa_candidates(host, apex))}: no records",
                     recommendation=f'Publish e.g. `{apex}. CAA 0 issue "letsencrypt.org"` (and an iodef contact).',
                     references=["https://datatracker.ietf.org/doc/html/rfc8659",
                                 "https://developer.mozilla.org/en-US/docs/Web/Security/Certificate_Transparency"])

        return {
            "host": host,
            "apex": apex,
            "resolves": exists,
            "A": recs["A"],
            "AAAA": recs["AAAA"],
            "CNAME": [r.rstrip(".") for r in recs["CNAME"]],
            "MX": mx,
            "NS": [{"host": n, "addresses": resolved.get(n, [])} for n in ns],
            "TXT": [unquote_txt(t) for t in recs["TXT"]][:100],
            "SOA": parse_soa(recs["SOA"][0]) if recs["SOA"] else None,
            "CAA": caa,
            "CAA_at": caa_at,
            "SRV": srv,
            "errors": errors,
        }

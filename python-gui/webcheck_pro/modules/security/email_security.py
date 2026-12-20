"""Email spoofing protection: SPF, DMARC, DKIM (common selectors), MTA-STS, TLS-RPT, BIMI."""

from __future__ import annotations

import re
from typing import Any, Callable

from webcheck_pro.core.models import Category, Intrusiveness, Severity
from webcheck_pro.core.module import BaseModule, Skip, register

from ._common import safe_request

DKIM_SELECTORS = ("google", "selector1", "selector2", "default", "k1", "s1", "mail", "dkim")
LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")
REF_SPF = "https://datatracker.ietf.org/doc/html/rfc7208"
REF_DMARC = "https://datatracker.ietf.org/doc/html/rfc7489"
REF_OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/Email_Security_Cheat_Sheet.html"


def txt_join(record: str) -> str:
    """dnspython TXT to_text() -> plain string ('"v=spf1 " "-all"' -> 'v=spf1 -all')."""
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', record)
    if not parts:
        return record.strip()
    return "".join(p.replace('\\"', '"') for p in parts)


def get_txt(dns: Callable[[str, str], list[str]], name: str, prefix: str) -> list[str]:
    return [t for t in (txt_join(x) for x in dns(name, "TXT")) if t.lower().startswith(prefix)]


def parse_spf(record: str) -> dict[str, Any]:
    terms = record.split()[1:]
    mechs, mods = [], {}
    all_q = None
    for t in terms:
        if "=" in t and not t.startswith(("+", "-", "~", "?")) and ":" not in t.split("=")[0]:
            k, _, v = t.partition("=")
            mods[k.lower()] = v
            continue
        q = t[0] if t[0] in "+-~?" else "+"
        body = t[1:] if t[0] in "+-~?" else t
        name, _, val = body.partition(":")
        name = name.split("/")[0].lower()
        mechs.append({"q": q, "mech": name, "value": val})
        if name == "all":
            all_q = q
    return {"mechanisms": mechs, "modifiers": mods, "all": all_q}


def count_spf_lookups(domain: str, dns: Callable[[str, str], list[str]], depth: int = 0,
                      visited: set | None = None, cap: int = 30) -> dict[str, Any]:
    """Count DNS-querying terms (include, a, mx, ptr, exists, redirect) recursively (RFC 7208 §4.6.4).

    Returns {count, void, errors[], tree}. Recursion stops at depth 10 / loops / `cap` lookups."""
    visited = visited if visited is not None else set()
    res: dict[str, Any] = {"count": 0, "void": 0, "errors": [], "domain": domain, "children": []}
    if depth > 10:
        res["errors"].append(f"recursion depth exceeded at {domain}")
        return res
    if domain in visited:
        res["errors"].append(f"loop detected at {domain}")
        return res
    visited.add(domain)
    try:
        recs = get_txt(dns, domain, "v=spf1")
    except Exception as e:  # noqa: BLE001
        res["errors"].append(f"{domain}: {type(e).__name__}")
        return res
    if not recs:
        res["void"] += 1
        if depth:
            res["errors"].append(f"{domain}: no SPF record")
        return res
    if len(recs) > 1:
        res["errors"].append(f"{domain}: multiple SPF records (permerror)")
    spf = parse_spf(recs[0])
    targets = []
    for m in spf["mechanisms"]:
        if m["mech"] in LOOKUP_MECHS:
            res["count"] += 1
            if m["mech"] == "include" and m["value"]:
                targets.append(m["value"])
    if "redirect" in spf["modifiers"] and spf["all"] is None:
        res["count"] += 1
        targets.append(spf["modifiers"]["redirect"])
    for t in targets:
        if res["count"] >= cap:
            res["errors"].append("lookup cap reached")
            break
        if "%{" in t:   # macros cannot be expanded statically
            continue
        child = count_spf_lookups(t.lower().rstrip("."), dns, depth + 1, visited, cap)
        res["count"] += child["count"]
        res["void"] += child["void"]
        res["errors"] += child["errors"]
        res["children"].append({"domain": t, "count": child["count"]})
    return res


def parse_tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        k, eq, v = part.strip().partition("=")
        if eq:
            out[k.strip().lower()] = v.strip()
    return out


def parse_sts_policy(text: str) -> dict[str, Any]:
    out: dict[str, Any] = {"mx": []}
    for line in text.splitlines()[:50]:
        k, sep, v = line.partition(":")
        if not sep:
            continue
        k, v = k.strip().lower(), v.strip()
        if k == "mx":
            out["mx"].append(v)
        else:
            out[k] = v
    return out


def spoofability(spf_all: str | None, dmarc: dict[str, str] | None) -> str:
    p = (dmarc or {}).get("p", "").lower()
    try:
        pct = int((dmarc or {}).get("pct", "100"))
    except ValueError:
        pct = 100
    if p in ("reject", "quarantine") and pct >= 100:
        return "protected"
    if p in ("reject", "quarantine"):
        return "partially protected"
    if spf_all == "-" and p == "none":
        return "partially protected (SPF only; DMARC not enforced)"
    if spf_all == "-":
        return "partially protected (SPF only, no DMARC)"
    return "spoofable"


@register
class EmailSecurity(BaseModule):
    name = "email_security"
    label = "Email Security (SPF/DMARC/DKIM)"
    category = Category.SECURITY
    level = Intrusiveness.PASSIVE
    description = "Evaluates SPF, DMARC, DKIM selectors, MTA-STS, TLS-RPT and BIMI to judge spoofing protection."
    order = 120

    def run(self):
        t = self.ctx.target
        if t.is_ip or t.is_private:
            raise Skip("email checks need a public domain name")
        domain = t.apex
        dns = self.ctx.dns
        data: dict[str, Any] = {"domain": domain, "mx": dns(domain, "MX")}

        # SPF ----------------------------------------------------------------------------
        spf_recs = get_txt(dns, domain, "v=spf1")
        data["spf"] = spf_recs
        spf_all = None
        if not spf_recs:
            self.add("No SPF record", Severity.MEDIUM,
                     f"{domain} publishes no SPF policy, so receivers cannot tell which servers may send its mail.",
                     evidence=f"TXT {domain}: no v=spf1 record",
                     recommendation="Publish an SPF record ending in -all (or 'v=spf1 -all' if the domain sends no mail).",
                     references=[REF_SPF, REF_OWASP])
        else:
            if len(spf_recs) > 1:
                self.add("Multiple SPF records", Severity.MEDIUM,
                         "More than one v=spf1 record causes a permanent error; SPF is effectively disabled.",
                         evidence="\n".join(spf_recs), recommendation="Merge into a single SPF record.",
                         references=[REF_SPF])
            spf = parse_spf(spf_recs[0])
            spf_all = spf["all"]
            lookups = count_spf_lookups(domain, dns)
            data["spf_parsed"] = spf
            data["spf_lookups"] = lookups["count"]
            data["spf_void_lookups"] = lookups["void"]
            data["spf_errors"] = lookups["errors"][:20]
            ev = f"TXT {domain}: {spf_recs[0][:400]}"
            if spf_all == "+":
                self.add("SPF allows any sender (+all)", Severity.HIGH,
                         "'+all' authorises every server on the Internet to send mail for the domain.", evidence=ev,
                         recommendation="Replace +all with -all (or ~all while testing).", references=[REF_SPF])
            elif spf_all in ("?", None) and "redirect" not in spf["modifiers"]:
                self.add("SPF policy is neutral or has no 'all' mechanism", Severity.MEDIUM,
                         "Mail from unlisted servers is not rejected or flagged ('?all' / missing 'all').",
                         evidence=ev, recommendation="End the record with -all (or ~all).", references=[REF_SPF])
            elif spf_all == "~":
                data["spf_note"] = "~all (softfail) - relies on DMARC for enforcement"
            if lookups["count"] > 10:
                self.add("SPF exceeds 10 DNS lookups", Severity.LOW,
                         f"The record needs {lookups['count']} DNS lookups (limit 10); receivers return permerror "
                         "and SPF fails for all mail.", evidence=ev,
                         recommendation="Flatten includes or remove unused services.", references=[REF_SPF + "#section-4.6.4"])

        # DMARC ----------------------------------------------------------------------------
        dmarc_recs = get_txt(dns, f"_dmarc.{domain}", "v=dmarc1")
        dmarc = parse_tags(dmarc_recs[0]) if dmarc_recs else None
        data["dmarc"] = dmarc_recs
        data["dmarc_tags"] = dmarc
        if not dmarc:
            self.add("No DMARC record", Severity.MEDIUM,
                     "Without DMARC, receivers have no policy for mail failing SPF/DKIM and the visible From: "
                     "domain can be spoofed.", evidence=f"TXT _dmarc.{domain}: (none)",
                     recommendation="Publish 'v=DMARC1; p=quarantine; rua=mailto:…' and move to p=reject.",
                     references=[REF_DMARC, REF_OWASP])
        else:
            ev = f"TXT _dmarc.{domain}: {dmarc_recs[0][:400]}"
            p = dmarc.get("p", "").lower()
            if p not in ("quarantine", "reject"):
                self.add("DMARC policy not enforced (p=none)" if p == "none" else "DMARC policy invalid",
                         Severity.MEDIUM, "Mail failing authentication is still delivered normally.", evidence=ev,
                         recommendation="Move to p=quarantine and then p=reject after monitoring reports.",
                         references=[REF_DMARC])
            sp = dmarc.get("sp", "").lower()
            if sp == "none" and p in ("quarantine", "reject"):
                self.add("DMARC subdomain policy not enforced (sp=none)", Severity.LOW,
                         "Subdomains can be spoofed even though the main domain is protected.", evidence=ev,
                         recommendation="Remove sp=none or set sp=reject.", references=[REF_DMARC])
            try:
                pct = int(dmarc.get("pct", "100"))
            except ValueError:
                pct = 100
            if pct < 100 and p in ("quarantine", "reject"):
                self.add(f"DMARC applies to only {pct}% of mail", Severity.LOW,
                         "The remaining messages are treated as p=none.", evidence=ev,
                         recommendation="Set pct=100 (or remove pct).", references=[REF_DMARC])
            if "rua" not in dmarc:
                data["dmarc_note"] = "No rua= aggregate reporting address."

        # DKIM / MTA-STS / TLS-RPT / BIMI ---------------------------------------------------
        dkim = {}
        for sel in DKIM_SELECTORS:
            self.ctx.check_cancelled()
            name = f"{sel}._domainkey.{domain}"
            try:
                recs = [txt_join(x) for x in dns(name, "TXT")] or dns(name, "CNAME")
            except Exception:  # noqa: BLE001
                recs = []
            if recs:
                dkim[sel] = recs[0][:200]
        data["dkim_selectors_found"] = dkim
        data["dkim_note"] = ("Only common selectors were checked; absence does not prove DKIM is missing."
                             if not dkim else None)
        sts = get_txt(dns, f"_mta-sts.{domain}", "v=stsv1")
        data["mta_sts"] = {"txt": sts, "policy": None}
        if sts and self.ctx.config.max_level < Intrusiveness.SAFE:
            data["mta_sts"]["note"] = "Policy file not fetched (needs the 'standard' profile)."
        elif sts:
            r = safe_request(self.ctx, "GET", f"https://mta-sts.{domain}/.well-known/mta-sts.txt", max_body=8192,
                             follow_redirects=False)
            if r is not None and r.status == 200 and "version" in r.text.lower():
                data["mta_sts"]["policy"] = parse_sts_policy(r.text)
            else:
                self.add("MTA-STS record without a reachable policy", Severity.LOW,
                         "The _mta-sts TXT record exists but the policy file could not be fetched, so MTA-STS "
                         "is not effective.", evidence=f"https://mta-sts.{domain}/.well-known/mta-sts.txt -> "
                                                       f"{r.status if r is not None else 'unreachable'}",
                         recommendation="Serve the policy over HTTPS with a valid certificate.",
                         references=["https://datatracker.ietf.org/doc/html/rfc8461"])
        data["tls_rpt"] = get_txt(dns, f"_smtp._tls.{domain}", "v=tlsrptv1")
        data["bimi"] = get_txt(dns, f"default._bimi.{domain}", "v=bimi1")
        data["spoofable"] = spoofability(spf_all, dmarc)
        return data
